"""只核对已登记的工件。绝不运行压缩包中的程序，也不上传原始符号或路径。"""
import hashlib
import json
import mmap
from pathlib import Path
import re
import shutil
import subprocess
import zipfile


def sha(file):
    with file.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def inspect(binary):
    layout = subprocess.check_output(["readelf", "-SW", binary], text=True)
    rows = {}
    with binary.open("rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as image:
        for name, kind, offset, size, flags in re.findall(
                r"\[\s*\d+\]\s+(\.\S+)\s+(\w+)\s+[\da-f]+\s+([\da-f]+)\s+([\da-f]+)\s+\S+\s+([A-Z]*)", layout):
            if kind == "NOBITS":
                continue
            start, n = int(offset, 16), int(size, 16)
            assert name not in rows and start + n <= len(image)
            rows[name] = dict(size=n, offset=start, loaded="A" in flags,
                              sha256=hashlib.sha256(memoryview(image)[start:start+n]).hexdigest())
    assert ".text" in rows and ".debug_line" in rows and ".note.gnu.build-id" in rows
    return dict(file_sha256=sha(binary), size=binary.stat().st_size, sections=rows)


def review(row):
    archive = Path(str(row["id"]) + ".zip")
    assert sha(archive) == row["digest"]
    folder = Path(str(row["id"]))
    folder.mkdir()
    binary = folder / "cm"
    with zipfile.ZipFile(archive) as z:
        entries = [e for e in z.infolist() if Path(e.filename).name == "host.bin"]
        assert len(entries) == 1 and entries[0].file_size == row["size"]
        with z.open(entries[0]) as f, binary.open("xb") as dest:
            shutil.copyfileobj(f, dest)
    assert sha(binary) == row["host"]
    before = inspect(binary)
    return dict(origin=row, before=before)


def sample(a, b):
    assert len(a) == len(b)
    count = 0
    first = []
    last = None
    for start in range(0, len(a), 4096):
        x, y = a[start:start+4096], b[start:start+4096]
        if x == y:
            continue
        for i, (u, v) in enumerate(zip(x, y), start):
            if u != v:
                if (last is None or i - last >= 16) and len(first) < 15:
                    first.append(i)
                count += 1
                last = i
    return dict(bytes=count, first=first, last=last)


def section(data, name):
    b = data["before"]["sections"][name]
    with (Path(str(data["origin"]["id"])) / "cm").open("rb") as f:
        f.seek(b["offset"])
        return f.read(b["size"])


def names(data):
    return set(section(data, ".strtab").split(b"\0"))


def locations(data, offsets):
    binary = Path(str(data["origin"]["id"])) / "cm"
    layout = subprocess.check_output(["readelf", "-SW", binary], text=True)
    base = int(re.search(r"\]\s+\.text\s+PROGBITS\s+([\da-f]+)", layout)[1], 16)
    records = subprocess.check_output(["addr2line", "-C", "-f", "-e", binary, *[hex(base+x) for x in offsets]],
                                      text=True, errors="replace").splitlines()
    found = []
    for fun, loc in zip(records[::2], records[1::2]):
        parts = re.findall(r"(?<![\w])([a-zA-Z][\w]{1,48})::", fun)[:3]
        line = re.search(r"([a-zA-Z0-9_.-]{1,60}\.(?:rs|c|cc|cpp|h):[0-9]+)", loc)
        found.append(dict(scope=parts, source=line[1] if line else None,
                          identity=hashlib.sha256(fun.encode()).hexdigest()))
    return found


a, b = [review(row) for row in [{"id":18048635167,"digest":"f5581e86afb2b6292739c455b2422c8dc5ee2a55ed50be37e357965fc6c13624","host":"cc349a929d567ab8ecb0fa2da61c3f40258b343d001fe5402983b584c11b0ece","size":1744909528,"run":52281460930},{"id":18049772713,"digest":"8f34e39c1631cc2804c32bd791a0184e1260e0d9ed5769aaa1f642d03be704e8","host":"aef408f521ddc81eb42dfef703f356aa7c096cca0fea224ad063c8712179f9bd","size":1744909544,"run":52287628974}]]
ranges = {s:sample(section(a,s),section(b,s)) for s in [".text",".data.rel.ro"]}
x, y = names(a), names(b)
new, old = x-y, y-x
normal = lambda v: {re.sub(rb"\.llvm\.[0-9]+", b".llvm.number", name) for name in v}
changed = {"only_a":len(new), "only_b":len(old), "llvm_numeric_suffix_only":normal(new)==normal(old)}
offsets = ranges[".text"]["first"]
Path("sections.json").write_text(json.dumps(dict(ranges=ranges, symbols=changed, a=locations(a, offsets),
                                                 b=locations(b, offsets)), indent=2))
