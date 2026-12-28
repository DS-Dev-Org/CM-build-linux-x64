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


def section(data, name):
    b = data["before"]["sections"][name]
    with (Path(str(data["origin"]["id"])) / "cm").open("rb") as f:
        f.seek(b["offset"])
        return f.read(b["size"])


def probe(data):
    result = {}
    for name, offsets in {".text": [76229], ".data.rel.ro": [1896, 2000, 2104, 2208, 2312, 2416, 2520]}.items():
        raw = section(data,name)
        values = []
        for offset in offsets:
            # 只输出发行基准或两次运行时间附近的数字，隐藏其余字节。
            for pos in range(offset-3,offset+1):
                v = int.from_bytes(raw[pos:pos+4], "little")
                if v == 1796775034 or 1798455800 <= v <= 1798461300:
                    values.append(dict(pos=pos, epoch=v))
        result[name] = dict(matches=values, pinned=raw.count((1796775034).to_bytes(4, "little")))
    return result


a, b = [review(row) for row in [{"id":18048635167,"digest":"f5581e86afb2b6292739c455b2422c8dc5ee2a55ed50be37e357965fc6c13624","host":"cc349a929d567ab8ecb0fa2da61c3f40258b343d001fe5402983b584c11b0ece","size":1744909528,"run":52281460930},{"id":18049772713,"digest":"8f34e39c1631cc2804c32bd791a0184e1260e0d9ed5769aaa1f642d03be704e8","host":"aef408f521ddc81eb42dfef703f356aa7c096cca0fea224ad063c8712179f9bd","size":1744909544,"run":52287628974}]]
Path("sections.json").write_text(json.dumps(dict(a=probe(a), b=probe(b)), indent=2))
