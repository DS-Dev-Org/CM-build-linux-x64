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
    assert ".text" in rows and ".debug_line" not in rows and ".gnu_debuglink" in rows and ".note.gnu.build-id" in rows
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


def probe(row):
    data = review(row)
    result = {}
    with (Path(str(row["id"])) / "cm").open("rb") as f:
        for name in (".text", ".data.rel.ro"):
            section = data["before"]["sections"][name]
            f.seek(section["offset"])
            raw = f.read(section["size"])
            offsets = [m.start() for m in re.finditer(re.escape((1796775034).to_bytes(4, "little")), raw)]
            result[name] = dict(positions=offsets, sha256=section["sha256"])
    return dict(origin=row, sections=result)


a, b = [probe(row) for row in [{"id":18068492268,"digest":"0c568979f1551a3d75191550ac2b5a514a3d5d1d32cd131e49c486e262b48779","host":"c9d67687e65811bf74d464b5eeb945024a674a2d564cddea81d7d296d0faf53c","size":330792888,"run":52331530542},{"id":18067839478,"digest":"33d3baabec94e23dda2be0bfcec4e294bfa3aeee677a2034e2d26da5c7a5df30","host":"c9d67687e65811bf74d464b5eeb945024a674a2d564cddea81d7d296d0faf53c","size":330792888,"run":52331514989}]]
Path("sections.json").write_text(json.dumps(dict(a=a, b=b), indent=2))
assert a["origin"]["host"] == b["origin"]["host"] and a["sections"] == b["sections"]
assert a["sections"][".text"]["positions"]
data = a["sections"][".data.rel.ro"]["positions"]
assert any(all(first + 104 * i in data for i in range(7)) for first in data)
