"""M1-14 4.3 父代实编。只在运行器内读取编译缓存，不生成可下载的快照。"""
from collections import Counter
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tarfile
import zipfile


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def summary(path):
    return json.loads(path.read_bytes())


class Sink:
    """计算实际写出的 tar 大小和摘要，立即丢弃内容。"""
    def __init__(self):
        self.bytes = 0
        self.digest = sha256()

    def write(self, chunk):
        self.bytes += len(chunk)
        self.digest.update(chunk)
        return len(chunk)


def inspect(data, programs):
    require(not data.startswith((b"MZ", b"#!")), "program")
    if data.startswith(b"\x7fELF"):
        require(data[5:6] == b"\x01" and data[16:18] == b"\x01\x00", "program")
    require(sha256(data).hexdigest() not in programs, "program")
    markers = (b"github_pat_", b"ghp_", b"ghs_", b"gho_", b"ghu_", b"ghr_", b"-----BEGIN PRIVATE KEY",
               b"-----BEGIN OPENSSH PRIVATE KEY", b"-----BEGIN RSA PRIVATE KEY", b"credentials.toml",
               b".git-credentials", b"AUTHORIZATION: basic ", b"Bearer ", b"token = \"")
    require(not any(key in data for key in markers), "credential_marker")


def output(name, executable):
    require(not executable and re.fullmatch(r"[a-zA-Z0-9_.+-]+\.(rlib|rmeta|o|a|d)", name),
            "non_compiler_output")


def sccache_entry(path, programs):
    require(re.fullmatch(r"[0-9a-f]{40,128}", path.name), "other")
    with zipfile.ZipFile(path) as archive:
        count = 0
        for info in archive.infolist():
            require(info.compress_type == zipfile.ZIP_STORED and info.file_size <= 256 << 20, "format")
            mode = info.external_attr >> 16
            require(not stat.S_ISLNK(mode), "link")
            if info.filename not in ("stdout", "stderr"):
                output(info.filename, mode & 0o111)
                count += 1
            data = subprocess.run(["zstd", "-qdc"], input=archive.read(info),
                                  check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout
            inspect(data, programs)
        require(count, "empty")
    return {path}


def mbx_entry(path, root, files, programs):
    group = {path}

    def blob(d):
        alg, key = d["algorithm"], d["hash"]
        require(alg in ("blake3", "sha256") and re.fullmatch(r"[0-9a-f]{64}", key)
                and type(d["size"]) is int and 0 <= d["size"] <= 256 << 20, "format")
        item = root / "cas/v1" / alg / key[:2] / f"{key}-{d['size']}"
        require(item in files and files[item] == d["size"], "missing")
        group.add(item)
        data = item.read_bytes()
        inspect(data, programs)
        return data

    record = path.read_bytes()
    inspect(record, programs)
    action = json.loads(record)
    require(action["version"] == 1 and action["output_root"], "format")
    blob(action["action"])
    if action.get("metadata"):
        metadata = json.loads(blob(action["metadata"]))
        for key in ("stdout", "stderr"):
            blob(metadata[key])
    pending = [action["output_root"]]
    count = 0
    seen = set()
    while pending:
        digest = pending.pop()
        require(digest["hash"] not in seen, "directory")
        seen.add(digest["hash"])
        directory = json.loads(blob(digest))
        require(directory["version"] == 1 and not directory["symlinks"], "link")
        for child in directory["directories"]:
            require(re.fullmatch(r"[a-zA-Z0-9_.+-]+", child["name"]) and child["name"] not in (".", ".."),
                    "directory")
            pending.append(child["digest"])
        for member in directory["files"]:
            output(member["name"], member["executable"] or member["mode"] & 0o111)
            blob(member["digest"])
            count += 1
    require(count, "empty")
    return group


def run(mode, root):
    is_mbx = mode == "mbx"
    expected = Path(os.environ["RUNNER_TEMP"]) / "cm-parent-mbx/actions" if is_mbx else Path("target/ci-sccache")
    require(mode in ("mbx", "sccache") and root.is_dir() and not root.is_symlink()
            and root.resolve() == expected.absolute(), "cache_root")
    report = summary(Path("target/cache-report.json"))
    names = report["programs"]
    require(report["sha"] == os.environ["PARENT_SHA"] and report["platform"] == "linux-x64"
            and report["pipeline"] == mode and report["cache_write"] is False and report["tests"] == "skipped"
            and all(report["steps"][k]["status"] == "passed" for k in ("setup", "compile")), "source")
    require("host" in names and len(names) == 26 and set(names) == set(report["compile_counts"])
            and all(v == 1 for v in report["compile_counts"].values())
            and all(p["action"] == "compiled" for p in names.values()), "programs")
    programs = {p["sha256"] for p in names.values()}
    backend = report[mode]
    if is_mbx:
        require(backend["cache_hit"] is None and not backend["cache_key"] and backend["version"] == "2.1.0",
                "remote")
    else:
        require(backend["cache_location"] == "Local disk: " + json.dumps(str(root.resolve()))
                and backend["version"] == "0.21.0", "remote")
    files = {}
    reasons = Counter()
    skipped_bytes = 0
    for item in root.rglob("*"):
        info = item.lstat()
        if stat.S_ISDIR(info.st_mode):
            continue
        if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o111:
            reasons["unsafe_file"] += 1
            skipped_bytes += info.st_size
            continue
        files[item] = info.st_size
    selected = set()
    for item in sorted(files):
        if is_mbx and not item.relative_to(root).as_posix().startswith("action-results/v1/"):
            continue
        try:
            group = mbx_entry(item, root, files, programs) if is_mbx else sccache_entry(item, programs)
            selected.update(group)
            reasons["included"] += 1
        except ValueError as error:
            tags = {"program","credential_marker","link","other","empty","missing","directory","non_compiler_output"}
            reasons[str(error) if str(error) in tags else "format"] += 1
        except (KeyError, TypeError, zipfile.BadZipFile, subprocess.CalledProcessError):
            reasons["format"] += 1
    require(files, "empty_store")
    sink = Sink()
    with tarfile.open(mode="w|", fileobj=sink) as tar:
        for item in sorted(selected):
            info = tarfile.TarInfo(item.relative_to(root).as_posix())
            info.size = files[item]
            with item.open("rb") as src:
                tar.addfile(info, src)
    return dict(mode=mode, version=backend["version"], source=report["sha"], worker=os.environ["GITHUB_SHA"],
                repository=os.environ["GITHUB_REPOSITORY"], run=int(os.environ["GITHUB_RUN_ID"]),
                attempt=int(os.environ["GITHUB_RUN_ATTEMPT"]), jobs=int(os.environ["CARGO_BUILD_JOBS"]),
                cache_write=False, uploaded_snapshot=False, compiled=len(names), host_sha256=names["host"]["sha256"],
                setup_s=report["steps"]["setup"]["seconds"], compile_s=report["steps"]["compile"]["seconds"],
                raw_files=len(files) + reasons["unsafe_file"], raw_bytes=sum(files.values()) + skipped_bytes,
                rejected_file_bytes=skipped_bytes, decisions=reasons, selected_files=len(selected),
                selected_bytes=sum(files[p] for p in selected), tar_bytes=sink.bytes, tar_sha256=sink.digest.hexdigest(),
                program_manifest_sha256=sha256(Path("target/ci-programs.json").read_bytes()).hexdigest())


def test():
    sample = b"compiler data"
    inspect(sample, set())
    for data in (b"MZsample", b"\x7fELF\x02\x01" + b"\x00"*10 + b"\x03\x00", b"ghp_" + b"test", sample):
        try:
            inspect(data, {sha256(sample).hexdigest()})
        except ValueError:
            continue
        raise AssertionError("negative control")
    output("libsample.rlib", False)
    for name in ("cm", "../lib.rlib", "tool.so", "credentials.toml"):
        try:
            output(name, False)
        except ValueError:
            continue
        raise AssertionError("unsafe output")


if __name__ == "__main__":
    test()
    if sys.argv[1:] != ["--check"]:
        result = run(sys.argv[1], Path(sys.argv[2]))
        Path("parent-audit.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
        print(json.dumps(result))
