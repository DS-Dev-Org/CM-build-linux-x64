"""只读取标准 Linux x64 构建库的指定作业，各组按派发顺序锁定。"""
import json
import os
from pathlib import Path
import re
import subprocess
import sys

sys.path.insert(0, str(Path("cm/xtask/src/ci").resolve()))
from environment import execution_inputs
from monitor import api
from nextest import digest, passed
from performance import document, emit, paired, rust_intervals, service_times
from proof import decode
from retention import summary
from review import require
from timeline import intervals, job_times, timestamp

MAIN = "271b476b9fd194f3cf88adf6024bb7ce9abd0c80"
BASE = "40e2dd727a5548265ba3c00c291cfb3629b56213"
CANDIDATE = "b2faaf6d2bbd0462f6c28f2b204f5b790e4420a8"
WORKER = "f862bed206da730bb999b11f7553b8805baa2cbb"
REPO = "DS-Dev-Org/CM-build-linux-x64"
URL = f"repos/{REPO}/actions"
PAIRS = [
    [[{"id":53119939265,"created_at":"2027-01-01T09:33:44Z","jobs":[[164492703075,"2027-01-01T09:33:47Z","2027-01-01T09:34:17Z"],[164492876618,"2027-01-01T09:34:18Z","2027-01-01T09:34:58Z"]],"dispatch":[18394066432,"sha256:ab1542b4fbcb1285fe6278d8c98850488b656bf1c187bf72a4bf95d64928fb11"]},53120063899],[{"id":53119939569,"created_at":"2027-01-01T09:33:44Z","jobs":[[164492703517,"2027-01-01T09:33:47Z","2027-01-01T09:34:19Z"],[164492891012,"2027-01-01T09:34:21Z","2027-01-01T09:35:01Z"]],"dispatch":[18393054255,"sha256:6c4c131d49f4cc529d0cc406ef98c9977a2aefe1a534d277190ac402e49322ad"]},53120067670]],
]


def receipt(items, run, label, name):
    key = f"cm-{label}-{run['id']}-1"
    item, = [i for i in items if i["name"] == key]
    source = item["workflow_run"]
    require(not item["expired"] and source["id"] == run["id"] and source["head_sha"] == WORKER
            and source["head_branch"] == "ci-test" and 0 < item["size_in_bytes"] <= 8 << 20, key)
    raw = api(f"{URL}/artifacts/{item['id']}/zip", binary=True)
    return [item["id"], item["digest"]], decode(raw, item, name)


def check_run(run_id, controller, sha):
    path = f"{URL}/runs/{run_id}"
    run = api(path)
    require(run["id"] == run_id and run["repository"]["full_name"] == REPO and run["run_attempt"] == 1
            and run["event"] == "workflow_dispatch" and run["head_sha"] == WORKER
            and run["head_branch"] == "ci-test" and run["path"] == ".github/workflows/build.yml"
            and run["conclusion"] == "success", "运行归属")
    jobs = api(path + "/attempts/1/jobs")["jobs"]
    job, = [j for j in jobs if j["conclusion"] != "skipped"]
    require(job["name"] == "verify" and job["conclusion"] == "success" and job["labels"] == ["ubuntu-26.04"]
            and job["head_sha"] == WORKER and all(j["name"] in ("verify", "native-smoke") for j in jobs), "作业")
    items = api(path + "/artifacts")["artifacts"]
    route, route_data = receipt(items, run, "route", "route.json")
    artifact, raw = receipt(items, run, "test-report", "cache-report.json")
    metrics, compact = receipt(items, run, "performance-worker", "summary.json")
    plan = route_data["plan"]
    require(plan["source"]["sha"] == raw["sha"] == sha and plan["source"] == raw["source"]
            and plan["dispatch"] == raw["dispatch"] == dict(sha=MAIN, run_id=controller["id"], attempt=1)
            and plan["worker"] == raw["worker"] and raw["worker"]["sha"] == WORKER
            and plan["reuse"] == raw["reuse"] == "rebuild" and plan["pipeline"] == "standard"
            and plan["stages"] == ["setup","compile","test","report"] and not plan["suites"]
            and raw["run_id"] == run_id and raw["attempt"] == 1 and plan["cache"]["write"] is False
            and raw["cache_write"] is False and all(v["status"] == "not_allowed" for v in raw["save"].values()),
            "派发和缓存边界")
    # 汇总由 Python 直接写出，worker 的完整报告由 Rust 解析后再写出。
    measured = document(raw, "worker")
    require(compact == summary(measured), "Python 汇总原件")
    stored = json.loads(subprocess.check_output(["cm/target/debug/report_roundtrip"],
                        input=json.dumps(measured, ensure_ascii=False, allow_nan=False).encode()))
    require(raw["performance"] == stored, "Rust 持久化原件")
    rate = measured["caches"]["sccache"]
    require(rate["requests"] > 0 and rate["rate"] == rate["hits"] / rate["requests"], "原始命中率")
    print("cache evidence", run_id, rate["hits"], rate["requests"], rate["rate"], stored["caches"]["sccache"]["rate"])
    test, = raw["rust_tests"]
    ev = test["evidence"]
    programs = raw["programs"]
    inputs = test["inputs"]
    require(raw["tests"] == "passed" and raw["required_stages_passed"] and test["starts"] == 1
            and test["retries"] == 0 and passed(test) and test["counts"]["passed"] == 254
            and test["counts"]["ignored"] == 9 and test["counts"]["unrun"] == 0
            and ev["junit"] == test["sha256"] and ev["workflow"] == WORKER and ev["repository"] == REPO
            and ev["run"] == str(run_id) and ev["attempt"] == "1" and ev["passed"] and ev["uuid"] == test["uuid"]
            and digest(test["selection"]) == inputs["selection"] and digest(inputs) == test["fingerprint"] == ev["execution"]
            and digest(ev) == test["evidence_sha256"], "测试执行及清单")
    require(len(programs) == 26 and raw["compile_counts"] == dict.fromkeys(programs, 1)
            and all(p["action"] == "compiled" and not p["unknown"] for p in programs.values())
            and sorted(p["sha256"] for k,p in programs.items() if k != "host")
            == sorted([*inputs["binaries"].values(), *inputs["mods"].values()]), "程序与实际执行")
    info = raw["environments"]["worker"]
    require(info["identity"]["execution"] == "native" and info["identity"]["arch"] == "x86_64", "架构")
    step_data = job_times(run, [job])
    row = document(raw, "worker", job["steps"])
    hosts = row["observations"]["host"]
    (a,b), = hosts["intervals_us"]
    named = {s["name"]: (timestamp(s["started_at"]), timestamp(s["completed_at"]))
             for s in job["steps"] if s["conclusion"] == "success"}
    service = service_times(job["steps"])
    early, finish = named["准备并编译"]
    require(early <= a/1e6 < b/1e6 <= finish, "独立 Host 编译区间")
    # 先扣除独立 Host，合并容器初始化、缓存、引导、Rust 步骤和进程内实测区间。
    service["prepare"].extend([named["Initialize containers"], (early,a/1e6), (b/1e6,finish)])
    service["rust"] = [named["工作区测试"]]
    full = rust_intervals(raw["measurements"], raw["compiler_runs"], service)
    require(full["host"] == hosts and not any(left < b and right > a for left,right in full["rust"]["intervals_us"]),
            "重复计入 Host")
    return run, job, step_data, raw, test, row, full, dict(route=route, raw=artifact, summary=metrics)


def sample(item, sha):
    controller, run_id = item
    run, job, timing, raw, test, row, full, receipts = check_run(run_id, controller, sha)
    url = f"{URL}/jobs/{job['id']}/logs"
    try:
        data = api(url, binary=True)
    except subprocess.CalledProcessError as exc:
        if b"--allow-escape-sequences" not in exc.stderr:
            raise
        data = subprocess.check_output(["gh", "api", url, "--allow-escape-sequences"])
    container, = re.findall(r"(?m)^\S+ Digest: sha256:([0-9a-f]{64})\s*$", data.decode(errors="replace"))
    for name in ("sccache", "deps"):
        key = raw["restore"][name]["key"]
        require(data.count(f"Cache restored from key: {key}".encode()) == 1, "还原键")
    issues = row["gaps"] + timing["jobs"][0]["gaps"] + [g for s in timing["steps"] for g in s["gaps"]]
    for key in ("setup","compile","test","report"):
        m = raw["measurements"][key]
        if not (m["logical_cpu"] == m["cargo_build_jobs"] == m["bootstrap_jobs"] == 4):
            issues.append(key+"-jobs")
        if m["resources"]["samples"] < 2 or m["resources"]["cpu_seconds"] is None:
            issues.append(key+"-cpu")
    slots = test["trace"]["jobs"]
    if slots["unknown"] or slots["observed"] != [4] or slots["slots"] != [4] or not 0 < slots["peak"] <= 4:
        issues.append("author-slots")
    inputs = execution_inputs(test["inputs"], "rust")
    require(digest(inputs) == test["effective"], "执行指纹")
    files = inputs.pop("binaries")
    require(len(files) == 24 and len(inputs["mods"]) == 1, "测试程序和辅助程序范围")
    files = files | inputs["mods"] | {"host": raw["programs"]["host"]["sha256"]}
    require(len(files) == 26 and all("upload_error" not in p for p in raw["programs"].values()), "程序暂存")
    transfers = raw["transfers"]
    require(transfers["recovered_bytes"] == 0 and transfers["stage_and_verify_us"] > 0 and
            transfers["staged_bytes"] == sum(p["size"] for p in raw["programs"].values()), "程序字节数")
    measures = {k: raw["measurements"][k]["duration_us"] for k in ("setup","compile","test")}
    times = {s["number"]: timestamp(s["completed_at"])-timestamp(s["started_at"])
             for s in job["steps"] if s["number"] in (2,7,8,9,10,21,22) and s["conclusion"] == "success"}
    require(len(times) == 7, "服务端步骤")
    worker = timing["jobs"][0]
    trigger = timestamp(controller["created_at"])
    end = worker["end"]
    waits = [(worker["ready"], worker["start"])]
    ready = trigger
    cost = worker["runner"]
    for ident, start, finish in controller["jobs"]:
        start, finish = timestamp(start), timestamp(finish)
        require(ready <= start <= finish <= end, "主仓时间线")
        cost += finish - start
        waits.append((ready, start))
        ready = finish
    require(trigger <= worker["ready"] <= ready, "派发时间")
    details = dict(controller=controller, worker=worker, artifact=receipts, phase=row["service"],
                   host=full["host"], rust=full["rust"], resources=row["resources"],
                   fixture=test["trace"]["fixture"], slots=slots, junit=test["sha256"], uuid=test["uuid"],
                   requests=row["compilation"]["workspace"], compiles=raw["compile_counts"],
                   selection=test["counts"], execution=test["effective"], host_sha=files["host"],
                   kernel=raw["environments"]["worker"]["audit"]["release"],
                   files=files, transfers=transfers, measures_us=measures, steps_s=times,
                   restore=raw["restore"], caches=row["caches"])
    return dict(entry="worker", platform="linux-x64", pipeline="standard", scenario="warm", mode="rebuild",
                experiment="xtask.dev.sha2.opt-level=3", source=BASE, revision=sha, baseline=MAIN,
                assertions=digest(inputs), selection=inputs["selection"], case_inventory=digest(test["selection"]),
                resources=["ubuntu-26.04",4,container], toolchain=digest(raw["environments"]["worker"]["tools"]),
                artifacts=digest(files), cache=digest(raw["restore"]), result=digest(test["counts"]),
                executed=row["executed"], status=run["conclusion"], issues=issues, origin=f"{REPO}/{run_id}/1/{job['id']}",
                rust=full["rust"]["seconds"], rust_us=full["rust"]["duration_us"], runner=cost, wall=end-trigger,
                queue=intervals(waits)["seconds"], evidence=details)


pairs = [[sample(a, BASE), sample(b, CANDIDATE)] for a,b in PAIRS]
for side in zip(*pairs):
    if len({s["artifacts"] for s in side}) != 1:
        for s in side:
            s["issues"].append("unstable-programs")
for left, right in pairs:
    if left["evidence"]["files"] != right["evidence"]["files"]:
        left["issues"].append("different-programs")
result = paired(pairs)
print(result["summary"])
with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as f:
    emit([result], f)
    print("\n| 基线作业 | 候选作业 | Rust 秒 | 夹具归档秒 | 加载秒 | 降幅或排除原因 |\n|---|---|---|---|---|---|", file=f)
    for pair in result["pairs"]:
        left, right = pair["baseline"], pair["candidate"]
        sides = left, right
        jobs = [s["evidence"]["worker"]["id"] for s in sides]
        times = " → ".join(f"{s['rust']:.3f}" for s in sides)
        archive, load = [" → ".join(f"{s['evidence']['fixture'][key]['seconds']:.3f}" for s in sides)
                         for key in ("archive","load")]
        status = ", ".join(pair["excluded"]) or f"{pair['reduction']:.3f}%"
        print(f"| {jobs[0]} | {jobs[1]} | {times} | {archive} | {load} | {status} |", file=f)
Path("worker-pairs.json").write_text(json.dumps(result, ensure_ascii=False, allow_nan=False), encoding="utf-8")
