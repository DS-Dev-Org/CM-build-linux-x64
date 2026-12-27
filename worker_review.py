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
BASE = "3e3fa34fce00801101870a06433bb6048039f4ef"
CANDIDATE = "40e2dd727a5548265ba3c00c291cfb3629b56213"
WORKER = "f862bed206da730bb999b11f7553b8805baa2cbb"
REPO = "DS-Dev-Org/CM-build-linux-x64"
URL = f"repos/{REPO}/actions"
PAIRS = [
    [[{"id":52169048229,"created_at":"2026-12-27T20:45:51Z","jobs":[[161319560539,"2026-12-27T20:46:00Z","2026-12-27T20:46:35Z"],[161319831129,"2026-12-27T20:46:40Z","2026-12-27T20:47:13Z"]],"dispatch":[17999292513,"sha256:a056bdf0956664d628eecd276cf404f3ce260a66faaa4d60b217abcefe432071"]},52169203861],[{"id":52169058284,"created_at":"2026-12-27T20:45:57Z","jobs":[[161319590660,"2026-12-27T20:46:04Z","2026-12-27T20:46:36Z"],[161319838996,"2026-12-27T20:46:43Z","2026-12-27T20:47:23Z"]],"dispatch":[17999396995,"sha256:215fb013c48cda96b968655c67cbe84bdd62e67b9d8155bbcd6598d9847b7a66"]},52169223275]],
    [[{"id":52171168641,"created_at":"2026-12-27T21:03:44Z","jobs":[[161326388672,"2026-12-27T21:03:51Z","2026-12-27T21:04:21Z"],[161326627456,"2026-12-27T21:04:28Z","2026-12-27T21:05:05Z"]],"dispatch":[18001050318,"sha256:043f976b204852c95d12d60e00b96c557f3111f904a3ac5d12b2c24932de7d1d"]},52171332289],[{"id":52171157930,"created_at":"2026-12-27T21:03:39Z","jobs":[[161326357152,"2026-12-27T21:03:48Z","2026-12-27T21:04:20Z"],[161326618270,"2026-12-27T21:04:26Z","2026-12-27T21:05:04Z"]],"dispatch":[17999618524,"sha256:4ac8fa0d37360b38890e100f1d7d62aca9cfd73dd40ac48805a6b561d87043a1"]},52171326104]],
    [[{"id":52171179534,"created_at":"2026-12-27T21:03:49Z","jobs":[[161326422698,"2026-12-27T21:03:57Z","2026-12-27T21:04:32Z"],[161326699012,"2026-12-27T21:04:39Z","2026-12-27T21:05:22Z"]],"dispatch":[17999649509,"sha256:90921b38d2afd901e33e708ce22834bc5247df1e41ab31a81d4f0dcadb299e1c"]},52171367320],[{"id":52171190646,"created_at":"2026-12-27T21:03:55Z","jobs":[[161326464895,"2026-12-27T21:04:03Z","2026-12-27T21:04:34Z"],[161326714133,"2026-12-27T21:04:41Z","2026-12-27T21:05:20Z"]],"dispatch":[17999514113,"sha256:5edfeb66ff79fcfcaf8719bb8abb9eb9aacc110ac1345e9919c6d7385f8d03d6"]},52171363840]],
    [[{"id":52171212216,"created_at":"2026-12-27T21:04:05Z","jobs":[[161326524765,"2026-12-27T21:04:12Z","2026-12-27T21:04:44Z"],[161326778382,"2026-12-27T21:04:49Z","2026-12-27T21:05:17Z"]],"dispatch":[18000687185,"sha256:b2aae1fdaa8024b16b0d5fbc2fb0329c81f41fe216374c113818c1f0f9832675"]},52171360820],[{"id":52171201183,"created_at":"2026-12-27T21:04:00Z","jobs":[[161326496200,"2026-12-27T21:04:08Z","2026-12-27T21:04:42Z"],[161326761787,"2026-12-27T21:04:48Z","2026-12-27T21:05:26Z"]],"dispatch":[18000207918,"sha256:ef68a5efda08c0f29c8b7a0c6c5697c042dff6153f9634fe008d8c39a763dad7"]},52171380817]],
    [[{"id":52171223443,"created_at":"2026-12-27T21:04:10Z","jobs":[[161326557867,"2026-12-27T21:04:16Z","2026-12-27T21:04:43Z"],[161326772242,"2026-12-27T21:04:49Z","2026-12-27T21:05:24Z"]],"dispatch":[17999529898,"sha256:24a3fc82941834a511903a4b93d1eb811685f9dca95cff8045e1aacc1c93b56b"]},52171378180],[{"id":52171234646,"created_at":"2026-12-27T21:04:15Z","jobs":[[161326593449,"2026-12-27T21:04:22Z","2026-12-27T21:04:47Z"],[161326801526,"2026-12-27T21:04:54Z","2026-12-27T21:05:32Z"]],"dispatch":[17999384272,"sha256:97be4592e38ea9af829f7c351d6d6bb21894dde28f839bad1d6f882c578ec95d"]},52171392915]],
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
    linked, constant = {}, {}
    for k,v in inputs.pop("binaries").items():
        affected = k.split("::")[0] in ("cm-runtime","cm-cli","cargo-cm","aux-cargo-cm")
        (linked if affected else constant)[k] = v
    require(len(linked) == 17 and len(constant) == 7 and len(inputs["mods"]) == 1, "依赖范围")
    constant["host"] = raw["programs"]["host"]["sha256"]
    constant.update(inputs["mods"])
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
                   selection=test["counts"], execution=test["effective"], host_sha=constant["host"],
                   kernel=raw["environments"]["worker"]["audit"]["release"],
                   linked=linked, constant=constant, restore=raw["restore"], caches=row["caches"])
    return dict(entry="worker", platform="linux-x64", pipeline="standard", scenario="warm", mode="rebuild",
                experiment="test.zlib-rs.opt-level=2", source=BASE, revision=sha, baseline=MAIN,
                assertions=digest(inputs), selection=inputs["selection"], case_inventory=digest(test["selection"]),
                resources=["ubuntu-26.04",4,container], toolchain=digest(raw["environments"]["worker"]["tools"]),
                artifacts=digest([constant, sorted(linked)]), cache=digest(raw["restore"]), result=digest(test["counts"]),
                executed=row["executed"], status=run["conclusion"], issues=issues, origin=f"{REPO}/{run_id}/1/{job['id']}",
                rust=full["rust"]["seconds"], rust_us=full["rust"]["duration_us"], runner=cost, wall=end-trigger,
                queue=intervals(waits)["seconds"], evidence=details)


pairs = [[sample(a, BASE), sample(b, CANDIDATE)] for a,b in PAIRS]
for side in zip(*pairs):
    if len({digest(s["evidence"]["linked"]) for s in side}) != 1:
        for s in side:
            s["issues"].append("unstable-linked-programs")
for left, right in pairs:
    a,b = left["evidence"]["linked"], right["evidence"]["linked"]
    if set(a) != set(b) or any(a[k] == b[k] for k in a):
        left["issues"].append("unexpected-profile-impact")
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
