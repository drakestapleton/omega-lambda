#!/usr/bin/env python3
"""
omega-lambda H2H Benchmark & Live HTTP E2E Verification Suite
Runs strictly pinned to DGX Spark Cortex-X925 CPU 6 (taskset -c 6).
Never touches /dev/aien-gpu or any other repo.
"""
import hashlib
import json
import os
import platform
import re
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OMC = os.environ.get("OMC", os.path.expanduser("~/canon/omega-mv/seed/out/omc"))
PIN_CPU = int(os.environ.get("PIN_CPU", "6"))
PORT = int(os.environ.get("LAMBDA_PORT", "18610"))

PAYLOAD = b"omega-lambda-h2h-benchmark-payload-2026"

FNV_OM_SRC = (
    'om2\n'
    'global ibuf uchar 1024\n'
    'global obuf uchar 16\n'
    'fn hexd v uint to uchar\n'
    'if lt v uint 10\n'
    'ret uchar add v uint 48\n'
    'end\n'
    'ret uchar add v uint 87\n'
    'end\n'
    'fn main to int\n'
    'tot = ulong 0\n'
    'while lt tot ulong 1024 bound 64\n'
    'k = read int 0 ibuf tot sub ulong 1024 tot\n'
    'if le k long 0\n'
    'break\n'
    'end\n'
    'tot = add tot ulong k\n'
    'end\n'
    'h = uint 2166136261\n'
    'i = ulong 0\n'
    'while lt i tot bound 1024\n'
    'h = mul xor h uint get ibuf i uint 16777619\n'
    'i = add i ulong 1\n'
    'end\n'
    'for j ulong 8\n'
    'sh = uint mul sub ulong 7 j ulong 4\n'
    'put obuf j hexd and shr h sh uint 15\n'
    'end\n'
    'put obuf 8 uchar 10\n'
    'x = write int 1 obuf ulong 0 ulong 9\n'
    'ret int 0\n'
    'end\n'
)

PY_FNV_CODE = (
    "import sys; d=sys.stdin.buffer.read(); h=2166136261\n"
    "for b in d: h=((h^b)*16777619)&0xffffffff\n"
    "sys.stdout.write(f'{h:08x}\\n')"
)

PY_FNV_RSS_CODE = (
    "import sys, resource; d=sys.stdin.buffer.read(); h=2166136261\n"
    "for b in d: h=((h^b)*16777619)&0xffffffff\n"
    "sys.stdout.write(f'{h:08x}\\n')\n"
    "sys.stderr.write(f'MAXRSS_KB={resource.getrusage(resource.RUSAGE_SELF).ru_maxrss}\\n')"
)

NODE_FNV_CODE = (
    "const fs=require('fs'); const d=fs.readFileSync(0); let h=2166136261>>>0;"
    "for(const b of d){h=Math.imul((h^b)>>>0,16777619)>>>0;}"
    "process.stdout.write(h.toString(16).padStart(8,'0')+'\\n');"
)


def expected_fnv1a32(data: bytes) -> str:
    h = 2166136261
    for b in data:
        h = ((h ^ b) * 16777619) & 0xFFFFFFFF
    return f"{h:08x}"


def expected_proofs(src_bytes: bytes, stdin_bytes: bytes, rc: int, stdout_bytes: bytes):
    memo_key = hashlib.sha256(src_bytes + b"\x00" + stdin_bytes).digest()
    out_sha = hashlib.sha256(stdout_bytes).hexdigest()
    proof_sha = hashlib.sha256(
        memo_key + b"\x00" + struct.pack("<Q", rc) + stdout_bytes
    ).hexdigest()
    return memo_key.hex(), out_sha, proof_sha


def stats_from_ns(samples_ns):
    s = sorted(samples_ns)
    n = len(s)
    mean_ns = sum(s) / n
    def pct(p):
        idx = int(((n - 1) * p) // 100)
        return s[idx]
    return {
        "n": n,
        "min_us": round(s[0] / 1000.0, 3),
        "p50_us": round(pct(50) / 1000.0, 3),
        "p95_us": round(pct(95) / 1000.0, 3),
        "p99_us": round(pct(99) / 1000.0, 3),
        "max_us": round(s[-1] / 1000.0, 3),
        "mean_us": round(mean_ns / 1000.0, 3),
        "min_ns": s[0],
        "p50_ns": pct(50),
        "p95_ns": pct(95),
        "p99_ns": pct(99),
        "max_ns": s[-1],
        "mean_ns": round(mean_ns, 1),
    }


def measure_max_rss_kb(cmd, stdin_bytes=b""):
    p = subprocess.run(
        ["/usr/bin/time", "-v"] + cmd,
        input=stdin_bytes,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    m = re.search(r"Maximum resident set size \(kbytes\):\s*(\d+)", p.stderr.decode("utf-8", "replace"))
    rss = int(m.group(1)) if m else None
    return p.returncode, p.stdout, rss


def bench_subprocess(cmd, stdin_bytes, expected_out, warmup, runs):
    for _ in range(warmup):
        p = subprocess.run(cmd, input=stdin_bytes, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True)
        assert p.stdout.strip().decode() == expected_out, f"mismatch: {p.stdout!r} != {expected_out!r}"
    samples = []
    for _ in range(runs):
        t0 = time.monotonic_ns()
        p = subprocess.run(cmd, input=stdin_bytes, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True)
        dt = time.monotonic_ns() - t0
        assert p.stdout.strip().decode() == expected_out
        samples.append(dt)
    rc, out, rss = measure_max_rss_kb(cmd, stdin_bytes)
    assert rc == 0 and out.strip().decode() == expected_out
    st = stats_from_ns(samples)
    st["peak_rss_kb"] = rss
    st["output_verified"] = out.strip().decode()
    return st


def http_req(method, path, body=None, headers=None):
    url = f"http://127.0.0.1:{PORT}{path}"
    req = urllib.request.Request(url, data=body, method=method, headers=headers or {})
    t0 = time.monotonic_ns()
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            dt = time.monotonic_ns() - t0
            return resp.status, json.loads(resp.read().decode("utf-8")), dt
    except urllib.error.HTTPError as e:
        dt = time.monotonic_ns() - t0
        raw = e.read().decode("utf-8", "replace")
        try:
            data = json.loads(raw)
        except Exception:
            data = {"raw": raw}
        return e.code, data, dt


def run_http_e2e(exp_fnv):
    print("[e2e] starting omega-lambdad on 127.0.0.1:%d pinned to CPU %d" % (PORT, PIN_CPU))
    srv_log = open("/tmp/omega-lambdad-e2e.log", "wb")
    proc = subprocess.Popen(
        [os.path.join(ROOT, "bin/omega-lambdad"), str(PORT), OMC, str(PIN_CPU)],
        stdout=srv_log,
        stderr=srv_log,
    )
    e2e = {"port": PORT, "pin_cpu": PIN_CPU, "checks": []}
    try:
        # Wait for health
        ready = False
        for _ in range(50):
            try:
                st, body, _ = http_req("GET", "/health")
                if st == 200 and body.get("ok"):
                    ready = True
                    break
            except Exception:
                time.sleep(0.05)
        assert ready, "omega-lambdad failed to start"
        e2e["checks"].append({"name": "GET /health", "http_status": 200, "pass": True})

        # 1. Cold POST /invoke (JSON) + independent FIPS SHA-256 verification
        jbody = json.dumps({"code": FNV_OM_SRC, "stdin": PAYLOAD.decode(), "memo": True}).encode()
        st, r1, dt1 = http_req("POST", "/invoke", jbody, {"Content-Type": "application/json"})
        exp_mkey, exp_osha, exp_proof = expected_proofs(
            FNV_OM_SRC.encode(), PAYLOAD, 0, (exp_fnv + "\n").encode()
        )
        assert st == 200 and r1["ok"] is True and r1["memo_hit"] is False, r1
        assert r1["stdout"].strip() == exp_fnv, r1
        assert r1["memo_key_sha256"] == exp_mkey, (r1["memo_key_sha256"], exp_mkey)
        assert r1["output_sha256"] == exp_osha, (r1["output_sha256"], exp_osha)
        assert r1["proof_sha256"] == exp_proof, (r1["proof_sha256"], exp_proof)
        e2e["checks"].append({
            "name": "POST /invoke cold JSON + FIPS SHA-256 parity",
            "http_status": st,
            "pass": True,
            "bin_bytes": r1["bin_bytes"],
            "compile_us": r1["compile_us"],
            "run_us": r1["run_us"],
            "server_total_us": r1["total_us"],
            "http_rtt_us": round(dt1 / 1000.0, 2),
            "proof_sha256": r1["proof_sha256"],
        })

        # 2. Warm OMEGA-MEMO hit over HTTP (measure 50 round trips)
        memo_rtts = []
        for _ in range(50):
            st2, r2, dt2 = http_req("POST", "/invoke", jbody, {"Content-Type": "application/json"})
            assert st2 == 200 and r2["ok"] is True and r2["memo_hit"] is True
            assert r2["proof_sha256"] == exp_proof
            memo_rtts.append(dt2)
        e2e["checks"].append({
            "name": "POST /invoke OMEGA-MEMO hit (50 HTTP calls)",
            "http_status": 200,
            "pass": True,
            "http_rtt_stats": stats_from_ns(memo_rtts),
        })

        # 3. Cold HTTP invocation loop (20 calls with X-Lambda-Memo: 0 + raw .om + X-Lambda-Stdin)
        cold_rtts = []
        raw_hdrs = {
            "Content-Type": "text/plain",
            "X-Lambda-Stdin": "raw-header-stdin-test",
            "X-Lambda-Memo": "0",
        }
        exp_raw_out = expected_fnv1a32(b"raw-header-stdin-test")
        for _ in range(20):
            st3, r3, dt3 = http_req("POST", "/invoke", FNV_OM_SRC.encode(), raw_hdrs)
            assert st3 == 200 and r3["ok"] is True and r3["memo_hit"] is False
            assert r3["stdout"].strip() == exp_raw_out
            cold_rtts.append(dt3)
        e2e["checks"].append({
            "name": "POST /invoke raw .om + X-Lambda-Stdin cold (20 HTTP calls)",
            "http_status": 200,
            "pass": True,
            "http_rtt_stats": stats_from_ns(cold_rtts),
        })

        # 4. Live HTTP 6-Attack Escape Battery against /invoke
        attacks = [
            ("attack1_fs_read", 'om2\nglobal b uchar 64\ntext p "/etc/passwd"\nfn main to int\nfd = fopen p ulong 0 len p int 0 int 0\nif lt fd long 0\nret int 71\nend\nret int 0\nend\n', 71),
            ("attack2_fs_write", 'om2\ntext p "/tmp/pwned"\nfn main to int\nfd = fopen p ulong 0 len p int 577 int 384\nif lt fd long 0\nret int 72\nend\nret int 0\nend\n', 72),
            ("attack3_net_sock", 'om2\nfn main to int\nfd = socknew int 2 int 1 int 0\nif lt fd long 0\nret int 73\nend\nret int 0\nend\n', 73),
            ("attack4_fork_bomb", 'om2\nfn main to int\np = fork\nif lt p long 0\nret int 74\nend\nret int 0\nend\n', 74),
            ("attack5_inf_loop", 'om2\nfn main to int\ns = ulong 0\nwhile true bound 1000000\ns = add s ulong 1\nend\nret int 0\nend\n', 104),
            ("attack6a_int_ovf", 'om2\nfn main to int\na = int 2147483647\nb = add a int 1\nret b\nend\n', 101),
            ("attack6b_oob_mem", 'om2\nfn main to int\nb = new uchar 8 0\ni = ulong 16\nv = get b i\nret int v\nend\n', 103),
        ]
        for aname, asrc, exp_rc in attacks:
            sta, ra, _ = http_req("POST", "/invoke", asrc.encode(), {"X-Lambda-Memo": "0"})
            assert sta == 403 and ra["blocked"] is True and ra["exit_code"] == exp_rc, (aname, sta, ra)
            assert ra["stdout"] == "", (aname, ra)
            if aname == "attack2_fs_write":
                assert not os.path.exists("/tmp/pwned"), "/tmp/pwned was created!"
            e2e["checks"].append({
                "name": f"POST /invoke {aname}",
                "http_status": sta,
                "blocked": True,
                "exit_code": ra["exit_code"],
                "trap": ra["trap"],
                "pass": True,
            })

        # 5. POST /invoke-bft: fault_mode 0 (4/4), 1 (3/4 heal), 2 (fail-closed 409)
        for fm, exp_http, exp_verd, exp_agree in [
            (0, 200, "QUORUM_4_4", 4),
            (1, 200, "QUORUM_3_4_HEALED", 3),
            (2, 409, "NO_QUORUM_HALT", 2),
        ]:
            bbody = json.dumps({"code": FNV_OM_SRC, "stdin": PAYLOAD.decode(), "fault_mode": fm}).encode()
            stb, rb, dtb = http_req("POST", "/invoke-bft", bbody, {"Content-Type": "application/json"})
            assert stb == exp_http and rb["verdict"] == exp_verd and rb["agree"] == exp_agree, (fm, stb, rb)
            if fm == 1:
                assert rb["quarantined_strand"] == 2, rb
            e2e["checks"].append({
                "name": f"POST /invoke-bft fault_mode={fm} ({exp_verd})",
                "http_status": stb,
                "verdict": rb["verdict"],
                "agree": rb["agree"],
                "quarantined_strand": rb["quarantined_strand"],
                "bft_us": rb["bft_us"],
                "http_rtt_us": round(dtb / 1000.0, 2),
                "pass": True,
            })

        # 6. GET /metrics live verification
        stm, rm, _ = http_req("GET", "/metrics")
        assert stm == 200
        assert rm["cold_invocations"] >= 21
        assert rm["memo_hits"] == 50
        assert rm["blocked_attacks"] >= 8  # 7 attacks + 1 BFT halt
        assert rm["bft_invocations"] == 3
        assert rm["bft_quorum_pass"] == 2
        assert rm["bft_healed"] == 1
        assert rm["bft_halts"] == 1
        assert rm["peak_rss_kb"] > 0
        assert rm["cpu_now"] == PIN_CPU
        e2e["metrics_snapshot"] = rm
        e2e["checks"].append({"name": "GET /metrics live counters", "http_status": stm, "pass": True})
        e2e["all_pass"] = True
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
        srv_log.close()
    # Verify port is released
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        assert s.connect_ex(("127.0.0.1", PORT)) != 0, f"port {PORT} still open!"
    return e2e


def main():
    # Strictly pin this benchmark harness + every inherited child to PIN_CPU (no inner taskset wrapper overhead/RSS pollution)
    os.sched_setaffinity(0, {PIN_CPU})
    assert os.sched_getaffinity(0) == {PIN_CPU}, f"affinity mismatch: {os.sched_getaffinity(0)}"

    exp_fnv = expected_fnv1a32(PAYLOAD)
    print(f"[h2h] pinned_cpu={PIN_CPU} payload={PAYLOAD.decode()!r} expected_fnv1a32={exp_fnv}")

    # 1. Run pure-OM-2 lambda-gate on CPU 6
    print("[h2h] running bin/lambda-gate on CPU", PIN_CPU)
    rc_g, out_g, rss_gate = measure_max_rss_kb(
        [os.path.join(ROOT, "bin/lambda-gate"), str(PIN_CPU), OMC]
    )
    assert rc_g == 0, f"lambda-gate rc={rc_g}"
    gate_stdout = out_g.decode("utf-8")
    print(gate_stdout.strip())
    assert "LAMBDA_GATE PASS passed=12" in gate_stdout

    # 2. Run pure-OM-2 lambda-bench on CPU 6 (with /usr/bin/time -v for true RSS)
    print("[h2h] running bin/lambda-bench on CPU", PIN_CPU)
    rc_b, out_b, rss_bench = measure_max_rss_kb(
        [os.path.join(ROOT, "bin/lambda-bench"), str(PIN_CPU), OMC]
    )
    assert rc_b == 0, f"lambda-bench rc={rc_b}"
    bench_txt = out_b.decode("utf-8")
    print(bench_txt.strip())

    om_arms = {}
    meta_line = {}
    for line in bench_txt.splitlines():
        if line.startswith("ARM "):
            parts = line.split()
            name = parts[1]
            kv = dict(p.split("=", 1) for p in parts[2:])
            om_arms[name] = {
                "n": int(kv["n"]),
                "min_ns": int(kv["min_ns"]),
                "p50_ns": int(kv["p50_ns"]),
                "p95_ns": int(kv["p95_ns"]),
                "p99_ns": int(kv["p99_ns"]),
                "max_ns": int(kv["max_ns"]),
                "mean_ns": int(kv["mean_ns"]),
                "min_us": round(int(kv["min_ns"]) / 1000.0, 3),
                "p50_us": round(int(kv["p50_ns"]) / 1000.0, 3),
                "p95_us": round(int(kv["p95_ns"]) / 1000.0, 3),
                "p99_us": round(int(kv["p99_ns"]) / 1000.0, 3),
                "max_us": round(int(kv["max_ns"]) / 1000.0, 3),
                "mean_us": round(int(kv["mean_ns"]) / 1000.0, 3),
            }
        elif line.startswith("OMEGA_LAMBDA_BENCH "):
            for p in line.split()[1:]:
                k, v = p.split("=", 1)
                meta_line[k] = v

    assert meta_line["stdout"] == exp_fnv, f"OM-2 FNV mismatch: {meta_line['stdout']} != {exp_fnv}"
    exp_mkey, exp_osha, exp_proof = expected_proofs(
        FNV_OM_SRC.encode(), PAYLOAD, 0, (exp_fnv + "\n").encode()
    )
    assert meta_line["proof_sha256"] == exp_proof, f"proof mismatch: {meta_line['proof_sha256']} != {exp_proof}"

    # Measure true unpolluted standalone RSS of (a) compiled 904B tenant ELF, (b) omc compiler
    with tempfile.TemporaryDirectory() as td:
        fnv_om = os.path.join(td, "fnv.om")
        fnv_bin = os.path.join(td, "fnv.bin")
        with open(fnv_om, "w") as f:
            f.write(FNV_OM_SRC)
        with open(fnv_om, "rb") as fin:
            p_omc = subprocess.run(
                ["/usr/bin/time", "-v", OMC],
                stdin=fin, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True,
            )
        with open(fnv_bin, "wb") as fout:
            fout.write(p_omc.stdout)
        os.chmod(fnv_bin, 0o700)
        m_omc = re.search(r"Maximum resident set size \(kbytes\):\s*(\d+)", p_omc.stderr.decode("utf-8", "replace"))
        omc_rss_kb = int(m_omc.group(1)) if m_omc else None
        rc_elf, out_elf, tenant_elf_rss_kb = measure_max_rss_kb([fnv_bin], PAYLOAD)
        assert rc_elf == 0 and out_elf.strip().decode() == exp_fnv

    # 3. Python 3 subprocess cold start (direct child inheriting CPU 6, ZERO kernel sandbox)
    print("[h2h] benchmarking Python 3 subprocess on CPU", PIN_CPU)
    py_stats = bench_subprocess(
        ["python3", "-c", PY_FNV_CODE],
        PAYLOAD, exp_fnv, warmup=5, runs=50,
    )

    # 4. Node.js subprocess cold start (direct child inheriting CPU 6, ZERO kernel sandbox)
    print("[h2h] benchmarking Node.js subprocess on CPU", PIN_CPU)
    node_stats = bench_subprocess(
        ["node", "-e", NODE_FNV_CODE],
        PAYLOAD, exp_fnv, warmup=5, runs=50,
    )

    # 5. Docker container cold start (if daemon accessible without sudo)
    docker_py_stats = None
    docker_min_stats = None
    docker_status = "UNAVAILABLE"
    try:
        di = subprocess.run(["docker", "info"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5)
        if di.returncode == 0:
            docker_status = "AVAILABLE_NO_SUDO"
            print("[h2h] benchmarking Docker python:3.12-slim (--network=none --read-only --cpuset-cpus=%d)" % PIN_CPU)
            dcmd_py = [
                "docker", "run", "--rm",
                f"--cpuset-cpus={PIN_CPU}",
                "--network=none", "--read-only",
                "-i", "python:3.12-slim",
                "python3", "-c", PY_FNV_CODE,
            ]
            docker_py_stats = bench_subprocess(dcmd_py, PAYLOAD, exp_fnv, warmup=2, runs=10)
            # Measure inside-container Python process peak RSS
            p_drss = subprocess.run(
                [
                    "docker", "run", "--rm", f"--cpuset-cpus={PIN_CPU}",
                    "--network=none", "--read-only", "-i", "python:3.12-slim",
                    "python3", "-c", PY_FNV_RSS_CODE,
                ],
                input=PAYLOAD, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True,
            )
            mr = re.search(r"MAXRSS_KB=(\d+)", p_drss.stderr.decode())
            docker_py_stats["container_proc_rss_kb"] = int(mr.group(1)) if mr else None
            docker_py_stats["cli_client_rss_kb"] = docker_py_stats.pop("peak_rss_kb")

            print("[h2h] benchmarking Docker ubuntu:24.04 minimal lifecycle (/bin/true)")
            dcmd_min = [
                "docker", "run", "--rm",
                f"--cpuset-cpus={PIN_CPU}",
                "--network=none", "--read-only",
                "ubuntu:24.04", "/bin/true",
            ]
            # Warmup + 10 runs
            for _ in range(2):
                subprocess.run(dcmd_min, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
            msamp = []
            for _ in range(10):
                t0 = time.monotonic_ns()
                subprocess.run(dcmd_min, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
                msamp.append(time.monotonic_ns() - t0)
            docker_min_stats = stats_from_ns(msamp)
    except Exception as ex:
        docker_status = f"ERROR: {ex}"

    # 6. Run live HTTP Server E2E verification on ephemeral port 18610
    http_e2e = run_http_e2e(exp_fnv)

    # Collect versions & binary metadata
    def sh_out(cmd):
        return subprocess.check_output(cmd, text=True).strip()

    bin_info = {}
    for bname in ["omega-lambdad", "lambda-gate", "lambda-bench"]:
        bp = os.path.join(ROOT, "bin", bname)
        with open(bp, "rb") as f:
            raw = f.read()
        bin_info[bname] = {
            "bytes": len(raw),
            "sha256": hashlib.sha256(raw).hexdigest(),
        }

    # Compute speedups honestly
    cold_p50 = om_arms["omega_lambda_cold"]["p50_us"]
    warm_p50 = om_arms["omega_lambda_precompiled_execpure"]["p50_us"]
    memo_p50 = om_arms["omega_lambda_memo_hit"]["p50_us"]
    bft_p50 = om_arms["omega_lambda_bft_3of4_precompiled"]["p50_us"]

    speedups = {
        "python3_vs_omega_cold_p50_x": round(py_stats["p50_us"] / cold_p50, 2),
        "python3_vs_omega_precompiled_p50_x": round(py_stats["p50_us"] / warm_p50, 2),
        "python3_vs_omega_memo_p50_x": round(py_stats["p50_us"] / memo_p50, 2),
        "node_vs_omega_cold_p50_x": round(node_stats["p50_us"] / cold_p50, 2),
        "node_vs_omega_precompiled_p50_x": round(node_stats["p50_us"] / warm_p50, 2),
        "node_vs_omega_memo_p50_x": round(node_stats["p50_us"] / memo_p50, 2),
        "omega_cold_vs_memo_p50_x": round(cold_p50 / memo_p50, 2),
    }
    if docker_py_stats:
        speedups["docker_py_vs_omega_cold_p50_x"] = round(docker_py_stats["p50_us"] / cold_p50, 2)
        speedups["docker_py_vs_omega_precompiled_p50_x"] = round(docker_py_stats["p50_us"] / warm_p50, 2)
        speedups["docker_py_vs_omega_memo_p50_x"] = round(docker_py_stats["p50_us"] / memo_p50, 2)
    if docker_min_stats:
        speedups["docker_min_vs_omega_cold_p50_x"] = round(docker_min_stats["p50_us"] / cold_p50, 2)
        speedups["docker_min_vs_omega_precompiled_p50_x"] = round(docker_min_stats["p50_us"] / warm_p50, 2)

    results = {
        "evidence_label": "MEASURED_DGX_SPARK_GRACE_A64",
        "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "host": {
            "uname": sh_out(["uname", "-a"]),
            "arch": platform.machine(),
            "pinned_cpu": PIN_CPU,
            "pinned_cpu_model": "ARM Cortex-X925 (3.9 GHz, Grace interleaved cluster 0xf83e0)",
            "python_version": sh_out(["python3", "--version"]),
            "node_version": sh_out(["node", "--version"]),
            "docker_version": sh_out(["docker", "--version"]) if docker_status == "AVAILABLE_NO_SUDO" else None,
            "docker_status": docker_status,
        },
        "compiler": {
            "path": OMC,
            "sha256": sh_out(["sha256sum", OMC]).split()[0],
            "omega_mv_commit": sh_out(["git", "-C", os.path.expanduser("~/canon/omega-mv"), "rev-parse", "HEAD"]),
            "omc_peak_rss_kb": omc_rss_kb,
        },
        "binaries": bin_info,
        "workload": {
            "description": "FNV-1a-32 over 39-byte stdin payload -> 8 lowercase hex digits + LF",
            "stdin_payload": PAYLOAD.decode(),
            "expected_stdout": exp_fnv,
            "expected_memo_key_sha256": exp_mkey,
            "expected_output_sha256": exp_osha,
            "expected_proof_sha256": exp_proof,
            "minimal_om_elf_bytes": int(meta_line["minimal_elf_bytes"]),
            "fnv_om_elf_bytes": int(meta_line["fnv_elf_bytes"]),
            "tenant_elf_standalone_rss_kb": tenant_elf_rss_kb,
        },
        "escape_battery_gate": {
            "command": f"taskset -c {PIN_CPU} ./bin/lambda-gate {PIN_CPU}",
            "passed": 12,
            "failed": 0,
            "verdict": "PASS",
            "raw_stdout": gate_stdout,
        },
        "benchmarks": {
            "omega_lambda_cold": {
                **om_arms["omega_lambda_cold"],
                "sandbox": "Landlock ABI-3 + seccomp-BPF (5 syscalls) + 7 prlimit64 + FIPS SHA-256 proof",
                "daemon_peak_rss_kb": int(meta_line["peak_rss_kb"]),
                "bench_proc_rss_kb": rss_bench,
                "transient_omc_rss_kb": omc_rss_kb,
                "tenant_elf_bytes": int(meta_line["fnv_elf_bytes"]),
                "output_verified": meta_line["stdout"],
            },
            "omega_lambda_precompiled_execpure": {
                **om_arms["omega_lambda_precompiled_execpure"],
                "sandbox": "Landlock ABI-3 + seccomp-BPF (5 syscalls) + 7 prlimit64 + FIPS SHA-256 proof (fresh per call)",
                "daemon_peak_rss_kb": int(meta_line["peak_rss_kb"]),
                "tenant_elf_rss_kb": tenant_elf_rss_kb,
                "tenant_elf_bytes": int(meta_line["fnv_elf_bytes"]),
                "output_verified": meta_line["stdout"],
            },
            "omega_lambda_memo_hit": {
                **om_arms["omega_lambda_memo_hit"],
                "sandbox": "OMEGA-MEMO content-addressed SHA-256(src||0x00||stdin) verified cache hit",
                "daemon_peak_rss_kb": int(meta_line["peak_rss_kb"]),
                "output_verified": meta_line["stdout"],
            },
            "omega_lambda_bft_3of4_precompiled": {
                **om_arms["omega_lambda_bft_3of4_precompiled"],
                "sandbox": "4x fresh execpure Landlock/seccomp sandboxes + 4x FIPS SHA-256 3-of-4 BFT quorum",
                "daemon_peak_rss_kb": int(meta_line["peak_rss_kb"]),
                "output_verified": meta_line["stdout"],
            },
            "python3_subprocess": {
                **py_stats,
                "sandbox": "NONE (unrestricted host process, zero kernel isolation, no proof)",
            },
            "node_subprocess": {
                **node_stats,
                "sandbox": "NONE (unrestricted host process, zero kernel isolation, no proof)",
            },
            "docker_python_slim": (
                {
                    **docker_py_stats,
                    "sandbox": "Docker namespaces + cgroups + default seccomp + --network=none --read-only (no execution proof)",
                }
                if docker_py_stats
                else None
            ),
            "docker_ubuntu_minimal_true": (
                {
                    **docker_min_stats,
                    "sandbox": "Docker namespaces + cgroups + --network=none --read-only (empty /bin/true lifecycle floor)",
                }
                if docker_min_stats
                else None
            ),
        },
        "speedups": speedups,
        "http_e2e": http_e2e,
    }

    out_path = os.path.join(ROOT, "docs/evidence/results.json")
    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    with open(out_path, "w") as f:
        json.dump(results, f, indent=2)
    print(f"[h2h] wrote {out_path}")
    print(json.dumps({"speedups": speedups, "metrics": http_e2e["metrics_snapshot"]}, indent=2))


if __name__ == "__main__":
    main()
