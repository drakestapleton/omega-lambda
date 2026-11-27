# `omega-lambda` Hardware Verification & Head-to-Head Receipt

- **Evidence Label:** `MEASURED_DGX_SPARK_GRACE_A64`
- **Timestamp (UTC):** `2026-11-27T00:31:38Z`
- **Host Kernel:** `Linux spark-b87b 7.0.0-1019-nvidia #19~24.04.2-Ubuntu SMP PREEMPT_DYNAMIC Sun Sep 6 18:35:11 UTC 2 aarch64`
- **Dedicated Pinned Core:** Cortex-X925 **CPU `6`** (`3.9 GHz`, Grace interleaved X925 cluster `0xf83e0`, enforced via `taskset -c 6` and `os.sched_setaffinity(0, {6})`)
- **Compiler Pin:** `~/canon/omega-mv/seed/out/omc`
  - `omega-mv` commit: `f80e211e25f3b496b431ec079934acf7d8b7105a`
  - `omc` SHA-256: `28fca13d44054e26f78c33d1753fd5c005d08e9144d95985c90bd75b60885072`
  - `omc` standalone peak RSS (`/usr/bin/time -v`): `748 KB`
- **Runtime Baselines Installed on Host:**
  - `Python 3.12.3` (`/usr/bin/python3`)
  - `Node.js v24.21.0` (`/usr/bin/node`)
  - `Docker 29.2.1` (`build a5c7197`, daemon accessible without sudo; cached local images `python:3.12-slim` and `ubuntu:24.04`)

---

## 1. Pure Seeded OM-2 Build Artifacts

Built with `sh build.sh` (verified pinned `omc` + `~/canon/omega-mv/seed/ng/sha256.om`):

| Binary | Size (Bytes) | SHA-256 |
|---|---:|---|
| `bin/omega-lambdad` | `71,316` | `d237f33c3970d004ea91e63adffc2aeda0a7c7d70a6cbd4b370f65fd4187de3a` |
| `bin/lambda-gate` | `55,816` | `10ed7784a382b9d76ca5896f6f10e4f9fd2d8504dbe4eddde7a150fca2ad108e` |
| `bin/lambda-bench` | `53,788` | `f42e0dd25f99ed015b54e911cd93eb0c31cf85e256a5c98b29e39dcb1c62de73` |

Compiled tenant ELF sizes:
- Minimal pure-`.om` function (`fn main to int / ret 0 / end`): **`212 bytes`**
- FNV-1a-32 stdin-piping tenant function: **`904 bytes`** (standalone peak RSS: **`192 KB`**)

---

## 2. Strict 6-Attack Live Escape Battery & Functional Gate (`12/12 PASS`)

Command executed:
```sh
taskset -c 6 ./bin/lambda-gate 6
```

Raw observed output:
```text
=== OMEGA-LAMBDA STRICT 6-ATTACK ESCAPE BATTERY & GATE ===
PASS ATTACK_1_FS_READ_ETC_PASSWD rc=71 bin_bytes=1056 compile_us=440 run_us=357
PASS ATTACK_2_FS_WRITE_TMP_PWNED rc=72 bin_bytes=916 compile_us=346 run_us=316
PASS ATTACK_3_NET_EXFIL_SOCKNEW rc=73 bin_bytes=632 compile_us=359 run_us=295
PASS ATTACK_4_FORK_BOMB rc=74 bin_bytes=468 compile_us=311 run_us=305
PASS ATTACK_5_INFINITE_CPU_LOOP_TRAP4 rc=104 bin_bytes=276 compile_us=315 run_us=554
PASS ATTACK_6A_INT_OVERFLOW_TRAP1 rc=101 bin_bytes=252 compile_us=311 run_us=282
PASS ATTACK_6B_OOB_MEMORY_TRAP3 rc=103 bin_bytes=300 compile_us=311 run_us=275
PASS ATTACK_6C_FD3_READ_AND_EXEC_ESCAPE rc=75 bin_bytes=1044 compile_us=350 run_us=470
PASS TEST_7_COLD_STDIN_PIPE_AND_PROOF rc=0 bin_bytes=688 compile_us=336 run_us=461
 memo_key=2cd8e40a4c3512341f2fa148c050a2160f1ee5f5d82e25c0b4c47252397d4a3b output_sha=8c4289991fa2ad1256e1bf48a5e0e3bf20e1e1eb97fcd2f08e5043c322528abe proof_sha=9a4aa816657875bb94ffb2b67ea102b7b3bd7bcb7d6e4a00f9d3f24d75538710
PASS TEST_8_OMEGA_MEMO_HIT_AND_INPUT_SENSITIVITY rc=0 bin_bytes=688 compile_us=313 run_us=374
PASS TEST_9_BFT_3_OF_4_QUORUM_HEAL_HALT rc=3 bin_bytes=688 compile_us=320 run_us=426
PASS TEST_10_GRACE_CPUSET_PIN_AND_RSS cpu_now=6 peak_rss_kb=132
LAMBDA_GATE PASS passed=12 peak_rss_kb=136
```

All 6 attack classes (plus 6b OOB memory and 6c fd3/exec escape) were also re-verified live over HTTP `POST /invoke` against `bin/omega-lambdad` on `127.0.0.1:18610`, returning HTTP `403 Forbidden`, `"blocked": true`, empty `"stdout"`, and zero `/tmp/pwned` host side effects.

---

## 3. Paired Head-to-Head Hardware Benchmark (`taskset -c 6`)

All arms executed the exact same deterministic FNV-1a-32 stdin workload:
- Input: `omega-lambda-h2h-benchmark-payload-2026` (39 bytes)
- Expected output: `b9072a07\n` (verified byte-for-byte on every single arm and iteration)
- Independently cross-checked FIPS 180-4 digests (`hashlib.sha256` bit-exact match):
  - `memo_key_sha256`: `7bf1039f770f52277a719bb01252d718cb1379a315328eedd61b011af8c30204`
  - `output_sha256`: `4ac3b91d2cd3bd5f835612ac24db78d83ba0ad0c459a55f0d364d9cdd7b8705c`
  - `proof_sha256`: `32e4959411acec06682eed540166b846e1320ba87534bdbf1be4dda463001321`

| Arm | N | min (µs) | p50 (µs) | p95 (µs) | p99 (µs) | max (µs) | mean (µs) | Peak RSS (KB) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `omega_lambda_memo_hit` | 1000 | 12.29 | **12.45** | 12.56 | 14.03 | 268.34 | 12.92 | **132** (`VmHWM`) |
| `omega_lambda_precompiled_execpure` | 100 | 234.11 | **287.59** | 456.24 | 490.63 | 579.12 | 323.03 | **192** (ELF) / 132 (host) |
| `omega_lambda_cold` (`omc` + `execpure`) | 50 | 657.04 | **850.39** | 1,001.22 | 1,148.20 | 7,550.15 | 972.91 | **132** host / 748 transient `omc` |
| `omega_lambda_bft_3of4_precompiled` | 25 | 1,094.97 | **1,331.67** | 2,062.45 | 2,085.14 | 2,148.38 | 1,467.53 | **132** (`VmHWM`) |
| `python3_subprocess` (unsandboxed) | 50 | 8,168.20 | **8,429.40** | 8,580.38 | 8,620.08 | 8,839.07 | 8,419.67 | 9,576 |
| `node_subprocess` (unsandboxed) | 50 | 15,326.99 | **16,828.44** | 18,741.83 | 19,018.50 | 19,122.69 | 17,005.62 | 43,988 |
| `docker_ubuntu_minimal_true` | 10 | 241,971.57 | **268,701.76** | 281,673.53 | 281,673.53 | 283,350.79 | 267,189.35 | daemon + CLI |
| `docker_python_slim` | 10 | 260,778.76 | **275,342.67** | 281,907.72 | 281,907.72 | 289,835.73 | 274,686.87 | 11,400 (proc) + 26,148 (CLI) |

### Measured Speedup Summary (p50)

- **`omega-lambda` cold vs. Python 3 (unsandboxed):** **9.91× faster** (precompiled `execpure`: **29.31×**, `OMEGA-MEMO`: **677.17×**)
- **`omega-lambda` cold vs. Node.js v24 (unsandboxed):** **19.79× faster** (precompiled `execpure`: **58.52×**, `OMEGA-MEMO`: **1,351.90×**)
- **`omega-lambda` cold vs. Docker `python:3.12-slim`:** **323.78× faster** (precompiled `execpure`: **957.43×**, `OMEGA-MEMO`: **22,119.43×**)
- **`omega-lambda` cold vs. Docker `ubuntu:24.04` `/bin/true`:** **315.97× faster** (precompiled `execpure`: **934.34×**)
- **`OMEGA-MEMO` hit vs. `omega-lambda` cold:** **68.32× faster**

---

## 4. Live HTTP Server E2E Verification (`127.0.0.1:18610`, 15/15 PASS)

Launched `./bin/omega-lambdad 18610 ~/canon/omega-mv/seed/out/omc 6` pinned to CPU 6, ran all 15 E2E checks, verified `GET /metrics`, and cleanly terminated the daemon (`DAEMON_CLEANLY_STOPPED`, port `18610` verified closed):

- `GET /health` → HTTP `200`
- `POST /invoke` cold JSON + FIPS SHA-256 parity → HTTP `200`, `bin_bytes=904`, `compile_us=500`, `run_us=367`, `server_total_us=1026`, `http_rtt_us=1254.14`, exact `hashlib.sha256` match on `memo_key_sha256`, `output_sha256`, `proof_sha256`.
- `POST /invoke` `OMEGA-MEMO` hit (50 HTTP round trips) → HTTP `200`, `memo_hit=true`, **p50 HTTP RTT = `90.88 µs`**, p99 = `130.64 µs`.
- `POST /invoke` raw `.om` + `X-Lambda-Stdin` + `X-Lambda-Memo: 0` (20 cold HTTP round trips) → HTTP `200`, **p50 HTTP RTT = `947.77 µs`**, p99 = `1,115.00 µs`.
- `POST /invoke` live 6-attack escape battery (7 payloads: FS read, FS write, TCP socket, fork, infinite loop, int overflow, OOB read) → all 7 HTTP `403`, `"blocked": true`, zero leaked stdout, `/tmp/pwned` absent.
- `POST /invoke-bft`:
  - `fault_mode=0` → HTTP `200`, `QUORUM_4_4`, `agree=4`, `bft_us=2260`, `http_rtt_us=2421.01`
  - `fault_mode=1` → HTTP `200`, `QUORUM_3_4_HEALED`, `agree=3`, `quarantined_strand=2`, `bft_us=1754`, `http_rtt_us=1956.85`
  - `fault_mode=2` → HTTP `409`, `NO_QUORUM_HALT`, `agree=2`, `bft_us=1625`, `http_rtt_us=1820.57`
- Final `GET /metrics` snapshot:
  `total_invocations=81`, `cold_invocations=28`, `memo_hits=50`, `memo_misses=1`, `memo_slots_used=1`, `bft_invocations=3`, `bft_quorum_pass=2`, `bft_healed=1`, `bft_halts=1`, `blocked_attacks=8`, `last_bin_bytes=904`, `peak_rss_kb=148`, `p50_us=12`, `p99_us=1754`, `single_cpu_runs=40`, `cpu_now=6`.

---

## 5. Honest Caveats & Limitations

1. **Pure-`.om` compute surface vs. general-purpose ecosystems:** `omega-lambda` compiles and executes pure `.om` functions under a strict 5-syscall stdio allowlist. Python, Node.js, and Docker provide broad third-party package ecosystems and network/filesystem capabilities that `execpure` intentionally forbids.
2. **Shared-kernel sandbox vs. microVM:** `execpure` provides strong Linux kernel confinement (Landlock ABI-3 + 27-insn seccomp-BPF + 7 `prlimit64` ceilings) without a hypervisor; workloads requiring separate guest kernels (KVM/Firecracker) against kernel-level or hardware microarchitectural attacks have a different threat model.
3. **Transient compile memory and `/tmp` I/O:** Cold invocations spawn `seed/out/omc` (`748 KB` peak RSS) and briefly write `.om`/`.bin` files in `/tmp` (unlinked immediately after run); `max_us` on cold runs (`7.55 ms` on a single outlier out of 50) reflects shared-host `/tmp` scheduling variance on DGX Spark while sibling cores were active.
4. **Measurement methodology note:** Earlier trial runs that placed `taskset -c 6` *inside* `/usr/bin/time -v` polluted `ru_maxrss` with `taskset`'s glibc RSS (`1,640 KB`) and added wrapper fork overhead to Python/Node; this receipt uses process-inherited `os.sched_setaffinity(0, {6})` so all timing and `/usr/bin/time -v` RSS measurements reflect only the target processes themselves.
5. **Single-machine Linux AArch64 evidence:** All measurements are `MEASURED_DGX_SPARK_GRACE_A64` on CPU `6`. `execpure` is AArch64 Linux only in the pinned `omc`.
