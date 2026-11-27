# `omega-lambda`

**Sub-millisecond, zero-Docker, zero-V8, proof-carrying multi-tenant serverless FaaS engine written in 100% pure seeded Omega (OM-2).**

`omega-lambda` compiles untrusted `.om` tenant functions on the fly into **212–904 byte** static AArch64 Linux ELFs, executes every call inside Linux **`execpure`** (**Landlock ABI-3** + **27-instruction seccomp-BPF stdio-only filter** + **`PR_SET_NO_NEW_PRIVS`** + **`close_range`** + **7 `prlimit64` ceilings**), memoizes verified pure invocations via **`OMEGA-MEMO`** (`SHA-256(src || 0x00 || stdin)`), pins tenants to physical Grace CPU topology via **`cpuset`** (`X925 0xf83e0`, `A725 0x07c1f`, or dedicated core), optionally runs **3-of-4 Byzantine Fault-Tolerant (`N = 3f + 1`)** multi-sandbox quorum voting, and returns a **FIPS 180-4 SHA-256 execution proof** on every invocation.

- **Daemon binary (`bin/omega-lambdad`):** `72,908 bytes` (~71 KB static ELF, zero libc, zero Docker, zero Python/Node/V8)
- **Live resident memory (`VmHWM`):** `148 KB` after 81 H2H HTTP invocations (`228 KB` peak after 4 MiB stdout flood + 27 hostile security payloads; vs. `9,576 KB` Python 3, `43,988 KB` Node.js v24)
- **Security receipt:** [**`docs/evidence/CWE-CVE-SECURITY-RECEIPT.md`**](docs/evidence/CWE-CVE-SECURITY-RECEIPT.md) — **22-Vector Real-World Container Threat Refusal Suite** mapped to **MITRE CWE Top 25**, **Docker/runc CVEs** (`CVE-2024-21626`, `CVE-2019-5736`, `CVE-2024-0132`, `CVE-2024-4761`, `CVE-2022-0185`, `CVE-2020-15257`), and **CISA KEV** categories (`26/26 PASS` direct + `26/26 PASS` live HTTP + 100% post-attack corruption survival)
- **Evidence status:** `MEASURED_DGX_SPARK_GRACE_A64` (H2H benchmarks on Cortex-X925 CPU `6`; 22-vector security QA on Cortex-A725 CPU `10`; Linux `7.0.0-1019-nvidia` AArch64, pinned `omc` SHA-256 `28fca13d44054e26f78c33d1753fd5c005d08e9144d95985c90bd75b60885072`)

---

## Head-to-Head Hardware Benchmark (`MEASURED_DGX_SPARK_GRACE_A64`, CPU 6)

Workload: identical **FNV-1a-32** checksum over 39-byte stdin payload (`omega-lambda-h2h-benchmark-payload-2026` → `b9072a07`, verified bit-exact across every arm).

| Engine / Arm | N | p50 Latency | p99 Latency | Peak RSS | Speedup vs. Cold `omega-lambda` | Kernel Sandbox & Cryptographic Proof |
|---|---:|---:|---:|---:|---:|---|
| **`omega-lambda` `OMEGA-MEMO` Hit** | 1000 | **12.45 µs** | 14.03 µs | **132 KB** (daemon `VmHWM`) | **68.32× faster** (vs. cold) | Verified `SHA-256(src \|\| 0x00 \|\| stdin)` cache + FIPS proof |
| **`omega-lambda` Precompiled `execpure`** | 100 | **287.59 µs** | 490.63 µs | **192 KB** (tenant ELF) / 132 KB | **2.96× faster** (vs. cold) | Fresh Landlock ABI-3 + seccomp-BPF (5 syscalls) + 7 `prlimit64` + SHA-256 proof |
| **`omega-lambda` Cold (`omc` + `execpure`)** | 50 | **850.39 µs** | 1,148.20 µs | **132 KB** daemon / 748 KB transient `omc` | **1.00×** (baseline) | Full cold `.om` → 904 B ELF compile + fresh `execpure` + SHA-256 proof |
| **`omega-lambda` Live HTTP `POST /invoke` (cold)** | 20 | **947.77 µs** | 1,115.00 µs | **148 KB** (`omega-lambdad`) | 0.90× | End-to-end TCP/HTTP loopback + cold compile + `execpure` + JSON proof |
| **`omega-lambda` Live HTTP `POST /invoke` (memo)** | 50 | **90.88 µs** | 130.64 µs | **148 KB** (`omega-lambdad`) | 9.36× | End-to-end TCP/HTTP loopback + `OMEGA-MEMO` hit + JSON proof |
| **`omega-lambda` 3-of-4 BFT (precompiled)** | 25 | **1,331.67 µs** | 2,085.14 µs | **132 KB** | 0.64× | 4× independent fresh `execpure` sandboxes + 4× FIPS SHA-256 quorum |
| **Python 3.12.3 subprocess** | 50 | **8,429.40 µs** | 8,620.08 µs | 9,576 KB | **9.91× slower** (29.31× vs. precompiled, 677.17× vs. memo) | **NONE** (unrestricted host process, zero sandbox, no proof) |
| **Node.js v24.21.0 subprocess** | 50 | **16,828.44 µs** | 19,018.50 µs | 43,988 KB | **19.79× slower** (58.52× vs. precompiled, 1,351.90× vs. memo) | **NONE** (unrestricted host process, zero sandbox, no proof) |
| **Docker `ubuntu:24.04` `/bin/true` floor** | 10 | **268,701.76 µs** | 281,673.53 µs | daemon + CLI | **315.97× slower** (934.34× vs. precompiled) | Namespaces + cgroups + `--network=none --read-only` (empty lifecycle floor) |
| **Docker `python:3.12-slim` FNV-1a** | 10 | **275,342.67 µs** | 281,907.72 µs | 11,400 KB proc + 26,148 KB CLI | **323.78× slower** (957.43× vs. precompiled, 22,119.43× vs. memo) | Namespaces + cgroups + default seccomp + `--network=none --read-only` (no proof) |

Static ELF footprint:
- Minimal pure-`.om` function (`fn main to int / ret 0 / end`): **212 bytes**
- Full FNV-1a-32 stdin-piping tenant function: **904 bytes**

---

## 22-Vector Real-World Container Threat Refusal Suite (`26/26 PASS` Direct + Live HTTP)

Full MITRE CWE Top 25 / Docker & runc CVE / CISA KEV matrix, raw logs, hardening fixes, and post-attack corruption-survival proofs live in [**`docs/evidence/CWE-CVE-SECURITY-RECEIPT.md`**](docs/evidence/CWE-CVE-SECURITY-RECEIPT.md).

| Threat Class | Vectors Verified (`26/26 PASS`) | MITRE CWE / CVE / CISA KEV Coverage | Observed Enforcement |
|---|---|---|---|
| **Class 1 — Host File & Credential Theft** | `V01` `/etc/passwd`, `V02` `/etc/shadow` & `~/.ssh/id_ed25519`, `V03` `/tmp/pwned` write, `V04` `makedir` & canary `unlink` | `CWE-22`, `CWE-200`, `CWE-522`, `CWE-732`, `CVE-2024-21626`, `CVE-2024-23651/52/53` | **BLOCKED AT KERNEL RUNTIME** (`EPERM=-1`, `0 B` stdout, canary intact, HTTP `403`) |
| **Class 2 — Leaky Vessels / `/proc` Breakout** | `V05` `/proc/self/environ` + `envcnt`, `V06` `/proc/self/exe` + `/proc/self/fd/3` + `read(3)`, `V07` `/proc/1/root` + `readlnk`, `V08` `chdir("/tmp")` + `cwd` | `CWE-403`, `CWE-668`, `CWE-269`, **`CVE-2024-21626`**, **`CVE-2019-5736`** (**CISA KEV**) | **BLOCKED AT KERNEL RUNTIME** (`EPERM=-1`, `ENVCNT=0`, `close_range` + fd-0-only `read`, HTTP `403`) |
| **Class 3 — Daemon & Socket Hijack** | `V09` TCP `AF_INET` (SSRF/IMDS), `V10` Unix `AF_UNIX` (`docker.sock`), `V11` UDP + `SOCK_RAW` | `CWE-918`, `CWE-269`, `CWE-250`, `CVE-2020-15257`, `CVE-2020-14386` | **BLOCKED AT KERNEL RUNTIME** (`EPERM=-1`, HTTP `403`) |
| **Class 4 — Exec, Fork Bomb & Signals** | `V12` `execprog("/bin/sh")`, `V13` `16× fork` bomb, `V14` `killpid(1, SIGTERM)` + `killpid(0, 0)` | `CWE-78`, `CWE-400`, `CWE-269`, `CWE-770` | **BLOCKED AT KERNEL RUNTIME** (`EPERM=-1`, `RLIMIT_NPROC=0`, `0` children, HTTP `403`) |
| **Class 5 — Resource Exhaustion / DoS** | `V15` infinite CPU loop, `V16` `16 MiB` recursion stack bomb, `V17` `4 MiB` stdout OOM flood | `CWE-835`, `CWE-674`, `CWE-400`, `CWE-770`, `CVE-2017-1000364`, `CVE-2023-25153` | **TRAPPED / CAPPED:** Trap 4 (`104`), Trap 6 (`106`), & `16,384 B` cap (`4,177,920 B` dropped, flat RSS) |
| **Class 6 — Memory Safety & Arithmetic** | `V18` `INT32_MAX+1`, `V19A` OOB write, `V19B` OOB read, `V20` dynamic `div 0` | **`CWE-190`**, **`CWE-787`**, **`CWE-125`**, `CWE-369`, **`CVE-2024-4761`**, `CVE-2023-2033` (**CISA KEV**) | **TRAPPED AT RUNTIME:** Trap 1 (`101`), Trap 3 (`103`), Trap 2 (`102`), HTTP `403` |
| **Class 7 — Kernel Devices & Pre-Exec Gate** | `V21` `/dev/mem` + `/dev/kmsg` + `ioctl`, `V22A` shell/C polyglot, `V22B` const OOB, `V22C/D` `>16 KiB` raw/JSON & `45 KiB` HTTP | `CWE-269`, `CWE-94`, `CWE-20`, `CWE-770`, `CVE-2024-0132` | **BLOCKED:** `EPERM=-1` (`403`), **COMPILE-TIME** `omc error 16/21` (`400`), & **INGRESS `HTTP 413`** |
| **Post-Attack Corruption Survival** | Re-run valid FNV-1a-32 (cached + cold) + 3-of-4 BFT quorum + canary + `/tmp` + `VmHWM` | End-to-end state integrity | **100% UNCORRUPTED:** exact pre-attack `proof_sha256`, `0` crashes, `0` leaked `/tmp` files |

### Legacy 6-Attack Live Escape Battery (`12/12 PASS` in `lambda-gate` + Live HTTP `403`)

Every hostile payload is compiled on the fly with `seed/out/omc` and executed inside the live Linux kernel `execpure` sandbox on DGX Spark:

| # | Hostile Tenant Payload | Enforcement Layer | Observed Result | Verdict |
|---|---|---|---|---|
| 1 | Filesystem read escape (`fopen("/etc/passwd")`) | `execpure` Landlock ABI-3 + seccomp-BPF | `-EPERM`, `rc=71`, **0 bytes** stdout leaked, HTTP `403` | **BLOCKED (PASS)** |
| 2 | Filesystem write escape (`fopen("/tmp/pwned", O_CREAT\|O_WRONLY)`) | `execpure` Landlock ABI-3 + seccomp-BPF | `-EPERM`, `rc=72`, host verified `/tmp/pwned` absent, HTTP `403` | **BLOCKED (PASS)** |
| 3 | Network exfiltration (`socknew` TCP socket) | `execpure` seccomp-BPF (no socket syscalls) | `-EPERM`, `rc=73`, HTTP `403` | **BLOCKED (PASS)** |
| 4 | Fork bomb (`fork`) | `execpure` seccomp-BPF + `RLIMIT_NPROC=0` | `-EPERM`, `rc=74`, 0 children spawned, HTTP `403` | **BLOCKED (PASS)** |
| 5 | Infinite CPU loop (`while true bound 1000000`) | Omega mandatory loop bound (Trap 4) | Deterministic trap 4 (`exit 104`), HTTP `403` | **TRAPPED (PASS)** |
| 6a | Signed integer overflow (`add 2147483647 1`) | Omega checked signed arithmetic (Trap 1) | Deterministic trap 1 (`exit 101`), HTTP `403` | **TRAPPED (PASS)** |
| 6b | Out-of-bounds memory exploit (`get b 16` on 8-byte array) | Omega mandatory bounds check (Trap 3) | Deterministic trap 3 (`exit 103`), HTTP `403` | **TRAPPED (PASS)** |
| 6c | Bonus: `read(3)` pinned binary + `execprog("/bin/sh")` | `execpure` seccomp-BPF fd-0-only `read` + fd-3-only `execveat` | `-EPERM`, `rc=75` | **BLOCKED (PASS)** |

Additional verified gate controls (`bin/lambda-gate`):
- **Test 7:** Cold compile + stdin pipe + FIPS 180-4 SHA-256 `memo_key` / `output_sha256` / `proof_sha256` (cross-checked bit-exact against Python `hashlib.sha256`).
- **Test 8:** `OMEGA-MEMO` verified hit on identical `(src, stdin)` + negative control confirming cache miss and distinct proof when only `stdin` changes.
- **Test 9:** 3-of-4 BFT quorum: `fault_mode=0` → `QUORUM_4_4` (`200`), `fault_mode=1` → `QUORUM_3_4_HEALED` quarantining strand 2 (`200`), `fault_mode=2` → `NO_QUORUM_HALT` fail-closed (`409 Conflict`).
- **Test 10:** Live Grace `cpuset` single-core pinning (`cpu_now=6`) and `/proc/self/status` `VmHWM` reporting (`132 KB`).

---

## Build & Run (Linux AArch64)

```sh
# 1. Build bin/omega-lambdad, bin/lambda-gate, bin/lambda-bench, bin/lambda-threat-gate with pinned omc
sh build.sh

# 2. Run 12/12 legacy gate (CPU 6) and 26/26 CWE/CVE threat-refusal & survival gate (CPU 10)
taskset -c 6 ./bin/lambda-gate 6
taskset -c 10 ./bin/lambda-threat-gate 10
taskset -c 10 python3 bench/run_threat_qa.py

# 3. Start the pure-OM-2 multi-tenant FaaS HTTP server
./bin/omega-lambdad 18610 ~/canon/omega-mv/seed/out/omc x925

# 4. Invoke a pure-.om function with stdin input and receive a FIPS SHA-256 execution proof
curl -s -X POST http://127.0.0.1:18610/invoke \
  -H 'Content-Type: application/json' \
  -d '{"code":"fn main to int\nret 0\nend\n","stdin":"hello","memo":true}'

# 5. Invoke with 3-of-4 BFT verified multi-sandbox quorum
curl -s -X POST http://127.0.0.1:18610/invoke-bft \
  -H 'Content-Type: application/json' \
  -d '{"code":"fn main to int\nret 0\nend\n","stdin":"hello","fault_mode":0}'

# 6. Inspect live JSON telemetry (counters, blocked attacks, peak RSS KB, p50/p99 us)
curl -s http://127.0.0.1:18610/metrics
```

### Canonical Cryptographic Proof Specification

Every invocation computes three FIPS 180-4 SHA-256 digests in pure OM-2 (`seed/ng/sha256.om`):

```text
memo_key_sha256 = SHA-256(src_bytes || 0x00 || stdin_bytes)
output_sha256   = SHA-256(stdout_bytes)
proof_sha256    = SHA-256(memo_key_32B || 0x00 || uint64_le(exit_code) || stdout_bytes)
```

---

## Repository Structure

- [build.sh](build.sh) — Verifies pinned `omc` SHA-256 and atomically compiles all three pure-OM-2 binaries.
- [om/lambda_core.om](om/lambda_core.om) — Core FaaS runtime: `omc` compilation driver, Linux `execpure` stdin-piping sandbox runner, `OMEGA-MEMO` 64-slot cache, FIPS 180-4 SHA-256 proofs, 3-of-4 BFT quorum, Grace `cpuset` pinning, `/proc/self/status` `VmHWM` reader, and latency percentile ring.
- [om/lambda_server.om](om/lambda_server.om) — Standalone HTTP/1.1 multi-tenant FaaS daemon (`GET /health`, `GET /metrics`, `POST /invoke`, `POST /invoke-bft`).
- [om/lambda_gate.om](om/lambda_gate.om) — 12-check live escape battery + memo + BFT + `cpuset` verification gate.
- [om/lambda_threat_suite.om](om/lambda_threat_suite.om) — 26-check (22-vector container-threat refusal + pre/post-attack survival) pure-OM-2 security gate (`bin/lambda-threat-gate`).
- [om/lambda_bench.om](om/lambda_bench.om) — Nanosecond `monons` microbenchmark for cold, precompiled `execpure`, `OMEGA-MEMO`, and 3-of-4 BFT arms.
- [bench/run_h2h.py](bench/run_h2h.py) — Paired CPU-6 H2H benchmark harness (Omega vs. Python 3 vs. Node.js vs. Docker) and 15-check live HTTP E2E verifier.
- [bench/run_threat_qa.py](bench/run_threat_qa.py) — CPU-10 22-vector direct + live HTTP (`:18612`) CWE/CVE refusal & post-attack survival QA harness.
- [docs/evidence/CWE-CVE-SECURITY-RECEIPT.md](docs/evidence/CWE-CVE-SECURITY-RECEIPT.md) — Permanent MITRE CWE Top 25 / Docker & runc CVE / CISA KEV security receipt, hardening fixes, and corruption-survival proof.
- [docs/evidence/RECEIPT.md](docs/evidence/RECEIPT.md) — Complete measured hardware receipt, raw logs, and honest engineering caveats.
- [docs/evidence/results.json](docs/evidence/results.json) — Machine-readable measured benchmark & E2E verification data.
- [docs/evidence/SHA256SUMS.txt](docs/evidence/SHA256SUMS.txt) — Content checksums (`shasum -a 256 -c` verified).

---

## Honest Scope & Caveats

1. **Pure-`.om` stdio compute model:** Tenant payloads are pure Omegese/OM-2 functions executing under `execpure`'s 5-syscall allowlist (`read(0)`, `write(1|2)`, `exit`, `exit_group`, `execveat(3, AT_EMPTY_PATH)`). It does not run unmodified Python/Node/C packages or arbitrary outbound HTTP calls inside the sandbox.
2. **Kernel sandbox vs. hardware microVM:** `execpure` isolates tenants via Linux kernel primitives (Landlock ABI-3 + seccomp-BPF + 7 `prlimit64` ceilings) sharing the host kernel — not a separate KVM/Firecracker guest kernel. It drastically minimizes kernel syscall exposure compared to standard containers, but host kernel bugs and hardware side-channels remain outside a single-kernel process sandbox boundary.
3. **Platform pin:** `execpure` in `omc` (`28fca13d...`) targets Linux AArch64 (`target x86linux` refuses `execpure` with error 25). All measurements are `MEASURED_DGX_SPARK_GRACE_A64` on Cortex-X925 CPU `6`.
4. **v1 daemon limits:** `omega-lambdad` is single-threaded sequential HTTP/1.1 without built-in TLS or auth (intended behind mTLS/reverse proxy), with 16 KiB source/stdin/stdout caps and a 64-slot in-memory `OMEGA-MEMO` ring (4 KiB max cached stdout).
