# `omega-lambda`

**Sub-millisecond, zero-Docker, zero-V8, proof-carrying multi-tenant serverless FaaS engine written in 100% pure seeded Omega (OM-2).**

`omega-lambda` compiles untrusted `.om` tenant functions on the fly into **212–904 byte** static AArch64 Linux ELFs, executes every call inside Linux **`execpure`** (**Landlock ABI-3** + **27-instruction seccomp-BPF stdio-only filter** + **`PR_SET_NO_NEW_PRIVS`** + **`close_range`** + **7 `prlimit64` ceilings**), memoizes verified pure invocations via **`OMEGA-MEMO`** (`SHA-256(src || 0x00 || stdin)`), pins tenants to physical Grace CPU topology via **`cpuset`** (`X925 0xf83e0`, `A725 0x07c1f`, or dedicated core), optionally runs **3-of-4 Byzantine Fault-Tolerant (`N = 3f + 1`)** multi-sandbox quorum voting, and returns a **FIPS 180-4 SHA-256 execution proof** on every invocation.

- **Daemon binary (`bin/omega-lambdad`):** `71,316 bytes` (~70 KB static ELF, zero libc, zero Docker, zero Python/Node/V8)
- **Live resident memory (`VmHWM`):** `148 KB` after 81 HTTP invocations (vs. `9,576 KB` Python 3, `43,988 KB` Node.js v24)
- **Evidence status:** `MEASURED_DGX_SPARK_GRACE_A64` (dedicated Cortex-X925 CPU `6`, Linux `7.0.0-1019-nvidia` AArch64, pinned `omc` SHA-256 `28fca13d44054e26f78c33d1753fd5c005d08e9144d95985c90bd75b60885072`)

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

## Strict 6-Attack Live Escape Battery (`12/12 PASS` in `lambda-gate` + Live HTTP `403`)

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
# 1. Build bin/omega-lambdad, bin/lambda-gate, bin/lambda-bench with pinned omc
sh build.sh

# 2. Run 12/12 escape battery & correctness gate pinned to Cortex-X925 CPU 6
taskset -c 6 ./bin/lambda-gate 6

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
- [om/lambda_bench.om](om/lambda_bench.om) — Nanosecond `monons` microbenchmark for cold, precompiled `execpure`, `OMEGA-MEMO`, and 3-of-4 BFT arms.
- [bench/run_h2h.py](bench/run_h2h.py) — Paired CPU-6 H2H benchmark harness (Omega vs. Python 3 vs. Node.js vs. Docker) and 15-check live HTTP E2E verifier.
- [docs/evidence/RECEIPT.md](docs/evidence/RECEIPT.md) — Complete measured hardware receipt, raw logs, and honest engineering caveats.
- [docs/evidence/results.json](docs/evidence/results.json) — Machine-readable measured benchmark & E2E verification data.
- [docs/evidence/SHA256SUMS.txt](docs/evidence/SHA256SUMS.txt) — Content checksums (`shasum -a 256 -c` verified).

---

## Honest Scope & Caveats

1. **Pure-`.om` stdio compute model:** Tenant payloads are pure Omegese/OM-2 functions executing under `execpure`'s 5-syscall allowlist (`read(0)`, `write(1|2)`, `exit`, `exit_group`, `execveat(3, AT_EMPTY_PATH)`). It does not run unmodified Python/Node/C packages or arbitrary outbound HTTP calls inside the sandbox.
2. **Kernel sandbox vs. hardware microVM:** `execpure` isolates tenants via Linux kernel primitives (Landlock ABI-3 + seccomp-BPF + 7 `prlimit64` ceilings) sharing the host kernel — not a separate KVM/Firecracker guest kernel. It drastically minimizes kernel syscall exposure compared to standard containers, but host kernel bugs and hardware side-channels remain outside a single-kernel process sandbox boundary.
3. **Platform pin:** `execpure` in `omc` (`28fca13d...`) targets Linux AArch64 (`target x86linux` refuses `execpure` with error 25). All measurements are `MEASURED_DGX_SPARK_GRACE_A64` on Cortex-X925 CPU `6`.
4. **v1 daemon limits:** `omega-lambdad` is single-threaded sequential HTTP/1.1 without built-in TLS or auth (intended behind mTLS/reverse proxy), with 16 KiB source/stdin/stdout caps and a 64-slot in-memory `OMEGA-MEMO` ring (4 KiB max cached stdout).
