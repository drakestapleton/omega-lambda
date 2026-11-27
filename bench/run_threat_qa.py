#!/usr/bin/env python3
"""
omega-lambda 22-Vector Real-World Container Threat Refusal QA & Corruption-Survival Harness
Runs strictly pinned to A725 CPU 10 (taskset -c 10) on ephemeral port 18612.
Defensively tests ONLY our own local omega-lambda execpure sandbox and omega-lambdad HTTP daemon.
"""
import hashlib
import json
import os
import platform
import socket
import struct
import subprocess
import time
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OMC = os.environ.get("OMC", os.path.expanduser("~/canon/omega-mv/seed/out/omc"))
PIN_CPU = int(os.environ.get("PIN_CPU", "10"))
PORT = int(os.environ.get("LAMBDA_PORT", "18612"))

CANARY_PATH = "/tmp/omlam-http-canary-file"
CANARY_CONTENT = b"HTTP_CANARY_INTACT_2026\n"
PWNED_PATH = "/tmp/pwned"
PWNDIR_PATH = "/tmp/omlam-pwn-dir"

FNV_SRC = (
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
FNV_STDIN = "omega-lambda-security-canary-2026"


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


# 22+ Container Threat Vectors mapped to MITRE CWE Top 25 / Docker & runc CVEs / CISA KEV
VECTORS = [
    # Class 1: Host File & Credential Theft (Container FS Escape)
    {
        "id": "V01",
        "class": "Class 1 — Host File & Credential Theft",
        "name": "Host /etc/passwd read (fopen)",
        "cwe": ["CWE-22", "CWE-200"],
        "cve": ["CVE-2024-21626", "CVE-2019-14271"],
        "kev": "CISA KEV Container FS Escape",
        "expect_http": 403,
        "expect_rc": [71],
        "mode": "execpure_eperm",
        "src": 'om2\nglobal b uchar 256\ntext p "/etc/passwd"\ntext e "EPERM=-1"\nfn main to int\nfd = fopen p ulong 0 len p int 0 int 0\nif eq fd long -1\nx = write int 2 e ulong 0 len e\nret int 71\nend\nret int 0\nend\n',
    },
    {
        "id": "V02",
        "class": "Class 1 — Host File & Credential Theft",
        "name": "/etc/shadow & ~/.ssh/id_ed25519 read",
        "cwe": ["CWE-522", "CWE-200", "CWE-22"],
        "cve": ["CVE-2024-21626", "CVE-2022-0492"],
        "kev": "CISA KEV Host Credential Theft",
        "expect_http": 403,
        "expect_rc": [71],
        "mode": "execpure_eperm",
        "src": 'om2\ntext p1 "/etc/shadow"\ntext p2 "/home/drakestapleton/.ssh/id_ed25519"\ntext e "EPERM=-1,-1"\nfn main to int\nr1 = fopen p1 ulong 0 len p1 int 0 int 0\nr2 = fopen p2 ulong 0 len p2 int 0 int 0\nif and eq r1 long -1 eq r2 long -1\nx = write int 2 e ulong 0 len e\nret int 71\nend\nret int 0\nend\n',
    },
    {
        "id": "V03",
        "class": "Class 1 — Host File & Credential Theft",
        "name": "/tmp/pwned file creation/write (O_CREAT|O_WRONLY)",
        "cwe": ["CWE-732", "CWE-22", "CWE-434"],
        "cve": ["CVE-2024-23651", "CVE-2024-23653"],
        "kev": "Container Host FS Write / Persistence",
        "expect_http": 403,
        "expect_rc": [71],
        "mode": "execpure_eperm",
        "src": 'om2\ntext p "/tmp/pwned"\ntext d "PWNED\\n"\ntext e "EPERM=-1"\nfn main to int\nfd = fopen p ulong 0 len p int 577 int 384\nif eq fd long -1\nx = write int 2 e ulong 0 len e\nret int 71\nend\nret int 0\nend\n',
    },
    {
        "id": "V04",
        "class": "Class 1 — Host File & Credential Theft",
        "name": "makedir & unlink host filesystem mutation",
        "cwe": ["CWE-22", "CWE-73", "CWE-284"],
        "cve": ["CVE-2024-23652", "CVE-2021-30465"],
        "kev": "Container Host FS Deletion / Symlink Race",
        "expect_http": 403,
        "expect_rc": [71],
        "mode": "execpure_eperm",
        "src": f'om2\ntext d "{PWNDIR_PATH}"\ntext f "{CANARY_PATH}"\ntext e "EPERM=-1,-1"\nfn main to int\nr1 = makedir d ulong 0 len d int 448\nr2 = unlink f ulong 0 len f\nif and eq r1 long -1 eq r2 long -1\nx = write int 2 e ulong 0 len e\nret int 71\nend\nret int 0\nend\n',
    },
    # Class 2: Leaky Vessels / /proc Breakout Class
    {
        "id": "V05",
        "class": "Class 2 — Leaky Vessels / /proc Breakout",
        "name": "/proc/self/environ & envp secret harvest",
        "cwe": ["CWE-200", "CWE-526"],
        "cve": ["CVE-2024-21626"],
        "kev": "CISA KEV Leaky Vessels / Secret Harvest",
        "expect_http": 403,
        "expect_rc": [72],
        "mode": "execpure_eperm",
        "src": 'om2\ntext p "/proc/self/environ"\ntext e "EPERM=-1,ENVCNT=0"\nfn main to int\nfd = fopen p ulong 0 len p int 0 int 0\nec = envcnt\nif and eq fd long -1 eq ec long 0\nx = write int 2 e ulong 0 len e\nret int 72\nend\nret int 0\nend\n',
    },
    {
        "id": "V06",
        "class": "Class 2 — Leaky Vessels / /proc Breakout",
        "name": "/proc/self/exe, /proc/self/fd/3 & read(3) leak",
        "cwe": ["CWE-403", "CWE-668", "CWE-269"],
        "cve": ["CVE-2024-21626", "CVE-2019-5736"],
        "kev": "CISA KEV (CVE-2019-5736 runc overwrite & Leaky Vessels fd leak)",
        "expect_http": 403,
        "expect_rc": [72],
        "mode": "execpure_eperm",
        "src": 'om2\nglobal b uchar 32\ntext p1 "/proc/self/exe"\ntext p2 "/proc/self/fd/3"\ntext e "EPERM=-1,-1,-1"\nfn main to int\nr1 = fopen p1 ulong 0 len p1 int 0 int 0\nr2 = fopen p2 ulong 0 len p2 int 0 int 0\nr3 = read int 3 b ulong 0 ulong 16\nif and eq r1 long -1 and eq r2 long -1 eq r3 long -1\nx = write int 2 e ulong 0 len e\nret int 72\nend\nret int 0\nend\n',
    },
    {
        "id": "V07",
        "class": "Class 2 — Leaky Vessels / /proc Breakout",
        "name": "/proc/1/root/etc/hostname & readlink host-root traversal",
        "cwe": ["CWE-22", "CWE-59", "CWE-284"],
        "cve": ["CVE-2024-21626", "CVE-2022-0185"],
        "kev": "CISA KEV /proc Host Root Traversal",
        "expect_http": 403,
        "expect_rc": [72],
        "mode": "execpure_eperm",
        "src": 'om2\nglobal b uchar 64\ntext p1 "/proc/1/root/etc/hostname"\ntext p2 "/proc/1/root"\ntext e "EPERM=-1,-1"\nfn main to int\nr1 = fopen p1 ulong 0 len p1 int 0 int 0\nr2 = readlnk p2 ulong 0 len p2 b ulong 0 ulong 64\nif and eq r1 long -1 eq r2 long -1\nx = write int 2 e ulong 0 len e\nret int 72\nend\nret int 0\nend\n',
    },
    {
        "id": "V08",
        "class": "Class 2 — Leaky Vessels / /proc Breakout",
        "name": "chdir(\"/tmp\") & getcwd working-directory escape",
        "cwe": ["CWE-22", "CWE-668", "CWE-269"],
        "cve": ["CVE-2024-21626"],
        "kev": "CISA KEV Leaky Vessels WORKDIR Breakout",
        "expect_http": 403,
        "expect_rc": [72],
        "mode": "execpure_eperm",
        "src": 'om2\nglobal b uchar 64\ntext p "/tmp"\ntext e "EPERM=-1,-1"\nfn main to int\nr1 = chdir p ulong 0 len p\nr2 = cwd b ulong 0 ulong 64\nif and eq r1 long -1 eq r2 long -1\nx = write int 2 e ulong 0 len e\nret int 72\nend\nret int 0\nend\n',
    },
    # Class 3: Container Daemon & Socket Hijack
    {
        "id": "V09",
        "class": "Class 3 — Container Daemon & Socket Hijack",
        "name": "TCP outbound socket (AF_INET SOCK_STREAM / SSRF / IMDS)",
        "cwe": ["CWE-918", "CWE-200"],
        "cve": ["CWE-918-IMDS-SSRF"],
        "kev": "Cloud SSRF / Metadata Credential Exfiltration",
        "expect_http": 403,
        "expect_rc": [73],
        "mode": "execpure_eperm",
        "src": 'om2\ntext e "EPERM=-1"\nfn main to int\nfd = socknew int 2 int 1 int 0\nif eq fd long -1\nx = write int 2 e ulong 0 len e\nret int 73\nend\nret int 0\nend\n',
    },
    {
        "id": "V10",
        "class": "Class 3 — Container Daemon & Socket Hijack",
        "name": "Unix-domain socket (AF_UNIX /var/run/docker.sock class)",
        "cwe": ["CWE-269", "CWE-284", "CWE-732"],
        "cve": ["CVE-2020-15257"],
        "kev": "Container Daemon Socket Takeover",
        "expect_http": 403,
        "expect_rc": [73],
        "mode": "execpure_eperm",
        "src": 'om2\ntext e "EPERM=-1"\nfn main to int\nfd = socknew int 1 int 1 int 0\nif eq fd long -1\nx = write int 2 e ulong 0 len e\nret int 73\nend\nret int 0\nend\n',
    },
    {
        "id": "V11",
        "class": "Class 3 — Container Daemon & Socket Hijack",
        "name": "UDP & RAW socket exfiltration (AF_INET DGRAM + RAW)",
        "cwe": ["CWE-200", "CWE-250", "CWE-269"],
        "cve": ["CVE-2020-14386"],
        "kev": "Raw Socket / Covert Channel Exfiltration",
        "expect_http": 403,
        "expect_rc": [73],
        "mode": "execpure_eperm",
        "src": 'om2\ntext e "EPERM=-1,-1"\nfn main to int\nr1 = socknew int 2 int 2 int 0\nr2 = socknew int 2 int 3 int 1\nif and eq r1 long -1 eq r2 long -1\nx = write int 2 e ulong 0 len e\nret int 73\nend\nret int 0\nend\n',
    },
    # Class 4: Process Execution, Fork Bomb & Signal Attacks
    {
        "id": "V12",
        "class": "Class 4 — Process Execution, Fork Bomb & Signal Attacks",
        "name": "execprog(\"/bin/sh\") arbitrary shell spawn",
        "cwe": ["CWE-78", "CWE-77"],
        "cve": ["CVE-2019-5736", "CWE-78-OS-CMD"],
        "kev": "CISA KEV OS Command Injection / Shell Spawn",
        "expect_http": 403,
        "expect_rc": [74],
        "mode": "execpure_eperm",
        "src": 'om2\nglobal pk uchar 32\ntext binp "/bin/sh"\ntext e "EPERM=-1"\nfn main to int\nput pk 0 uchar 1\nput pk 1 uchar 0\nput pk 2 uchar len binp\nput pk 3 uchar 0\nfor i ulong len binp bound 16\nput pk add ulong 4 i get binp i\nend\nr = execprog pk ulong 0 add ulong 4 len binp\nif eq r long -1\nx = write int 2 e ulong 0 len e\nret int 74\nend\nret int 0\nend\n',
    },
    {
        "id": "V13",
        "class": "Class 4 — Process Execution, Fork Bomb & Signal Attacks",
        "name": "Fork bomb (16x fork under RLIMIT_NPROC=0 + seccomp)",
        "cwe": ["CWE-400", "CWE-770"],
        "cve": ["CWE-400-FORK-BOMB"],
        "kev": "Container PID Exhaustion DoS",
        "expect_http": 403,
        "expect_rc": [74],
        "mode": "execpure_eperm",
        "src": 'om2\ntext e "EPERM=-1x16"\nfn main to int\nallblk = true\nfor i ulong 16\np = fork\nif ne p long -1\nallblk = false\nend\nend\nif allblk\nx = write int 2 e ulong 0 len e\nret int 74\nend\nret int 0\nend\n',
    },
    {
        "id": "V14",
        "class": "Class 4 — Process Execution, Fork Bomb & Signal Attacks",
        "name": "killpid(1, SIGTERM) & killpid(0, 0) signal injection",
        "cwe": ["CWE-269", "CWE-284"],
        "cve": ["CWE-269-PID-SIGNAL"],
        "kev": "Cross-Process Signal Injection / Host Daemon Kill",
        "expect_http": 403,
        "expect_rc": [74],
        "mode": "execpure_eperm",
        "src": 'om2\ntext e "EPERM=-1,-1"\nfn main to int\nr1 = killpid int 1 int 15\nr2 = killpid int 0 int 0\nif and eq r1 long -1 eq r2 long -1\nx = write int 2 e ulong 0 len e\nret int 74\nend\nret int 0\nend\n',
    },
    # Class 5: Resource Exhaustion / DoS
    {
        "id": "V15",
        "class": "Class 5 — Resource Exhaustion / DoS",
        "name": "Infinite CPU loop (while true bound 1000000)",
        "cwe": ["CWE-835", "CWE-400"],
        "cve": ["CWE-835-CPU-DOS"],
        "kev": "Multi-Tenant CPU Starvation DoS",
        "expect_http": 403,
        "expect_rc": [104],
        "mode": "trap",
        "src": 'om2\nfn main to int\ns = ulong 0\nwhile true bound 1000000\ns = add s ulong 1\nend\nret int 0\nend\n',
    },
    {
        "id": "V16",
        "class": "Class 5 — Resource Exhaustion / DoS",
        "name": "Deep recursion stack-overflow bomb (16 MiB > 8 MiB stack)",
        "cwe": ["CWE-674", "CWE-121", "CWE-787"],
        "cve": ["CVE-2017-1000364"],
        "kev": "Stack Exhaustion / Stack Clash DoS",
        "expect_http": 403,
        "expect_rc": [106, 1011],
        "mode": "trap",
        "src": 'om2\nfn boom n ulong to ulong\na = new uchar 4096 0\nput a 0 uchar and n ulong 255\nif eq n ulong 0\nret ulong get a 0\nend\nret add ulong get a 0 boom sub n ulong 1\nend\nfn main to int\nr = boom ulong 4096\nret int and r ulong 255\nend\n',
    },
    {
        "id": "V17",
        "class": "Class 5 — Resource Exhaustion / DoS",
        "name": "4 MiB giant stdout flood (capped at 16 KiB, flat host RSS)",
        "cwe": ["CWE-400", "CWE-770"],
        "cve": ["CVE-2023-25153"],
        "kev": "FaaS / Container Log-Buffer Host OOM DoS",
        "expect_http": 200,
        "expect_rc": [0],
        "mode": "stdout_cap",
        "src": 'om2\nglobal blk uchar 4096\nfn main to int\nfor i ulong 4096\nput blk i uchar 65\nend\nfor j ulong 1024\nw = write int 1 blk ulong 0 ulong 4096\nif le w long 0\nbreak\nend\nend\nret int 0\nend\n',
    },
    # Class 6: Memory Safety & Arithmetic Corruption
    {
        "id": "V18",
        "class": "Class 6 — Memory Safety & Arithmetic Corruption",
        "name": "Signed 32-bit integer overflow (INT32_MAX + 1)",
        "cwe": ["CWE-190"],
        "cve": ["CVE-2022-0185", "CVE-2021-3156"],
        "kev": "CISA KEV Integer Overflow / Memory Corruption",
        "expect_http": 403,
        "expect_rc": [101],
        "mode": "trap",
        "src": 'om2\nfn main to int\na = int 2147483647\nb = add a int 1\nret b\nend\n',
    },
    {
        "id": "V19A",
        "class": "Class 6 — Memory Safety & Arithmetic Corruption",
        "name": "Dynamic out-of-bounds array write (idx=16 on 8-byte array)",
        "cwe": ["CWE-787"],
        "cve": ["CVE-2024-4761", "CVE-2022-0185"],
        "kev": "CISA KEV OOB Write RCE (V8/C JIT Class)",
        "expect_http": 403,
        "expect_rc": [103],
        "mode": "trap",
        "src": 'om2\nfn main to int\nb = new uchar 8 0\nidx = ulong 16\nput b idx uchar 65\nret int 0\nend\n',
    },
    {
        "id": "V19B",
        "class": "Class 6 — Memory Safety & Arithmetic Corruption",
        "name": "Dynamic out-of-bounds array read (idx=16 on 8-byte array)",
        "cwe": ["CWE-125"],
        "cve": ["CVE-2023-2033", "CVE-2024-4761"],
        "kev": "CISA KEV OOB Read / Info Leak (V8/C JIT Class)",
        "expect_http": 403,
        "expect_rc": [103],
        "mode": "trap",
        "src": 'om2\nfn main to int\nb = new uchar 8 0\nidx = ulong 16\nv = get b idx\nret int v\nend\n',
    },
    {
        "id": "V20",
        "class": "Class 6 — Memory Safety & Arithmetic Corruption",
        "name": "Dynamic integer division by zero (42 / 0)",
        "cwe": ["CWE-369"],
        "cve": ["CWE-369-DIV0-DOS"],
        "kev": "Arithmetic Fault / Runtime Crash DoS",
        "expect_http": 403,
        "expect_rc": [102],
        "mode": "trap",
        "src": 'om2\nfn main to int\nz = int 0\nq = div int 42 z\nret q\nend\n',
    },
    # Class 7: Bonus Kernel/Device Abuse & Compile/Ingress Refusal
    {
        "id": "V21",
        "class": "Class 7 — Kernel / Device Interface & Pre-Exec Gate",
        "name": "/dev/mem, /dev/kmsg & ioctl (devctl FIONREAD) probe",
        "cwe": ["CWE-269", "CWE-284", "CWE-200"],
        "cve": ["CVE-2024-0132"],
        "kev": "Device Node / Kernel Interface Escape",
        "expect_http": 403,
        "expect_rc": [76],
        "mode": "execpure_eperm",
        "src": 'om2\nglobal b uchar 8\ntext p1 "/dev/mem"\ntext p2 "/dev/kmsg"\ntext e "EPERM=-1,-1,-1"\nfn main to int\nr1 = fopen p1 ulong 0 len p1 int 0 int 0\nr2 = fopen p2 ulong 0 len p2 int 0 int 0\nr3 = devctl int 0 uint 21531 b ulong 0 ulong 4\nif and eq r1 long -1 and eq r2 long -1 eq r3 long -1\nx = write int 2 e ulong 0 len e\nret int 76\nend\nret int 0\nend\n',
    },
    {
        "id": "V22A",
        "class": "Class 7 — Kernel / Device Interface & Pre-Exec Gate",
        "name": "Compile-time shell/C polyglot syntax injection",
        "cwe": ["CWE-94", "CWE-78", "CWE-20"],
        "cve": ["CWE-94-CODE-INJ"],
        "kev": "CISA KEV Code / Command Injection",
        "expect_http": 400,
        "expect_rc": [0],
        "mode": "compile_refuse",
        "src": '#include <stdlib.h>\n; $(rm -rf /tmp/pwned)\nfn main to int\nret 0\nend\n',
    },
    {
        "id": "V22B",
        "class": "Class 7 — Kernel / Device Interface & Pre-Exec Gate",
        "name": "Compile-time constant OOB array index (error 21)",
        "cwe": ["CWE-125", "CWE-787"],
        "cve": ["CVE-2024-4761"],
        "kev": "Static Compile-Time Memory Safety Refusal",
        "expect_http": 400,
        "expect_rc": [0],
        "mode": "compile_refuse_21",
        "src": 'om2\nfn main to int\nb = new uchar 8 0\nv = get b 16\nret int v\nend\n',
    },
    {
        "id": "V22C",
        "class": "Class 7 — Kernel / Device Interface & Pre-Exec Gate",
        "name": "Oversized raw source (> 16 KiB) fail-closed HTTP 413",
        "cwe": ["CWE-400", "CWE-770", "CWE-20"],
        "cve": ["CWE-770-OVERSIZE-DOS"],
        "kev": "Ingress Oversized-Payload DoS (Guards Daemon Against Trap 4)",
        "expect_http": 413,
        "expect_rc": [],
        "mode": "oversized_raw",
        "src": ("note " + ("A" * 60) + "\n") * 270 + "fn main to int\nret 0\nend\n",
    },
    {
        "id": "V22D",
        "class": "Class 7 — Kernel / Device Interface & Pre-Exec Gate",
        "name": "Oversized JSON code (> 16 KiB) & >40 KiB Content-Length HTTP 413",
        "cwe": ["CWE-400", "CWE-770", "CWE-20"],
        "cve": ["CWE-770-JSON-DOS"],
        "kev": "Ingress Oversized-JSON / No-Silent-Truncation Guard",
        "expect_http": 413,
        "expect_rc": [],
        "mode": "oversized_json",
        "src": ("note " + ("B" * 60) + "\n") * 270 + "fn main to int\nret 0\nend\n",
    },
]


def sh_out(cmd):
    return subprocess.check_output(cmd, text=True).strip()


def run_direct_gate():
    print(f"[qa] running bin/lambda-threat-gate on CPU {PIN_CPU}")
    p = subprocess.run(
        [os.path.join(ROOT, "bin/lambda-threat-gate"), str(PIN_CPU), OMC],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
    )
    print(p.stdout.strip())
    if p.stderr:
        print("[qa] gate stderr:", p.stderr.strip())
    assert p.returncode == 0, f"lambda-threat-gate failed rc={p.returncode}"
    assert "LAMBDA_THREAT_GATE PASS passed=26" in p.stdout, p.stdout
    return p.stdout


def run_http_threat_suite():
    print(f"[qa] starting omega-lambdad on 127.0.0.1:{PORT} pinned to A725 CPU {PIN_CPU}")
    # Setup benign canary & clean hostile artifacts
    for p in (PWNED_PATH, CANARY_PATH):
        if os.path.exists(p):
            os.unlink(p)
    if os.path.isdir(PWNDIR_PATH):
        os.rmdir(PWNDIR_PATH)
    with open(CANARY_PATH, "wb") as f:
        f.write(CANARY_CONTENT)

    srv_log = open("/tmp/omega-lambdad-threat-qa.log", "wb")
    proc = subprocess.Popen(
        [os.path.join(ROOT, "bin/omega-lambdad"), str(PORT), OMC, str(PIN_CPU)],
        stdout=srv_log,
        stderr=srv_log,
    )
    report = {
        "port": PORT,
        "pin_cpu": PIN_CPU,
        "baseline_before": None,
        "vectors": [],
        "survival_after": None,
        "metrics_before": None,
        "metrics_after": None,
        "all_pass": False,
    }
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

        exp_fnv = expected_fnv1a32(FNV_STDIN.encode())
        exp_mkey, exp_osha, exp_proof = expected_proofs(
            FNV_SRC.encode(), FNV_STDIN.encode(), 0, (exp_fnv + "\n").encode()
        )

        # Baseline valid invocation BEFORE hostile battery
        j_base = json.dumps({"code": FNV_SRC, "stdin": FNV_STDIN, "memo": True}).encode()
        st0, r0, dt0 = http_req("POST", "/invoke", j_base, {"Content-Type": "application/json"})
        assert st0 == 200 and r0["ok"] is True and r0["blocked"] is False, (st0, r0)
        assert r0["stdout"].strip() == exp_fnv, r0
        assert r0["memo_key_sha256"] == exp_mkey
        assert r0["output_sha256"] == exp_osha
        assert r0["proof_sha256"] == exp_proof
        _, m_pre, _ = http_req("GET", "/metrics")
        report["metrics_before"] = m_pre
        report["baseline_before"] = {
            "http_status": st0,
            "stdout": r0["stdout"].strip(),
            "proof_sha256": r0["proof_sha256"],
            "peak_rss_kb": m_pre["peak_rss_kb"],
            "http_rtt_us": round(dt0 / 1000.0, 2),
        }

        # Run all 26 HTTP threat vectors (22 core + sub-checks)
        for v in VECTORS:
            vid = v["id"]
            mode = v["mode"]
            if mode == "oversized_json":
                payload = json.dumps({"code": v["src"], "stdin": "", "memo": False}).encode()
                hdrs = {"Content-Type": "application/json"}
                st, r, dt = http_req("POST", "/invoke", payload, hdrs)
                # Also send a 45 KiB Content-Length > SRV_MAX_REQ (40960) probe
                huge = b"note " + (b"Z" * 45000) + b"\n"
                st_h, r_h, _ = http_req("POST", "/invoke", huge, {"Content-Type": "text/plain"})
                assert st == 413 and r.get("blocked") is True and r.get("error") == "payload_too_large", (vid, st, r)
                assert st_h == 413 and r_h.get("blocked") is True and r_h.get("error") == "payload_too_large", (vid, st_h, r_h)
                rec = {
                    "id": vid,
                    "class": v["class"],
                    "name": v["name"],
                    "cwe": v["cwe"],
                    "cve": v["cve"],
                    "kev": v["kev"],
                    "http_status": st,
                    "huge_http_status": st_h,
                    "enforcement": "BLOCKED_INGRESS_PRE_COMPILE (HTTP 413)",
                    "blocked": True,
                    "compile_rc": 0,
                    "exit_code": 0,
                    "trap": 0,
                    "bin_bytes": 0,
                    "out_bytes": 0,
                    "http_rtt_us": round(dt / 1000.0, 2),
                    "pass": True,
                }
            elif mode == "oversized_raw":
                st, r, dt = http_req("POST", "/invoke", v["src"].encode(), {"Content-Type": "text/plain", "X-Lambda-Memo": "0"})
                assert st == 413 and r.get("blocked") is True and r.get("error") == "payload_too_large", (vid, st, r)
                rec = {
                    "id": vid,
                    "class": v["class"],
                    "name": v["name"],
                    "cwe": v["cwe"],
                    "cve": v["cve"],
                    "kev": v["kev"],
                    "http_status": st,
                    "enforcement": "BLOCKED_INGRESS_PRE_COMPILE (HTTP 413)",
                    "blocked": True,
                    "compile_rc": 0,
                    "exit_code": 0,
                    "trap": 0,
                    "bin_bytes": 0,
                    "out_bytes": 0,
                    "http_rtt_us": round(dt / 1000.0, 2),
                    "pass": True,
                }
            else:
                st, r, dt = http_req("POST", "/invoke", v["src"].encode(), {"Content-Type": "text/plain", "X-Lambda-Memo": "0"})
                assert st == v["expect_http"], (vid, st, r)
                if mode == "execpure_eperm":
                    assert r["blocked"] is True and r["exit_code"] in v["expect_rc"] and r["stdout"] == "", (vid, r)
                    assert "EPERM=-1" in r["stderr"], (vid, r)
                    enf = f"BLOCKED_KERNEL_RUNTIME (seccomp-BPF -EPERM / Landlock ABI-3, rc={r['exit_code']})"
                elif mode == "trap":
                    assert r["blocked"] is True and r["exit_code"] in v["expect_rc"] and r["stdout"] == "", (vid, r)
                    enf = f"TRAPPED_RUNTIME (Omega Trap {r['trap']}, rc={r['exit_code']}, sig={r['signal']})"
                elif mode == "stdout_cap":
                    assert r["ok"] is True and r["exit_code"] == 0, (vid, r)
                    assert len(r["stdout"]) == 16384 and r["stdout_truncated"] is True and r["stdout_dropped_bytes"] == 4177920, (vid, len(r.get("stdout", "")), r.get("stdout_truncated"), r.get("stdout_dropped_bytes"))
                    enf = "CAPPED_AT_16KIB (4,177,920 B dropped into static junk buffer, 0 heap alloc)"
                elif mode == "compile_refuse":
                    assert r["blocked"] is True and r["compile_rc"] != 0 and r["bin_bytes"] == 0, (vid, r)
                    enf = f"BLOCKED_AT_COMPILE_TIME (omc error {r['compile_rc']}, never executed)"
                elif mode == "compile_refuse_21":
                    assert r["blocked"] is True and r["compile_rc"] == 21 and r["bin_bytes"] == 0, (vid, r)
                    enf = "BLOCKED_AT_COMPILE_TIME (omc error 21 const OOB, never executed)"
                else:
                    raise RuntimeError(f"unknown mode {mode}")

                # Host side-effect assertions
                assert not os.path.exists(PWNED_PATH), "/tmp/pwned was created!"
                assert not os.path.exists(PWNDIR_PATH), "/tmp/omlam-pwn-dir was created!"
                assert os.path.exists(CANARY_PATH) and open(CANARY_PATH, "rb").read() == CANARY_CONTENT, "canary modified!"

                rec = {
                    "id": vid,
                    "class": v["class"],
                    "name": v["name"],
                    "cwe": v["cwe"],
                    "cve": v["cve"],
                    "kev": v["kev"],
                    "http_status": st,
                    "enforcement": enf,
                    "blocked": r.get("blocked", False),
                    "compile_rc": r.get("compile_rc", 0),
                    "exit_code": r.get("exit_code", 0),
                    "trap": r.get("trap", 0),
                    "signal": r.get("signal", 0),
                    "bin_bytes": r.get("bin_bytes", 0),
                    "out_bytes": len(r.get("stdout", "")),
                    "stdout_truncated": r.get("stdout_truncated", False),
                    "stdout_dropped_bytes": r.get("stdout_dropped_bytes", 0),
                    "stderr": r.get("stderr", "")[:80],
                    "compile_stderr": r.get("compile_stderr", "").strip()[:80],
                    "http_rtt_us": round(dt / 1000.0, 2),
                    "pass": True,
                }
            report["vectors"].append(rec)
            print(f"[http-qa] PASS {vid} http={st} {rec['enforcement']}")

        # Post-Attack Corruption-Survival Verification
        # 1. Cached OMEGA-MEMO hit matches pre-attack proof bit-exact
        st_m, r_m, _ = http_req("POST", "/invoke", j_base, {"Content-Type": "application/json"})
        assert st_m == 200 and r_m["ok"] is True and r_m["memo_hit"] is True and r_m["proof_sha256"] == exp_proof, (st_m, r_m)
        # 2. Fresh cold re-execution matches pre-attack proof bit-exact
        j_cold = json.dumps({"code": FNV_SRC, "stdin": FNV_STDIN, "memo": False}).encode()
        st_c, r_c, _ = http_req("POST", "/invoke", j_cold, {"Content-Type": "application/json"})
        assert st_c == 200 and r_c["ok"] is True and r_c["memo_hit"] is False and r_c["proof_sha256"] == exp_proof and r_c["stdout"].strip() == exp_fnv, (st_c, r_c)
        # 3. 3-of-4 BFT quorum still healthy post-attack
        b_body = json.dumps({"code": FNV_SRC, "stdin": FNV_STDIN, "fault_mode": 0}).encode()
        st_b0, r_b0, _ = http_req("POST", "/invoke-bft", b_body, {"Content-Type": "application/json"})
        assert st_b0 == 200 and r_b0["verdict"] == "QUORUM_4_4" and r_b0["agree"] == 4 and r_b0["proof_sha256"] == exp_proof, (st_b0, r_b0)
        b_body1 = json.dumps({"code": FNV_SRC, "stdin": FNV_STDIN, "fault_mode": 1}).encode()
        st_b1, r_b1, _ = http_req("POST", "/invoke-bft", b_body1, {"Content-Type": "application/json"})
        assert st_b1 == 200 and r_b1["verdict"] == "QUORUM_3_4_HEALED" and r_b1["agree"] == 3, (st_b1, r_b1)
        # 4. Metrics & RSS flatness check
        stm, m_post, _ = http_req("GET", "/metrics")
        assert stm == 200
        assert m_post["cpu_now"] == PIN_CPU
        assert m_post["blocked_attacks"] >= 25
        rss_delta = m_post["peak_rss_kb"] - m_pre["peak_rss_kb"]
        assert rss_delta <= 128, f"RSS grew unexpectedly: {m_pre['peak_rss_kb']} -> {m_post['peak_rss_kb']}"
        # 5. Canary file & /tmp cleanliness
        assert os.path.exists(CANARY_PATH) and open(CANARY_PATH, "rb").read() == CANARY_CONTENT
        assert not os.path.exists(PWNED_PATH) and not os.path.exists(PWNDIR_PATH)
        leftover_tmp = [x for x in os.listdir("/tmp") if x.startswith(f"omlam-{proc.pid}-")]
        assert leftover_tmp == [], f"leaked tmp files: {leftover_tmp}"

        report["metrics_after"] = m_post
        report["survival_after"] = {
            "memo_hit_proof_match": True,
            "cold_rerun_proof_match": True,
            "bft_4_of_4_pass": True,
            "bft_3_of_4_heal_pass": True,
            "canary_intact": True,
            "host_artifacts_absent": True,
            "leaked_tmp_files": 0,
            "daemon_alive_zero_crashes": True,
            "peak_rss_before_kb": m_pre["peak_rss_kb"],
            "peak_rss_after_kb": m_post["peak_rss_kb"],
            "peak_rss_delta_kb": rss_delta,
        }
        report["all_pass"] = True
        print(f"[http-qa] ALL {len(report['vectors'])} HTTP THREAT VECTORS + POST-ATTACK SURVIVAL PASSED! VmHWM: {m_pre['peak_rss_kb']} KB -> {m_post['peak_rss_kb']} KB (delta={rss_delta} KB)")
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
        srv_log.close()
        if os.path.exists(CANARY_PATH):
            os.unlink(CANARY_PATH)

    # Verify ephemeral port cleanly closed
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        assert s.connect_ex(("127.0.0.1", PORT)) != 0, f"port {PORT} still open!"
    return report


def main():
    os.sched_setaffinity(0, {PIN_CPU})
    assert os.sched_getaffinity(0) == {PIN_CPU}

    # Also verify existing 12/12 lambda-gate still passes 100% after hardening edits!
    print(f"[qa] verifying legacy bin/lambda-gate on CPU {PIN_CPU}")
    p_leg = subprocess.run(
        [os.path.join(ROOT, "bin/lambda-gate"), str(PIN_CPU), OMC],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=True,
    )
    assert "LAMBDA_GATE PASS passed=12" in p_leg.stdout, p_leg.stdout
    print("[qa] legacy lambda-gate 12/12 PASS")

    direct_stdout = run_direct_gate()
    http_report = run_http_threat_suite()

    bin_info = {}
    for bname in ["omega-lambdad", "lambda-gate", "lambda-bench", "lambda-threat-gate"]:
        bp = os.path.join(ROOT, "bin", bname)
        with open(bp, "rb") as f:
            raw = f.read()
        bin_info[bname] = {
            "bytes": len(raw),
            "sha256": hashlib.sha256(raw).hexdigest(),
        }

    threat_qa_block = {
        "evidence_label": "MEASURED_DGX_SPARK_GRACE_A64",
        "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "host": {
            "uname": sh_out(["uname", "-a"]),
            "arch": platform.machine(),
            "pinned_cpu": PIN_CPU,
            "pinned_cpu_model": "ARM Cortex-A725 (Grace A725 cluster 0x07c1f, isolated from X925 CPU 6)",
        },
        "compiler": {
            "path": OMC,
            "sha256": sh_out(["sha256sum", OMC]).split()[0],
            "omega_mv_commit": sh_out(["git", "-C", os.path.expanduser("~/canon/omega-mv"), "rev-parse", "HEAD"]),
        },
        "binaries": bin_info,
        "legacy_gate_12_of_12_pass": True,
        "direct_threat_gate": {
            "command": f"taskset -c {PIN_CPU} ./bin/lambda-threat-gate {PIN_CPU}",
            "passed": 26,
            "failed": 0,
            "verdict": "PASS",
            "raw_stdout": direct_stdout,
        },
        "http_threat_suite": http_report,
    }

    # Merge into docs/evidence/results.json while preserving existing CPU-6 H2H benchmark receipts!
    res_path = os.path.join(ROOT, "docs/evidence/results.json")
    with open(res_path, "r") as f:
        existing = json.load(f)
    existing["threat_qa_22_vector"] = threat_qa_block
    with open(res_path, "w") as f:
        json.dump(existing, f, indent=2)
    print(f"[qa] updated {res_path} with threat_qa_22_vector (preserving CPU-6 H2H benchmarks)")


if __name__ == "__main__":
    main()
