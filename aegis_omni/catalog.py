"""Authoritative 24-Repository, 6-Plane Sovereign Catalog for all @jdishongh3 Security Engines."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class PlaneSpec:
    plane_id: int
    roman: str
    short_name: str
    title: str
    color: str
    tagline: str


@dataclass(frozen=True)
class RepoSpec:
    name: str
    layer: int
    plane: int
    language: str
    kind: str  # asm | c | cpp | go | rust_prebuilt | zig_prebuilt | lean_prebuilt | java | python | mainframe | py_gui
    tagline: str
    guarantee: str
    attack_tags: tuple[str, ...]
    repo_url: str
    lab_url: str
    report_url: str
    verify_args: tuple[str, ...] = ()
    binary_rel: str = ""          # Prebuilt relative path if already compiled in repo
    python_module: str = ""       # Python module for python repos
    gui_command: tuple[str, ...] = ()  # Sub-GUI launch command for desktop repos


PLANES: tuple[PlaneSpec, ...] = (
    PlaneSpec(1, "I", "Silicon & Kernel", "Plane I — Silicon, Kernel & Runtime Containment", "#38bdf8",
              "Zero-libc x86-64 crypto/JIT/ptrace, Linux Landlock+seccomp-BPF, byte-level DIFT VM & live host forensics"),
    PlaneSpec(2, "II", "Wire & Supply Chain", "Plane II — Wire, Protocol, JVM & Supply-Chain Airlock", "#22d3ee",
              "O(n) DFA Unicode/Base64 de-obfuscation, JVM gadget RASP, Dual-Lattice MCP IFC, mcp.lock & proof-gated code evolution"),
    PlaneSpec(3, "III", "Formal & ZK Proofs", "Plane III — Mechanized Formal Proofs, Capabilities & zk-STARKs", "#a78bfa",
              "57 kernel-checked Lean 4 theorems, Bounded Model Checker + Min Hitting-Set, Macaroons/Merkle & Post-Quantum zk-STARKs"),
    PlaneSpec(4, "IV", "PQ Crypto & MPC", "Plane IV — Post-Quantum Cryptography, Blind FHE & Threshold MPC", "#34d399",
              "Bare-metal AVX2 FIPS 203/204, NIST PQ Trinity, Zig Blind TFHE+PBS Cloud, Go PQ-BFT & Zero-Recon 3-of-5 Threshold MPC"),
    PlaneSpec(5, "V", "Enterprise ERP", "Plane V — Enterprise Core ERP & Mainframe Settlement", "#f59e0b",
              "Clean-Core SAP S/4HANA ABAP SOX SoD toxic-combo matrix, EBCDIC CP037 defense, ISO 7064 IBAN & COBOL COMP-3 GL"),
    PlaneSpec(6, "VI", "Purple-Team & Risk", "Plane VI — Unified Purple-Team Telemetry, Quantum Risk & Governance", "#f472b6",
              "MITRE ATT&CK x MITRE ATLAS x PQC-HNDL stateful correlation, Wilson 95% CI, Mosca X+Y>Z & CycloneDX 1.6 CBOM"),
)

PLANE_BY_ID: dict[int, PlaneSpec] = {p.plane_id: p for p in PLANES}

REPOS: tuple[RepoSpec, ...] = (
    # ==================== PLANE I: SILICON, KERNEL & RUNTIME ====================
    RepoSpec(
        name="sigil-asm", layer=0, plane=1, language="Assembly", kind="asm",
        tagline="21.1 KB zero-libc constant-time ChaCha20-Poly1305, SHA-256, HKDF & rdtsc Dudect microkernel",
        guarantee="0-branch opcode CI audit + hardware rdtsc constant-time verification + mlock RAM vault",
        attack_tags=("T1003", "T1552", "PQC-TIMING"),
        repo_url="https://github.com/jdishongh3/sigil-asm",
        lab_url="https://jdishongh3.github.io/sigil-asm/explorer.html",
        report_url="https://jdishongh3.github.io/sigil-asm/report.html",
        verify_args=("selftest",),
    ),
    RepoSpec(
        name="anvil-asm", layer=1, plane=1, language="Assembly", kind="asm",
        tagline="15.9 KB zero-libc native x86-64 W^X JIT sandbox with SYS_getrandom blinding & seccomp-BPF",
        guarantee="Strict W^X (0 rwxp), constant blinding against JIT-spray & 10/10 breakout probes contained",
        attack_tags=("T1055", "T1059", "AML.T0048"),
        repo_url="https://github.com/jdishongh3/anvil-asm",
        lab_url="https://jdishongh3.github.io/anvil-asm/lab.html",
        report_url="https://jdishongh3.github.io/anvil-asm/report.html",
        verify_args=("chaos",),
    ),
    RepoSpec(
        name="razor-asm", layer=2, plane=1, language="Assembly", kind="asm",
        tagline="15.9 KB zero-libc ELF64 hardening auditor, 256-bit AVX2 gadget scanner & ptrace syscall firewall",
        guarantee="11.1 GiB/s AVX2 scan + surgical ptrace neutralization of /etc/shadow, IMDS & /bin/sh",
        attack_tags=("T1059", "T1552", "T1611"),
        repo_url="https://github.com/jdishongh3/razor-asm",
        lab_url="https://jdishongh3.github.io/razor-asm/lab.html",
        report_url="https://jdishongh3.github.io/razor-asm/report.html",
        verify_args=("chaos",),
    ),
    RepoSpec(
        name="agentcage", layer=5, plane=1, language="Go", kind="go",
        tagline="Zero-dependency Linux Landlock LSM + hand-assembled 41-insn seccomp-BPF unprivileged agent cage",
        guarantee="~4 ms cold start, Landlock ABI v1-v10 + seccomp-BPF + 9/9 live kernel breakouts contained",
        attack_tags=("T1611", "T1059", "AML.T0048"),
        repo_url="https://github.com/jdishongh3/agentcage",
        lab_url="https://jdishongh3.github.io/agentcage/bpf-explorer.html",
        report_url="https://jdishongh3.github.io/agentcage/report.html",
        verify_args=("selftest",),
    ),
    RepoSpec(
        name="ironvm-c", layer=6, plane=1, language="C", kind="c",
        tagline="55 KB zero-dep C11 64-bit RISC sandbox VM with byte-level explicit/S-Box/implicit-flow DIFT",
        guarantee="130 MIPS execution + 4.64 us atomic snapshot rollback + 10/10 breakout attacks defeated",
        attack_tags=("T1055", "AML.T0051", "AML.T0048"),
        repo_url="https://github.com/jdishongh3/ironvm-c",
        lab_url="https://jdishongh3.github.io/ironvm-c/studio.html",
        report_url="https://jdishongh3.github.io/ironvm-c/report.html",
        verify_args=("chaos",),
    ),
    RepoSpec(
        name="sentinel-linux", layer=20, plane=1, language="Python", kind="py_gui",
        tagline="6-workspace Linux Blue-Team PyQt6 workstation backed by hardened C++20 ELF64/proc/Merkle engine",
        guarantee="100/100 A+ ELF64 hardening, zero-subprocess /proc & /proc/net forensics + CIS + Merkle FIM",
        attack_tags=("T1055", "T1548", "T1048"),
        repo_url="https://github.com/jdishongh3/sentinel-linux",
        lab_url="https://jdishongh3.github.io/sentinel-linux/hardening-lab.html",
        report_url="https://jdishongh3.github.io/sentinel-linux/report.html",
        verify_args=("audit",),
        binary_rel="bin/sentinel-linux",
        gui_command=("bin/sentinel-linux", "gui"),
    ),

    # ==================== PLANE II: WIRE, PROTOCOL, JVM & SUPPLY CHAIN ====================
    RepoSpec(
        name="laminar-cpp", layer=7, plane=2, language="C++", kind="cpp",
        tagline="Zero-dep C++20 O(n) Thompson DFA (415 MB/s) + 5-lane chunk-invariant Unicode/Base64 firewall",
        guarantee="0.89x ReDoS linearity + 1,072/1,072 chunk-invariance schedules + 12/12 evasion attacks blocked",
        attack_tags=("AML.T0051", "AML.T0054", "T1027"),
        repo_url="https://github.com/jdishongh3/laminar-cpp",
        lab_url="https://jdishongh3.github.io/laminar-cpp/lab.html",
        report_url="https://jdishongh3.github.io/laminar-cpp/report.html",
        verify_args=("chaos",),
    ),
    RepoSpec(
        name="bytewarden-java", layer=8, plane=2, language="Java", kind="java",
        tagline="99 KB pure Java 21/25 JVMS §4 bytecode gadget-chain prover, 0xACED wire firewall & live RASP",
        guarantee="308k classes/sec Virtual-Thread BFS prover + 11B zero-ASM bytecode neutralizer + 12/12 blocked",
        attack_tags=("T1190", "T1059", "T1195"),
        repo_url="https://github.com/jdishongh3/bytewarden-java",
        lab_url="https://jdishongh3.github.io/bytewarden-java/lab.html",
        report_url="https://jdishongh3.github.io/bytewarden-java/report.html",
        verify_args=("chaos",),
    ),
    RepoSpec(
        name="mcp-lattice", layer=9, plane=2, language="Python", kind="python",
        tagline="Zero-dep runtime Dual-Lattice IFC proxy, MCP rug-pull quarantine & 7-channel secret firewall",
        guarantee="~38 us/call live stdio MCP enforcement + SHA-256 hash-chained forensic ledger",
        attack_tags=("AML.T0051", "AML.T0053", "T1048"),
        repo_url="https://github.com/jdishongh3/mcp-lattice",
        lab_url="https://jdishongh3.github.io/mcp-lattice/demo-report.html",
        report_url="https://jdishongh3.github.io/mcp-lattice/demo-report.html",
        verify_args=("demo",),
        python_module="mcp_lattice.cli",
    ),
    RepoSpec(
        name="trajectory-gap", layer=12, plane=2, language="Python", kind="python",
        tagline="TrajectoryGate v0.6.0: mcp.lock SHA-256 pinning, Two-Room Airlocks, Passkey Quorum & TCR@N",
        guarantee="Deterministic mcp.lock CI gate, k-of-n WebAuthn P-256 quorum, SQLite WAL ledger & TCR@N",
        attack_tags=("AML.T0051", "AML.T0048", "T1195"),
        repo_url="https://github.com/jdishongh3/trajectory-gap",
        lab_url="https://jdishongh3.github.io/trajectory-gap/lab.html",
        report_url="https://jdishongh3.github.io/trajectory-gap/deck.html",
        verify_args=("demo",),
        python_module="trajectory_gap.cli",
    ),
    RepoSpec(
        name="verievolve", layer=23, plane=2, language="Python", kind="python",
        tagline="Proof-gated evolutionary code superoptimizer with zero-trust sandboxing & SLSA/SARIF provenance",
        guarantee="Paired AB/BA statistical verification + AST policy guard + hash-chained SLSA attestation",
        attack_tags=("T1195", "AML.T0048", "T1059"),
        repo_url="https://github.com/jdishongh3/verievolve",
        lab_url="https://github.com/jdishongh3/verievolve",
        report_url="https://github.com/jdishongh3/verievolve/blob/main/BENCHMARK_REPORT.md",
        verify_args=("unittest",),
        python_module="verievolve",
    ),

    # ==================== PLANE III: FORMAL VERIFICATION, CAPABILITIES & ZK ====================
    RepoSpec(
        name="proofgate-lean", layer=21, plane=3, language="Lean 4", kind="lean_prebuilt",
        tagline="57 kernel-checked Lean 4 theorems (0 sorry) + CompCert-style verified PolicyVM compiler",
        guarantee="Unbounded budget, Tier-3 HITL, relational non-interference & 2.1M evals/sec verified binary",
        attack_tags=("AML.T0051", "AML.T0048", "T1548"),
        repo_url="https://github.com/jdishongh3/proofgate-lean",
        lab_url="https://jdishongh3.github.io/proofgate-lean/studio.html",
        report_url="https://jdishongh3.github.io/proofgate-lean/report.html",
        verify_args=("demo",),
        binary_rel=".lake/build/bin/proofgate",
    ),
    RepoSpec(
        name="flowproof", layer=11, plane=3, language="Python", kind="python",
        tagline="Zero-dep Bounded Model Checker, multi-turn attack-path synthesizer & Min Hitting-Set solver",
        guarantee="Exact Branch-and-Bound minimal remediation + closed-loop SHA-256 Proof Certificates (~0.5 ms)",
        attack_tags=("AML.T0051", "AML.T0053", "T1048"),
        repo_url="https://github.com/jdishongh3/flowproof",
        lab_url="https://jdishongh3.github.io/flowproof/studio.html",
        report_url="https://jdishongh3.github.io/flowproof/report.html",
        verify_args=("demo",),
        python_module="flowproof.cli",
    ),
    RepoSpec(
        name="capchain", layer=10, plane=3, language="Python", kind="python",
        tagline="Zero-dep NDSS HMAC-SHA256 Macaroons, anti-taint-laundering delegation & RFC 6962 Merkle receipts",
        guarantee="~17.8 us offline capability attenuation + selective-disclosure proofs + 8/8 attacks blocked",
        attack_tags=("T1550", "AML.T0048", "T1548"),
        repo_url="https://github.com/jdishongh3/capchain",
        lab_url="https://jdishongh3.github.io/capchain/playground.html",
        report_url="https://jdishongh3.github.io/capchain/report.html",
        verify_args=("demo",),
        python_module="capchain.cli",
    ),
    RepoSpec(
        name="zk-trajectory", layer=15, plane=3, language="Rust", kind="rust_prebuilt",
        tagline="Zero-dep Pure Safe Rust Goldilocks zk-STARK Prover/Verifier (42-col Agentic Policy AIR, >112b)",
        guarantee="11.36 ms prove / 1.08 ms verify + DEEP-ALI + FRI + 10/10 cryptographic forgeries blocked",
        attack_tags=("AML.T0048", "PQC-HNDL", "T1550"),
        repo_url="https://github.com/jdishongh3/zk-trajectory",
        lab_url="https://jdishongh3.github.io/zk-trajectory/studio.html",
        report_url="https://jdishongh3.github.io/zk-trajectory/report.html",
        verify_args=("chaos",),
        binary_rel="target/release/zk-trajectory",
    ),

    # ==================== PLANE IV: POST-QUANTUM CRYPTO, BLIND FHE & THRESHOLD MPC ====================
    RepoSpec(
        name="lattice-asm", layer=3, plane=4, language="Assembly", kind="asm",
        tagline="26.6 KB zero-libc x86-64 AVX2 NIST FIPS 203 ML-KEM-768 (20.9x NTT speedup) + rdtsc Dudect",
        guarantee="0 div/idiv opcodes, branchless FO reject, 10/10 verified & live bilateral OpenSSL 3.6.5 interop",
        attack_tags=("PQC-HNDL", "PQC-TIMING", "T1040"),
        repo_url="https://github.com/jdishongh3/lattice-asm",
        lab_url="https://jdishongh3.github.io/lattice-asm/lab.html",
        report_url="https://jdishongh3.github.io/lattice-asm/report.html",
        verify_args=("chaos",),
    ),
    RepoSpec(
        name="signet-pq-asm", layer=4, plane=4, language="Assembly", kind="asm",
        tagline="32.9 KB zero-libc x86-64 AVX2 NIST FIPS 204 ML-DSA-65 (5.58x NTT speedup) + binary self-sign",
        guarantee="0.54 ms Sign+Verify, 0 div/idiv opcodes, 12/12 chaos + live OpenSSL 3.6.5 interop",
        attack_tags=("PQC-HNDL", "PQC-TIMING", "T1195"),
        repo_url="https://github.com/jdishongh3/signet-pq-asm",
        lab_url="https://jdishongh3.github.io/signet-pq-asm/lab.html",
        report_url="https://jdishongh3.github.io/signet-pq-asm/report.html",
        verify_args=("chaos",),
    ),
    RepoSpec(
        name="quorum-pq", layer=16, plane=4, language="Go", kind="go",
        tagline="Pure Go FIPS 203 ML-KEM-768, IETF X-Wing, XMSS/WOTS+, GF(256) Shamir 3-of-5 VSS & 3f+1 PQ-BFT",
        guarantee="25/25 seeds bit-exact vs Go crypto/mlkem, OpenSSL 3.6.5 interop & 12/12 Byzantine attacks",
        attack_tags=("PQC-HNDL", "T1550", "AML.T0048"),
        repo_url="https://github.com/jdishongh3/quorum-pq",
        lab_url="https://jdishongh3.github.io/quorum-pq/lab.html",
        report_url="https://jdishongh3.github.io/quorum-pq/report.html",
        verify_args=("chaos",),
    ),
    RepoSpec(
        name="blindgate-fhe", layer=17, plane=4, language="Zig", kind="zig_prebuilt",
        tagline="Zero-dep Pure Zig Goldilocks TFHE + Programmable Bootstrapping Blind Cloud AI Firewall",
        guarantee="30-PBS encrypted policy & ML risk firewall with 0 plaintext bits in cloud RAM + 12/12 attacks",
        attack_tags=("PQC-HNDL", "T1003", "AML.T0048"),
        repo_url="https://github.com/jdishongh3/blindgate-fhe",
        lab_url="https://jdishongh3.github.io/blindgate-fhe/studio.html",
        report_url="https://jdishongh3.github.io/blindgate-fhe/report.html",
        verify_args=("chaos",),
        binary_rel="zig-out/bin/blindgate-fhe",
    ),
    RepoSpec(
        name="trinity-pqc", layer=18, plane=4, language="C++", kind="cpp",
        tagline="Zero-dep C++20 Complete NIST PQC Trinity (ML-KEM + ML-DSA + SLH-DSA) + PQ-PKI + PQ-TLS 1.3",
        guarantee="4/4 live bilateral OpenSSL 3.6.5 proofs + hardware rdtscp Dudect + 16/16 attacks verified",
        attack_tags=("PQC-HNDL", "T1040", "T1557"),
        repo_url="https://github.com/jdishongh3/trinity-pqc",
        lab_url="https://jdishongh3.github.io/trinity-pqc/lab.html",
        report_url="https://jdishongh3.github.io/trinity-pqc/report.html",
        verify_args=("chaos",),
    ),
    RepoSpec(
        name="cerberus-pq", layer=22, plane=4, language="C", kind="c",
        tagline="143 KB Pure C11 + 256-bit AVX2 Zero-Recon 3-of-5 Threshold ML-DSA-65 & ML-KEM-768 MPC + TCP",
        guarantee="Identifiable Byzantine Abort (>4.18M norm), 523 us Proactive Refresh, Threshold X.509v3 & 4/4 OpenSSL",
        attack_tags=("PQC-HNDL", "T1003", "T1550"),
        repo_url="https://github.com/jdishongh3/cerberus-pq",
        lab_url="https://jdishongh3.github.io/cerberus-pq/lab.html",
        report_url="https://jdishongh3.github.io/cerberus-pq/report.html",
        verify_args=("chaos",),
    ),

    # ==================== PLANE V: ENTERPRISE CORE ERP & MAINFRAME ====================
    RepoSpec(
        name="mainframe-aegis", layer=14, plane=5, language="COBOL/ABAP", kind="mainframe",
        tagline="Clean-Core SAP S/4HANA ABAP 7.58 <-> IBM z/OS COBOL COMP-3 bilateral cryptographic firewall",
        guarantee="SOX SoD toxic-combo matrix (XK02+F110PAY), EBCDIC CP037 defense, ISO 7064 IBAN & HMAC-SHA256",
        attack_tags=("T1565", "AML.T0048", "T1078"),
        repo_url="https://github.com/jdishongh3/mainframe-aegis",
        lab_url="https://jdishongh3.github.io/mainframe-aegis/studio.html",
        report_url="https://jdishongh3.github.io/mainframe-aegis/report.html",
        verify_args=("verify-erp",),
    ),

    # ==================== PLANE VI: PURPLE-TEAM TELEMETRY & GOVERNANCE ====================
    RepoSpec(
        name="purpletrace", layer=13, plane=6, language="Go", kind="go",
        tagline="Zero-dep Go unified MITRE ATT&CK x ATLAS stateful correlator (992k eps), Wilson CI & QA",
        guarantee="1.0 us/event sliding-window correlation, cross-plane kill chains & 12/12 Grade A robustness",
        attack_tags=("T1048", "AML.T0048", "AML.T0051"),
        repo_url="https://github.com/jdishongh3/purpletrace",
        lab_url="https://jdishongh3.github.io/purpletrace/heatmap.html",
        report_url="https://jdishongh3.github.io/purpletrace/report.html",
        verify_args=("qa",),
    ),
    RepoSpec(
        name="vanguard-pq", layer=19, plane=6, language="Python", kind="py_gui",
        tagline="6-workspace Post-Quantum Purple-Team PyQt6 workstation (Rust FFI ML-KEM/SLH-DSA + CBOM + Mosca)",
        guarantee="69.6M eps 18-rule ATT&CKxATLASxPQC correlator, CycloneDX 1.6 CBOM & 4/4 OpenSSL 3.6.5 interop",
        attack_tags=("PQC-HNDL", "T1048", "AML.T0048"),
        repo_url="https://github.com/jdishongh3/vanguard-pq",
        lab_url="https://jdishongh3.github.io/vanguard-pq/workbench.html",
        report_url="https://jdishongh3.github.io/vanguard-pq/report.html",
        verify_args=("exercise",),
        binary_rel="bin/vanguard-pq",
        gui_command=("bin/vanguard-pq", "gui"),
    ),
)

REPO_BY_NAME: dict[str, RepoSpec] = {r.name: r for r in REPOS}


def default_search_roots() -> list[Path]:
    roots: list[Path] = []
    env_root = os.environ.get("AEGIS_OMNI_REPOS_ROOT")
    if env_root:
        for part in env_root.split(os.pathsep):
            p = Path(part).expanduser()
            if p.is_dir():
                roots.append(p)
    home = Path.home()
    for cand in (home / "jdishongh3-github", home / "Downloads", Path(__file__).resolve().parent.parent.parent):
        if cand.is_dir() and cand not in roots:
            roots.append(cand)
    return roots


def discover_repo_path(repo_name: str, extra_roots: list[Path] | None = None) -> Path | None:
    if not repo_name or "/" in repo_name or "\\" in repo_name or repo_name in (".", "..") or "\x00" in repo_name:
        return None
    roots = list(extra_roots or []) + default_search_roots()
    for root in roots:
        try:
            root_resolved = root.resolve()
            cand = root / repo_name
            if cand.is_dir() and cand.resolve().is_relative_to(root_resolved):
                return cand
        except OSError:
            continue
    return None
