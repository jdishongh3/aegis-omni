"""Command-Line Interface & Desktop Launcher entrypoint for AEGIS-OMNI."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from aegis_omni import __version__
from aegis_omni.catalog import REPOS
from aegis_omni.exporters import (
    export_cyclonedx_cbom,
    export_html_dossier,
    export_sarif,
    export_signed_receipt,
    verify_receipt_file,
)
from aegis_omni.ffi import get_core
from aegis_omni.orchestrator import OmniOrchestrator
from aegis_omni.pipeline import PRESETS, ProofCarryingPipeline


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="aegis-omni",
        description="AEGIS-OMNI — Unified Proof-Carrying Enterprise AI Security Operating Console (24 Repos • 6 Planes)",
    )
    parser.add_argument("--version", action="version", version=f"AEGIS-OMNI {__version__}")
    sub = parser.add_subparsers(dest="cmd")

    sub.add_parser("gui", help="Launch the 6-workspace native Linux PyQt6 Enterprise Console (default)")
    sub.add_parser("self-audit", help="Verify C11 native core ELF64 hardening, SHA3/SHA256/HMAC & Merkle tamper defense")

    p_sw = sub.add_parser("sweep", help="Run live polyglot verification across all 24 @jdishongh3 repositories")
    p_sw.add_argument("--workers", type=int, default=6)
    p_sw.add_argument("--export-dir", type=str, default="", help="Optional output directory for HTML/JSON/SARIF/CBOM")

    p_pipe = sub.add_parser("pipeline", help="Execute a 6-Plane Proof-Carrying Trajectory Pipeline preset")
    p_pipe.add_argument("--scenario", choices=list(PRESETS.keys()) + ["all"], default="all")
    p_pipe.add_argument("--fast", action="store_true", help="Use C11 core only (skip external subprocesses)")
    p_pipe.add_argument("--json", action="store_true", help="Emit JSON output")

    p_rep = sub.add_parser("run-repo", help="Build (if needed) and verify a single @jdishongh3 repository")
    p_rep.add_argument("name", choices=[r.name for r in REPOS])

    p_vr = sub.add_parser("verify-receipt", help="Offline verify an exported Proof-Carrying JSON receipt's SHA3-256 & Merkle chain")
    p_vr.add_argument("path", type=str, help="Path to exported aegis_omni_receipt.json")

    args = parser.parse_args(argv)
    cmd = args.cmd or "gui"

    if cmd == "gui":
        from aegis_omni.gui.main_window import launch_gui
        return launch_gui()

    core = get_core()
    if cmd == "verify-receipt":
        ok_vr, msg_vr = verify_receipt_file(Path(args.path), core=core)
        print(msg_vr)
        return 0 if ok_vr else 1

    if cmd == "self-audit":
        ha = core.host_audit()
        kat_sha3 = core.sha3_256_hex(b"abc") == "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"
        kat_sha256 = core.sha256(b"abc").hex() == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        kat_hmac = (
            core.hmac_sha256_hex(b"Jefe", b"what do ya want for nothing?")
            == "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        )
        kats_ok = kat_sha3 and kat_sha256 and kat_hmac
        orch = OmniOrchestrator(core=core)
        orch.ledger.append("self-audit", 1, "PASSED", ha.summary)
        ok_int, msg_int = orch.ledger.verify_integrity()
        ok_t, msg_t = orch.ledger.tamper_self_test()
        print(
            f"{core.version}\n"
            f"{ha.summary}\n"
            f"CRYPTO KATs: SHA3-256={kat_sha3} SHA-256={kat_sha256} HMAC-SHA256={kat_hmac}\n"
            f"{msg_int}\n"
            f"{msg_t}"
        )
        return 0 if (ha.score == 100 and kats_ok and ok_int and ok_t) else 1

    orch = OmniOrchestrator(core=core)

    if cmd == "run-repo":
        res = orch.run_repo(args.name)
        print(f"[{res.status}] {res.repo} ({res.elapsed_ms:.1f} ms) | {res.summary}")
        print(res.output)
        return 0 if res.passed else 1

    if cmd == "pipeline":
        pipe = ProofCarryingPipeline(orch, core)
        keys = list(PRESETS.keys()) if args.scenario == "all" else [args.scenario]
        verdicts = []
        for k in keys:
            p = PRESETS[k]
            if args.fast:
                from dataclasses import replace
                p = replace(p, deep_engine_exec=False)
            v = pipe.execute(p)
            verdicts.append(v)
            if not args.json:
                print(f"{v.scenario_id:<22} -> {v.overall_decision:<28} ({v.total_ms:6.1f}ms) blocks={v.blocking_planes} pq_ossl={v.pq_verified_openssl}")
        if args.json:
            print(json.dumps([v.to_dict() for v in verdicts], indent=2))
        return 0

    if cmd == "sweep":
        workers = max(1, min(int(args.workers), len(REPOS)))
        results = orch.run_full_sweep(max_workers=workers)
        passed = sum(1 for r in results if r.passed)
        failed = sum(1 for r in results if r.status == "FAILED")
        score, grade = orch.composite_score()
        print(f"\nAEGIS-OMNI FULL SWEEP: {passed}/{len(results)} PASSED | Score={score}/100 ({grade}) | Merkle={orch.ledger.root_hex[:24]}...")
        for r in results:
            print(f"  P{r.plane} L{r.layer:02d} {r.repo:<18} {r.language:<10} {r.status:<10} {r.elapsed_ms:8.1f}ms | {r.summary}")
        if args.export_dir:
            d = Path(args.export_dir)
            pipe = ProofCarryingPipeline(orch, core)
            lv = pipe.execute(PRESETS["unicode_injection"])
            export_html_dossier(orch, d / "report.html", lv)
            export_signed_receipt(orch, d / "aegis_omni_receipt.json", lv)
            export_sarif(orch, d / "aegis_omni.sarif.json", lv)
            export_cyclonedx_cbom(orch, d / "aegis_omni_cbom.cdx.json")
            print(f"Exported dossier artifacts to {d}")
        return 1 if failed > 0 else 0

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
