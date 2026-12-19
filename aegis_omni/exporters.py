"""Enterprise Cryptographic Dossier Exporters: Executive HTML, SARIF 2.1.0, CycloneDX 1.6 CBOM & JSON Receipt."""

from __future__ import annotations

import html
import json
from datetime import datetime, timezone
from pathlib import Path

from aegis_omni import __version__
from aegis_omni.catalog import PLANE_BY_ID, PLANES, REPOS
from aegis_omni.orchestrator import OmniOrchestrator, RepoRunResult
from aegis_omni.pipeline import PipelineVerdict


def export_signed_receipt(
    orch: OmniOrchestrator,
    out_path: Path,
    last_verdict: PipelineVerdict | None = None,
) -> Path:
    ha = orch.core.host_audit()
    score, grade = orch.composite_score()
    intact, verify_msg = orch.ledger.verify_integrity()
    payload = {
        "schema": "aegis-omni/proof-carrying-receipt/v1",
        "version": __version__,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "composite_score": score,
        "grade": grade,
        "host_audit": {
            "elf64_score": ha.score,
            "pie": ha.is_pie,
            "nx": ha.has_nx,
            "full_relro": ha.has_full_relro,
            "rwx_segments": ha.rwx_segments,
            "aslr_level": ha.aslr_level,
            "summary": ha.summary,
        },
        "merkle_ledger": {
            "root_hex": orch.ledger.root_hex,
            "entry_count": len(orch.ledger.entries),
            "integrity_ok": intact,
            "integrity_note": verify_msg,
            "entries": [e.__dict__ for e in orch.ledger.entries],
        },
        "repositories": [
            orch.results[r.name].to_dict() if r.name in orch.results else {
                "repo": r.name, "layer": r.layer, "plane": r.plane,
                "language": r.language, "status": orch.probe_status(r),
            }
            for r in REPOS
        ],
        "latest_pipeline_verdict": last_verdict.to_dict() if last_verdict else None,
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return out_path


def export_sarif(orch: OmniOrchestrator, out_path: Path, last_verdict: PipelineVerdict | None = None) -> Path:
    results = []
    for r in orch.results.values():
        if not r.passed and r.status == "FAILED":
            results.append({
                "ruleId": f"AEGIS-OMNI-P{r.plane}-{r.repo}",
                "level": "error",
                "message": {"text": f"{r.repo}: {r.summary}"},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": r.repo_path or r.repo}}}],
            })
    if last_verdict and not last_verdict.allowed:
        for st in last_verdict.stages:
            if not st.allowed:
                results.append({
                    "ruleId": f"PCTP-PLANE-{st.plane}",
                    "level": "error",
                    "message": {"text": f"Plane {st.roman} ({st.name}) blocked action '{last_verdict.scenario_id}': {st.headline}"},
                    "locations": [{"physicalLocation": {"artifactLocation": {"uri": f"pipeline://{last_verdict.scenario_id}"}}}],
                })
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "AEGIS-OMNI",
                    "version": __version__,
                    "informationUri": "https://github.com/jdishongh3/aegis-omni",
                }
            },
            "results": results,
        }],
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(sarif, indent=2), encoding="utf-8")
    return out_path


def export_cyclonedx_cbom(orch: OmniOrchestrator, out_path: Path) -> Path:
    components = []
    for r in REPOS:
        st = orch.results[r.name].status if r.name in orch.results else orch.probe_status(r)
        components.append({
            "type": "library" if r.plane in (1, 2, 3, 4) else "application",
            "name": f"jdishongh3/{r.name}",
            "version": "1.0.0",
            "description": r.tagline,
            "externalReferences": [{"type": "vcs", "url": r.repo_url}],
            "properties": [
                {"name": "aegis:plane", "value": PLANE_BY_ID[r.plane].roman},
                {"name": "aegis:layer", "value": str(r.layer)},
                {"name": "aegis:language", "value": r.language},
                {"name": "aegis:status", "value": st},
            ],
        })
    cbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "component": {
                "type": "application",
                "name": "aegis-omni",
                "version": __version__,
                "description": "Unified 6-Plane, 24-Repository Proof-Carrying Enterprise AI Security Console",
            },
        },
        "components": components,
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(cbom, indent=2), encoding="utf-8")
    return out_path


def export_html_dossier(
    orch: OmniOrchestrator,
    out_path: Path,
    last_verdict: PipelineVerdict | None = None,
) -> Path:
    ha = orch.core.host_audit()
    score, grade = orch.composite_score()
    passed_cnt = sum(1 for r in orch.results.values() if r.passed)
    total_cnt = len(REPOS)
    root_hex = orch.ledger.root_hex

    # Build inline SVG horizontal bar chart of plane verification coverage
    svg_bars = []
    for idx, p in enumerate(PLANES):
        p_repos = [r for r in REPOS if r.plane == p.plane_id]
        p_pass = sum(1 for r in p_repos if r.name in orch.results and orch.results[r.name].passed)
        y = 18 + idx * 34
        pct = (p_pass / len(p_repos)) if p_repos else 0.0
        w = max(8, int(pct * 380))
        svg_bars.append(
            f'<text x="8" y="{y+14}" fill="#cbd5e1" font-size="11.5" font-weight="600" font-family="Inter,sans-serif">Plane {p.roman}: {html.escape(p.short_name)}</text>'
            f'<rect x="200" y="{y}" width="380" height="20" rx="5" fill="#131e33" stroke="#223250"/>'
            f'<rect x="200" y="{y}" width="{w}" height="20" rx="5" fill="{p.color}"/>'
            f'<text x="592" y="{y+14}" fill="#eef3fc" font-size="11.5" font-family="ui-monospace,monospace">{p_pass}/{len(p_repos)} PASS</text>'
        )
    svg_html = f'<svg viewBox="0 0 680 {len(PLANES)*34+24}" style="width:100%;max-width:680px;display:block">{"".join(svg_bars)}</svg>'

    rows_html = []
    for r in REPOS:
        res: RepoRunResult | None = orch.results.get(r.name)
        st = res.status if res else orch.probe_status(r)
        ms = f"{res.elapsed_ms:.1f} ms" if res else "—"
        sm = html.escape(res.summary if res else r.tagline)
        pf = html.escape(res.proof_hex if res else "—")
        cls = "ok" if st == "PASSED" else ("bad" if st == "FAILED" else "warn")
        rows_html.append(
            f"<tr><td><code>L{r.layer:02d}</code></td>"
            f"<td><a href='{r.repo_url}' target='_blank' rel='noopener'><strong>{html.escape(r.name)}</strong></a></td>"
            f"<td>Plane {PLANE_BY_ID[r.plane].roman}</td>"
            f"<td><code>{html.escape(r.language)}</code></td>"
            f"<td><span class='b {cls}'>{html.escape(st)}</span></td>"
            f"<td class='num'>{ms}</td>"
            f"<td><code>{pf}</code></td>"
            f"<td>{sm}</td></tr>"
        )

    pipe_section = ""
    if last_verdict:
        p_rows = []
        for s in last_verdict.stages:
            cls = "ok" if s.status == "PASS" else ("warn" if s.status == "MITIGATED" else "bad")
            p_rows.append(
                f"<tr><td><strong>Plane {s.roman}</strong></td><td>{html.escape(s.name)}</td>"
                f"<td><span class='b {cls}'>{html.escape(s.status)}</span></td>"
                f"<td class='num'>{s.elapsed_ms:.2f} ms</td>"
                f"<td>{html.escape(s.headline)}</td><td><code>{html.escape(s.proof_hex)}</code></td></tr>"
            )
        pipe_section = f"""
        <section class="card">
          <h2>Latest Proof-Carrying Trajectory Pipeline Run: {html.escape(last_verdict.title)}</h2>
          <p class="sub">Decision: <strong>{html.escape(last_verdict.overall_decision)}</strong> &middot;
             Merkle Root: <code>{html.escape(last_verdict.merkle_root_hex[:32])}...</code> &middot;
             PQ Seal: <code>{html.escape(last_verdict.pq_signature_alg)}</code></p>
          <div class="tw"><table>
            <thead><tr><th>Plane</th><th>Defense Layer</th><th>Status</th><th>Latency</th><th>Verdict</th><th>Proof</th></tr></thead>
            <tbody>{''.join(p_rows)}</tbody>
          </table></div>
        </section>"""

    doc = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>AEGIS-OMNI — Live 24-Repository Cryptographic Telemetry Dossier</title>
<style>
:root{{--bg:#060910;--panel:#0d1422;--ink:#eef3fc;--mut:#94a3b8;--line:#1f2e4a;--accent:#38bdf8;--ok:#22c55e;--warn:#f59e0b;--bad:#ef4444;--mono:'JetBrains Mono',ui-monospace,monospace}}
*{{box-sizing:border-box}}body{{margin:0;background:var(--bg);color:var(--ink);font:13.5px/1.55 Inter,system-ui,sans-serif;overflow-x:hidden}}
a{{color:var(--accent);text-decoration:none}}a:hover{{text-decoration:underline}}
.wrap{{max-width:1240px;margin:0 auto;padding:28px 20px 64px}}
header{{display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:12px;padding-bottom:16px;border-bottom:1px solid var(--line);margin-bottom:20px}}
h1{{margin:0;font-size:24px;letter-spacing:-.02em}}h2{{margin:0 0 10px;font-size:16.5px}}
.sub{{color:var(--mut);font-size:12.5px;margin:4px 0 12px}}
.kpis{{display:grid;grid-template-columns:repeat(5,1fr);gap:12px;margin-bottom:20px}}
@media(max-width:900px){{.kpis{{grid-template-columns:repeat(2,1fr)}}}}
.kpi{{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:14px}}
.kpi .v{{font:800 22px/1.15 Inter,sans-serif;color:#7dd3fc}}.kpi .v.ok{{color:var(--ok)}}
.kpi .l{{font-size:11.5px;color:var(--mut);margin-top:4px}}
.card{{background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:18px;margin-bottom:18px}}
.tw{{overflow-x:auto}}table{{width:100%;border-collapse:collapse;font-size:12.5px}}
th,td{{padding:9px 10px;border-bottom:1px solid var(--line);text-align:left;vertical-align:top}}
th{{color:var(--mut);font-size:11px;text-transform:uppercase;letter-spacing:.05em}}
td.num{{font-family:var(--mono);white-space:nowrap}}code{{font-family:var(--mono);font-size:11.5px;color:#93c5fd}}
.b{{display:inline-block;padding:2px 8px;border-radius:999px;font-size:11px;font-weight:700;white-space:nowrap}}
.b.ok{{background:rgba(34,197,94,.16);color:#86efac;border:1px solid rgba(34,197,94,.35)}}
.b.warn{{background:rgba(245,158,11,.16);color:#fde68a;border:1px solid rgba(245,158,11,.35)}}
.b.bad{{background:rgba(239,68,68,.16);color:#fecaca;border:1px solid rgba(239,68,68,.35)}}
</style></head><body><div class="wrap">
<header>
  <div>
    <h1>AEGIS-OMNI — Live 24-Repository Cryptographic Dossier</h1>
    <div class="sub">Generated {datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")} &middot; Native Core: {html.escape(ha.summary)}</div>
  </div>
  <div style="display:flex;gap:8px;flex-wrap:wrap">
    <a href="./index.html" style="padding:7px 12px;border:1px solid var(--line);border-radius:8px;background:var(--panel);color:var(--ink);font-weight:600">Overview</a>
    <a href="./simulator.html" style="padding:7px 12px;border:1px solid var(--line);border-radius:8px;background:var(--panel);color:var(--ink);font-weight:600">Live Paradigm Simulator</a>
    <a href="https://github.com/jdishongh3/aegis-omni" target="_blank" rel="noopener" style="padding:7px 12px;border:1px solid var(--line);border-radius:8px;background:var(--panel);color:var(--ink);font-weight:600">GitHub</a>
  </div>
</header>
<div class="kpis">
  <div class="kpi"><div class="v ok">{passed_cnt} / {total_cnt}</div><div class="l">Live Engines Verified</div></div>
  <div class="kpi"><div class="v ok">{score}/100 ({grade})</div><div class="l">Enterprise Posture Score</div></div>
  <div class="kpi"><div class="v">{ha.score}/100</div><div class="l">Native C11 ELF64 Hardening</div></div>
  <div class="kpi"><div class="v">6 Planes</div><div class="l">Silicon &rarr; Lean 4 &rarr; PQ MPC</div></div>
  <div class="kpi"><div class="v" style="font-size:14px;font-family:var(--mono)">{root_hex[:16]}...</div><div class="l">RFC 6962 Merkle Ledger Root</div></div>
</div>
<section class="card">
  <h2>6-Plane Defense-in-Depth Live Verification Coverage</h2>
  {svg_html}
</section>
{pipe_section}
<section class="card">
  <h2>All 24 Sovereign Repositories — Real Execution Telemetry &amp; Proof Seals</h2>
  <div class="tw"><table>
    <thead><tr><th>Layer</th><th>Repository</th><th>Plane</th><th>Language</th><th>Status</th><th>Latency</th><th>SHA3 Proof</th><th>Observed Verification Output</th></tr></thead>
    <tbody>{''.join(rows_html)}</tbody>
  </table></div>
</section>
</div></body></html>"""
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(doc, encoding="utf-8")
    return out_path
