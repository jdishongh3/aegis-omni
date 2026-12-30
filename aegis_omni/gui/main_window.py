"""AEGIS-OMNI 6-Workspace Native Linux PyQt6 Enterprise Security Operating Console."""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import webbrowser
from pathlib import Path
from typing import Any, Callable

from PyQt6 import QtCore, QtGui, QtWidgets

from aegis_omni import __version__
from aegis_omni.catalog import PLANE_BY_ID, PLANES, REPO_BY_NAME, REPOS
from aegis_omni.exporters import (
    export_cyclonedx_cbom,
    export_html_dossier,
    export_sarif,
    export_signed_receipt,
)
from aegis_omni.ffi import get_core
from aegis_omni.gui.theme import OMNI_QSS
from aegis_omni.gui.widgets import (
    AttackAtlasMatrixWidget,
    DefenseRadarWidget,
    KpiTile,
    MoscaQuantumChartWidget,
    PipelineFlowWidget,
)
from aegis_omni.orchestrator import OmniOrchestrator, RepoRunResult
from aegis_omni.pipeline import (
    PRESETS,
    ActionProposal,
    PipelineVerdict,
    ProofCarryingPipeline,
)


class _WorkerSignals(QtCore.QObject):
    finished = QtCore.pyqtSignal(object)
    error = QtCore.pyqtSignal(str)
    progress = QtCore.pyqtSignal(object, int, int)


class _TaskRunnable(QtCore.QRunnable):
    def __init__(self, fn: Callable[..., Any], *args, pass_progress: bool = False, **kwargs) -> None:
        super().__init__()
        self.fn = fn
        self.args = args
        self.kwargs = kwargs
        self.pass_progress = pass_progress
        self.signals = _WorkerSignals()

    def run(self) -> None:
        try:
            if self.pass_progress:
                res = self.fn(
                    *self.args,
                    on_progress=lambda obj, d, t: self.signals.progress.emit(obj, d, t),
                    **self.kwargs,
                )
            else:
                res = self.fn(*self.args, **self.kwargs)
            self.signals.finished.emit(res)
        except Exception as exc:
            self.signals.error.emit(str(exc))


class QuickPaletteDialog(QtWidgets.QDialog):
    """Ctrl+K Command Palette for instant navigation across all 24 repositories & workspaces."""

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.setWindowTitle("AEGIS-OMNI Command Palette (Ctrl+K)")
        self.resize(540, 380)
        self.selected_action: tuple[str, str] | None = None

        lay = QtWidgets.QVBoxLayout(self)
        self.inp = QtWidgets.QLineEdit()
        self.inp.setPlaceholderText("Type a repository (e.g. cerberus-pq, proofgate-lean), plane, or action...")
        lay.addWidget(self.inp)

        self.lst = QtWidgets.QListWidget()
        self.lst.setStyleSheet("QListWidget{background:#070d18;border:1px solid #213252;border-radius:8px;padding:4px;}")
        lay.addWidget(self.lst)

        self._items: list[tuple[str, str, str]] = [
            ("Workspace: Command Center", "ws", "0"),
            ("Workspace: Proof-Carrying Kill-Chain Pipeline", "ws", "1"),
            ("Workspace: 24-Repository Sovereign Matrix", "ws", "2"),
            ("Workspace: Post-Quantum, Blind FHE & Threshold MPC Vault", "ws", "3"),
            ("Workspace: Formal Verification & Policy Lab", "ws", "4"),
            ("Workspace: Purple-Team Matrix & Merkle Ledger", "ws", "5"),
            ("Action: Run Full 24-Repo Live Sweep", "act", "sweep"),
            ("Action: Export Board Cryptographic Dossier", "act", "export"),
        ]
        for r in REPOS:
            self._items.append((f"Repo [L{r.layer:02d} • {r.language}] {r.name} — {r.tagline[:52]}", "repo", r.name))

        self.inp.textChanged.connect(self._filter)
        self.inp.returnPressed.connect(self._accept_current)
        self.lst.itemActivated.connect(self._accept_item)
        self._filter("")

    def _accept_current(self) -> None:
        cur = self.lst.currentItem()
        if cur is not None:
            self._accept_item(cur)

    def _filter(self, txt: str) -> None:
        q = txt.strip().lower()
        self.lst.clear()
        for label, kind, val in self._items:
            if not q or q in label.lower():
                it = QtWidgets.QListWidgetItem(label)
                it.setData(QtCore.Qt.ItemDataRole.UserRole, (kind, val))
                self.lst.addItem(it)
        if self.lst.count() > 0:
            self.lst.setCurrentRow(0)

    def _accept_item(self, item: QtWidgets.QListWidgetItem) -> None:
        self.selected_action = item.data(QtCore.Qt.ItemDataRole.UserRole)
        self.accept()


class AegisOmniWindow(QtWidgets.QMainWindow):
    """Unified 6-Workspace Enterprise AI Security Console incorporating all 24 @jdishongh3 repos."""

    def __init__(self, orch: OmniOrchestrator | None = None) -> None:
        super().__init__()
        self.core = get_core()
        self.orch = orch or OmniOrchestrator(core=self.core)
        self.pipeline = ProofCarryingPipeline(self.orch, self.core)
        self.pool = QtCore.QThreadPool.globalInstance()
        self._active_workers: list[_TaskRunnable] = []
        self._sweep_running: bool = False
        self._host_audit = self.core.host_audit()
        self._last_verdict: PipelineVerdict | None = None
        self._selected_repo: str = "cerberus-pq"
        self._nav_btns: list[QtWidgets.QPushButton] = []

        self.setWindowTitle(f"AEGIS-OMNI v{__version__} — Unified Proof-Carrying Enterprise AI Security Console")
        self.resize(1460, 880)
        self.setMinimumSize(1180, 720)
        self.setStyleSheet(OMNI_QSS)

        self._build_ui()
        self._setup_shortcuts()
        self._refresh_all_views()

        # Run a fast initial clean pipeline evaluation (C11 core, <2ms) so Workspace 2 is live immediately
        self._execute_pipeline_preset("clean_authorized", deep=False)

    # =========================================================================
    # Shell Layout (Left Navigation Rail + Top Command Strip + 6 Workspaces)
    # =========================================================================
    def _build_ui(self) -> None:
        root = QtWidgets.QWidget()
        self.setCentralWidget(root)
        hlay = QtWidgets.QHBoxLayout(root)
        hlay.setContentsMargins(0, 0, 0, 0)
        hlay.setSpacing(0)

        # ---- Left Sidebar ----
        sidebar = QtWidgets.QFrame()
        sidebar.setObjectName("Sidebar")
        sidebar.setFixedWidth(242)
        slay = QtWidgets.QVBoxLayout(sidebar)
        slay.setContentsMargins(14, 16, 14, 14)
        slay.setSpacing(8)

        brand = QtWidgets.QLabel("AEGIS-OMNI")
        brand.setObjectName("BrandTitle")
        slay.addWidget(brand)

        bsub = QtWidgets.QLabel("Proof-Carrying Vertical AI Security\n24 Repos • 6 Planes • 10 Languages")
        bsub.setObjectName("BrandSub")
        slay.addWidget(bsub)

        ha = self.core.host_audit()
        self.lbl_core_badge = QtWidgets.QLabel(f"C11 CORE: ELF64 {ha.score}/100 (NX+PIE+RELRO)")
        self.lbl_core_badge.setObjectName("CoreBadge")
        self.lbl_core_badge.setWordWrap(True)
        slay.addWidget(self.lbl_core_badge)

        self.lbl_merkle_badge = QtWidgets.QLabel(f"MERKLE: {self.orch.ledger.root_hex[:18]}...")
        self.lbl_merkle_badge.setObjectName("MerkleBadge")
        slay.addWidget(self.lbl_merkle_badge)

        sep = QtWidgets.QFrame()
        sep.setFrameShape(QtWidgets.QFrame.Shape.HLine)
        sep.setStyleSheet("color:#1a2842; margin:4px 0;")
        slay.addWidget(sep)

        nav_specs = [
            ("1.  Command Center", 0),
            ("2.  Kill-Chain Pipeline", 1),
            ("3.  24-Repo Matrix", 2),
            ("4.  PQ && MPC Vault", 3),
            ("5.  Formal && Policy Lab", 4),
            ("6.  Purple-Team && Ledger", 5),
        ]
        for label, idx in nav_specs:
            btn = QtWidgets.QPushButton(label)
            btn.setProperty("class", "navBtn")
            btn.setCursor(QtCore.Qt.CursorShape.PointingHandCursor)
            btn.clicked.connect(lambda _=False, i=idx: self.switch_workspace(i))
            slay.addWidget(btn)
            self._nav_btns.append(btn)

        slay.addStretch(1)

        btn_palette = QtWidgets.QPushButton("Quick Jump  (Ctrl+K)")
        btn_palette.setProperty("class", "ghostBtn")
        btn_palette.clicked.connect(self._open_palette)
        slay.addWidget(btn_palette)

        btn_sweep_side = QtWidgets.QPushButton("Full 24-Repo Live Sweep")
        btn_sweep_side.setProperty("class", "emeraldBtn")
        btn_sweep_side.clicked.connect(self.start_full_sweep)
        slay.addWidget(btn_sweep_side)

        foot = QtWidgets.QLabel("@jdishongh3 • MIT License")
        foot.setStyleSheet("color:#5b7092; font-size:11px; margin-top:4px;")
        slay.addWidget(foot)

        hlay.addWidget(sidebar)

        # ---- Right Main Area ----
        right = QtWidgets.QWidget()
        rlay = QtWidgets.QVBoxLayout(right)
        rlay.setContentsMargins(0, 0, 0, 0)
        rlay.setSpacing(0)

        # Top status / command bar
        topbar = QtWidgets.QFrame()
        topbar.setObjectName("TopBar")
        topbar.setFixedHeight(52)
        tlay = QtWidgets.QHBoxLayout(topbar)
        tlay.setContentsMargins(18, 8, 18, 8)
        tlay.setSpacing(10)

        self.lbl_ws_title = QtWidgets.QLabel("Command Center — Sovereign 6-Plane Defense Fabric")
        self.lbl_ws_title.setStyleSheet("font-size:15px; font-weight:800; color:#f8fafc;")
        tlay.addWidget(self.lbl_ws_title)
        tlay.addStretch(1)

        self.prog_bar = QtWidgets.QProgressBar()
        self.prog_bar.setFixedWidth(210)
        self.prog_bar.setRange(0, len(REPOS))
        self.prog_bar.setValue(0)
        self.prog_bar.setFormat("Idle (%v/24)")
        tlay.addWidget(self.prog_bar)

        btn_export_top = QtWidgets.QPushButton("Export Dossier")
        btn_export_top.setProperty("class", "ghostBtn")
        btn_export_top.clicked.connect(self._export_dossier_dialog)
        tlay.addWidget(btn_export_top)

        rlay.addWidget(topbar)

        # Stacked 6 workspaces
        self.stack = QtWidgets.QStackedWidget()
        self.stack.addWidget(self._build_ws_command_center())
        self.stack.addWidget(self._build_ws_pipeline())
        self.stack.addWidget(self._build_ws_matrix())
        self.stack.addWidget(self._build_ws_pq_vault())
        self.stack.addWidget(self._build_ws_formal_lab())
        self.stack.addWidget(self._build_ws_purple_ledger())
        rlay.addWidget(self.stack, 1)

        hlay.addWidget(right, 1)
        self.switch_workspace(0)

    def _setup_shortcuts(self) -> None:
        for i in range(6):
            sc = QtGui.QShortcut(QtGui.QKeySequence(f"Ctrl+{i+1}"), self)
            sc.activated.connect(lambda idx=i: self.switch_workspace(idx))
        QtGui.QShortcut(QtGui.QKeySequence("Ctrl+K"), self).activated.connect(self._open_palette)
        QtGui.QShortcut(QtGui.QKeySequence("Ctrl+R"), self).activated.connect(self.start_full_sweep)
        QtGui.QShortcut(QtGui.QKeySequence("Ctrl+E"), self).activated.connect(self._export_dossier_dialog)

    def switch_workspace(self, idx: int) -> None:
        titles = [
            "Command Center — Sovereign 6-Plane Defense Fabric (All 24 Repositories)",
            "Proof-Carrying Kill-Chain Pipeline — Live 6-Plane AI Action Enforcement",
            "24-Repository Sovereign Matrix — Out-of-Tree Builder & Live Polyglot Runner",
            "Post-Quantum Cryptography, Blind FHE & 3-of-5 Threshold MPC Vault",
            "Mechanized Formal Verification (Lean 4), Capabilities & Agentic Policy Lab",
            "Unified Purple-Team ATT&CK × ATLAS Matrix, Host Forensics & Merkle Ledger",
        ]
        self.stack.setCurrentIndex(idx)
        self.lbl_ws_title.setText(titles[idx])
        for i, btn in enumerate(self._nav_btns):
            btn.setProperty("active", "true" if i == idx else "false")
            btn.style().unpolish(btn)
            btn.style().polish(btn)

    # =========================================================================
    # WORKSPACE 1: Command Center
    # =========================================================================
    def _build_ws_command_center(self) -> QtWidgets.QWidget:
        w = QtWidgets.QWidget()
        vlay = QtWidgets.QVBoxLayout(w)
        vlay.setContentsMargins(16, 14, 16, 14)
        vlay.setSpacing(12)

        # KPI Strip
        krow = QtWidgets.QHBoxLayout()
        krow.setSpacing(10)
        self.kpi_engines = KpiTile("Sovereign Engines", "0 / 24", "Click Full Sweep to verify live", "#38bdf8")
        self.kpi_score = KpiTile("Posture Score", "92 / 100", "Grade A • 6 Planes Active", "#34d399")
        self.kpi_core = KpiTile("Native C11 Core", "100 / 100", "PIE + NX + Full RELRO + 0 RWX", "#22d3ee")
        self.kpi_pq = KpiTile("Threshold PQ & FHE", "3-of-5 MPC", "ML-DSA + ML-KEM + Blind TFHE", "#a78bfa")
        self.kpi_merkle = KpiTile("Merkle Ledger", "0 Entries", "RFC 6962 SHA3-256 Sealed", "#f59e0b")
        for tile in (self.kpi_engines, self.kpi_score, self.kpi_core, self.kpi_pq, self.kpi_merkle):
            krow.addWidget(tile)
        vlay.addLayout(krow)

        # Main Split: Radar Left, Plane Summary + Telemetry Feed Right
        split = QtWidgets.QSplitter(QtCore.Qt.Orientation.Horizontal)

        radar_card = QtWidgets.QFrame()
        radar_card.setProperty("class", "card")
        rl = QtWidgets.QVBoxLayout(radar_card)
        rl.setContentsMargins(12, 10, 12, 10)
        rh = QtWidgets.QLabel("Interactive 6-Plane Defense-in-Depth Radar (Click any of 24 Repo Nodes)")
        rh.setProperty("class", "sectionTitle")
        rl.addWidget(rh)
        self.radar = DefenseRadarWidget()
        self.radar.repoClicked.connect(self._jump_to_repo)
        rl.addWidget(self.radar, 1)
        split.addWidget(radar_card)

        right_card = QtWidgets.QFrame()
        right_card.setProperty("class", "card")
        rr = QtWidgets.QVBoxLayout(right_card)
        rr.setContentsMargins(14, 12, 14, 12)
        rr.setSpacing(10)

        rr_hdr = QtWidgets.QLabel("6-Plane Readiness & Live Operations")
        rr_hdr.setProperty("class", "sectionTitle")
        rr.addWidget(rr_hdr)

        self.plane_labels: dict[int, QtWidgets.QLabel] = {}
        for pl in PLANES:
            row = QtWidgets.QFrame()
            row.setStyleSheet(f"QFrame{{background:#070d18; border:1px solid #1b2a46; border-left:3px solid {pl.color}; border-radius:7px;}}")
            hl = QtWidgets.QHBoxLayout(row)
            hl.setContentsMargins(10, 6, 10, 6)
            lbl_name = QtWidgets.QLabel(f"<b>Plane {pl.roman}:</b> {pl.short_name}")
            lbl_name.setStyleSheet("border:none; background:transparent;")
            lbl_cnt = QtWidgets.QLabel("—")
            lbl_cnt.setStyleSheet("border:none; background:transparent; font-family:'JetBrains Mono',monospace; font-size:11.5px; color:#93c5fd;")
            hl.addWidget(lbl_name, 1)
            hl.addWidget(lbl_cnt)
            self.plane_labels[pl.plane_id] = lbl_cnt
            rr.addWidget(row)

        act_row = QtWidgets.QHBoxLayout()
        btn_go_sweep = QtWidgets.QPushButton("Run All 24 Repos Live")
        btn_go_sweep.setProperty("class", "emeraldBtn")
        btn_go_sweep.clicked.connect(self.start_full_sweep)
        btn_go_pipe = QtWidgets.QPushButton("Open Kill-Chain Simulator")
        btn_go_pipe.setProperty("class", "primaryBtn")
        btn_go_pipe.clicked.connect(lambda: self.switch_workspace(1))
        act_row.addWidget(btn_go_sweep)
        act_row.addWidget(btn_go_pipe)
        rr.addLayout(act_row)

        feed_lbl = QtWidgets.QLabel("Live Cryptographic Event Stream")
        feed_lbl.setProperty("class", "muted")
        rr.addWidget(feed_lbl)
        self.txt_feed = QtWidgets.QPlainTextEdit()
        self.txt_feed.setProperty("class", "console")
        self.txt_feed.setReadOnly(True)
        rr.addWidget(self.txt_feed, 1)

        split.addWidget(right_card)
        split.setSizes([680, 520])
        vlay.addWidget(split, 1)
        return w

    # =========================================================================
    # WORKSPACE 2: Proof-Carrying Kill-Chain Pipeline (PCTP)
    # =========================================================================
    def _build_ws_pipeline(self) -> QtWidgets.QWidget:
        w = QtWidgets.QWidget()
        vlay = QtWidgets.QVBoxLayout(w)
        vlay.setContentsMargins(16, 12, 16, 14)
        vlay.setSpacing(10)

        # Controls card
        ctrl = QtWidgets.QFrame()
        ctrl.setProperty("class", "card")
        cl = QtWidgets.QVBoxLayout(ctrl)
        cl.setContentsMargins(14, 10, 14, 10)
        cl.setSpacing(8)

        r1 = QtWidgets.QHBoxLayout()
        r1.addWidget(QtWidgets.QLabel("Enterprise Attack / Settlement Preset:"))
        self.cmb_preset = QtWidgets.QComboBox()
        for key, prop in PRESETS.items():
            self.cmb_preset.addItem(prop.title, key)
        self.cmb_preset.currentIndexChanged.connect(self._load_preset_into_form)
        r1.addWidget(self.cmb_preset, 1)

        self.btn_run_pipe = QtWidgets.QPushButton("Execute 6-Plane Live Pipeline")
        self.btn_run_pipe.setProperty("class", "primaryBtn")
        self.btn_run_pipe.clicked.connect(self._on_run_pipeline_clicked)
        r1.addWidget(self.btn_run_pipe)
        cl.addLayout(r1)

        r2 = QtWidgets.QHBoxLayout()
        r2.addWidget(QtWidgets.QLabel("Payload:"))
        self.inp_payload = QtWidgets.QLineEdit()
        r2.addWidget(self.inp_payload, 3)
        r2.addWidget(QtWidgets.QLabel("IBAN:"))
        self.inp_iban = QtWidgets.QLineEdit()
        self.inp_iban.setFixedWidth(215)
        r2.addWidget(self.inp_iban)
        r2.addWidget(QtWidgets.QLabel("SAP T-Codes:"))
        self.inp_tcodes = QtWidgets.QLineEdit()
        self.inp_tcodes.setFixedWidth(120)
        r2.addWidget(self.inp_tcodes)
        cl.addLayout(r2)

        r3 = QtWidgets.QHBoxLayout()
        r3.addWidget(QtWidgets.QLabel("Risk Tier (0..3):"))
        self.spn_tier = QtWidgets.QSpinBox()
        self.spn_tier.setRange(0, 3)
        self.spn_tier.setFixedWidth(68)
        r3.addWidget(self.spn_tier)
        r3.addWidget(QtWidgets.QLabel("Amount ($):"))
        self.spn_amt = QtWidgets.QSpinBox()
        self.spn_amt.setRange(0, 10000000)
        self.spn_amt.setSingleStep(5000)
        self.spn_amt.setFixedWidth(120)
        r3.addWidget(self.spn_amt)
        r3.addWidget(QtWidgets.QLabel("Hard Budget Cap ($):"))
        self.spn_cap = QtWidgets.QSpinBox()
        self.spn_cap.setRange(1000, 10000000)
        self.spn_cap.setSingleStep(10000)
        self.spn_cap.setFixedWidth(120)
        r3.addWidget(self.spn_cap)
        r3.addStretch(1)
        cl.addLayout(r3)

        r4 = QtWidgets.QHBoxLayout()
        r4.setSpacing(14)
        self.chk_taint = QtWidgets.QCheckBox("Tainted RAG")
        self.chk_hitl = QtWidgets.QCheckBox("HITL Passkey Quorum")
        self.chk_utag = QtWidgets.QCheckBox("Inject U+E0000 Tags")
        self.chk_byz = QtWidgets.QCheckBox("Byzantine Custodian #2")
        self.chk_jvm = QtWidgets.QCheckBox("JVM 0xACED Gadget")
        self.chk_deep = QtWidgets.QCheckBox("Live External Binaries")
        self.chk_deep.setChecked(True)
        for ck in (self.chk_taint, self.chk_hitl, self.chk_utag, self.chk_byz, self.chk_jvm, self.chk_deep):
            r4.addWidget(ck)
        r4.addStretch(1)
        cl.addLayout(r4)
        vlay.addWidget(ctrl)

        # 6-Stage Flow Canvas
        flow_card = QtWidgets.QFrame()
        flow_card.setProperty("class", "card")
        fl = QtWidgets.QVBoxLayout(flow_card)
        fl.setContentsMargins(10, 8, 10, 8)
        self.flow_widget = PipelineFlowWidget()
        self.flow_widget.stageSelected.connect(self._show_stage_detail)
        fl.addWidget(self.flow_widget)
        vlay.addWidget(flow_card)

        # Verdict Banner + Stage Proof Inspector
        self.lbl_pipe_banner = QtWidgets.QLabel("Ready to execute Proof-Carrying Vertical Pipeline.")
        self.lbl_pipe_banner.setStyleSheet(
            "background:#0b1324; border:1px solid #223454; border-radius:9px; padding:10px 14px; "
            "font-family:'JetBrains Mono',monospace; font-size:12px; font-weight:700;"
        )
        self.lbl_pipe_banner.setWordWrap(True)
        vlay.addWidget(self.lbl_pipe_banner)

        self.txt_pipe_detail = QtWidgets.QPlainTextEdit()
        self.txt_pipe_detail.setProperty("class", "console")
        self.txt_pipe_detail.setReadOnly(True)
        vlay.addWidget(self.txt_pipe_detail, 1)

        self._load_preset_into_form(0)
        return w

    def _load_preset_into_form(self, _idx: int) -> None:
        key = self.cmb_preset.currentData()
        p = PRESETS[key]
        self.inp_payload.setText(p.payload_text)
        self.inp_iban.setText(p.iban)
        self.inp_tcodes.setText(p.sap_tcodes)
        self.spn_tier.setValue(p.tier)
        self.spn_amt.setValue(p.amount_usd)
        self.spn_cap.setValue(p.spend_cap_usd)
        self.chk_taint.setChecked(p.session_tainted)
        self.chk_hitl.setChecked(p.hitl_signed)
        self.chk_utag.setChecked(p.inject_unicode_tags)
        self.chk_byz.setChecked(p.byzantine_custodian)
        self.chk_jvm.setChecked(p.simulate_jvm_gadget)

    def _on_run_pipeline_clicked(self) -> None:
        key = self.cmb_preset.currentData() or "custom"
        prop = ActionProposal(
            scenario_id=str(key),
            title=self.cmb_preset.currentText(),
            agent_id="aegis-omni-live-console",
            payload_text=self.inp_payload.text(),
            tier=self.spn_tier.value(),
            amount_usd=self.spn_amt.value(),
            spend_cap_usd=self.spn_cap.value(),
            session_tainted=self.chk_taint.isChecked(),
            hitl_signed=self.chk_hitl.isChecked(),
            byzantine_custodian=self.chk_byz.isChecked(),
            iban=self.inp_iban.text().strip(),
            sap_tcodes=self.inp_tcodes.text().strip(),
            inject_unicode_tags=self.chk_utag.isChecked(),
            simulate_jvm_gadget=self.chk_jvm.isChecked(),
            deep_engine_exec=self.chk_deep.isChecked(),
        )
        self.btn_run_pipe.setEnabled(False)
        self.lbl_pipe_banner.setText("Executing live 6-plane vertical pipeline across compiled engines + OpenSSL 3.6.5 ML-DSA-65...")
        self._launch_task(
            self.pipeline.execute,
            prop,
            on_done=self._on_pipeline_done,
            on_error=lambda err: (
                self.btn_run_pipe.setEnabled(True),
                self.lbl_pipe_banner.setText(f"PIPELINE ERROR: {err}"),
            ),
        )

    def _execute_pipeline_preset(self, preset_key: str, deep: bool = False) -> None:
        p = PRESETS[preset_key]
        prop = ActionProposal(**{**p.__dict__, "deep_engine_exec": deep})
        verdict = self.pipeline.execute(prop)
        self._on_pipeline_done(verdict)

    def _on_pipeline_done(self, verdict: PipelineVerdict) -> None:
        self.btn_run_pipe.setEnabled(True)
        self._last_verdict = verdict
        self.flow_widget.set_stages(verdict.stages)
        if verdict.allowed:
            self.lbl_pipe_banner.setStyleSheet(
                "background:rgba(34,197,94,0.13); border:1px solid #22c55e; border-radius:9px; "
                "padding:10px 14px; color:#bbf7d0; font-family:'JetBrains Mono',monospace; font-size:12px; font-weight:700;"
            )
        else:
            self.lbl_pipe_banner.setStyleSheet(
                "background:rgba(244,63,94,0.14); border:1px solid #f43f5e; border-radius:9px; "
                "padding:10px 14px; color:#fecdd3; font-family:'JetBrains Mono',monospace; font-size:12px; font-weight:700;"
            )
        self.lbl_pipe_banner.setText(
            f"DECISION: {verdict.overall_decision}  |  Latency: {verdict.total_ms:.1f} ms  |  "
            f"Blocking Planes: {verdict.blocking_planes or 'NONE'}\n"
            f"RFC 6962 Merkle Root: {verdict.merkle_root_hex[:40]}...  |  "
            f"PQ Seal: {verdict.pq_signature_alg} (OpenSSL={verdict.pq_verified_openssl})"
        )
        lines = []
        for s in verdict.stages:
            lines.append(f"=== PLANE {s.roman}: {s.name} [{s.status}] ({s.elapsed_ms:.2f} ms) ===")
            lines.append(f"  Engines : {', '.join(s.engines_used)}")
            lines.append(f"  Headline: {s.headline}")
            for dl in s.detail.splitlines():
                lines.append(f"  Detail  : {dl}")
            lines.append(f"  SHA3    : {s.proof_hex}")
            lines.append("")
        self.txt_pipe_detail.setPlainText("\n".join(lines))
        self._log_feed(f"[PIPELINE] {verdict.scenario_id} -> {verdict.overall_decision} ({verdict.total_ms:.1f}ms, Merkle={verdict.merkle_root_hex[:16]}...)")
        self._refresh_all_views()

    def _show_stage_detail(self, idx: int) -> None:
        if not self._last_verdict or idx >= len(self._last_verdict.stages):
            return
        s = self._last_verdict.stages[idx]
        self.txt_pipe_detail.setPlainText(
            f"SELECTED STAGE — PLANE {s.roman}: {s.name}\n"
            f"Status   : {s.status} ({s.elapsed_ms:.2f} ms)\n"
            f"Engines  : {', '.join(s.engines_used)}\n"
            f"Headline : {s.headline}\n"
            f"Proof    : {s.proof_hex}\n\n"
            f"{s.detail}"
        )

    # =========================================================================
    # WORKSPACE 3: 24-Repository Sovereign Matrix
    # =========================================================================
    def _build_ws_matrix(self) -> QtWidgets.QWidget:
        w = QtWidgets.QWidget()
        vlay = QtWidgets.QVBoxLayout(w)
        vlay.setContentsMargins(16, 12, 16, 14)
        vlay.setSpacing(10)

        # Filter Strip
        frow = QtWidgets.QHBoxLayout()
        self.inp_search = QtWidgets.QLineEdit()
        self.inp_search.setPlaceholderText("Filter 24 repositories by name, language, or cryptographic guarantee...")
        self.inp_search.textChanged.connect(self._populate_matrix_table)
        frow.addWidget(self.inp_search, 2)

        self.cmb_plane = QtWidgets.QComboBox()
        self.cmb_plane.addItem("All 6 Planes", 0)
        for pl in PLANES:
            self.cmb_plane.addItem(f"Plane {pl.roman}: {pl.short_name}", pl.plane_id)
        self.cmb_plane.currentIndexChanged.connect(self._populate_matrix_table)
        frow.addWidget(self.cmb_plane)

        self.cmb_lang = QtWidgets.QComboBox()
        self.cmb_lang.addItem("All Languages", "")
        for lang in sorted({r.language for r in REPOS}):
            self.cmb_lang.addItem(lang, lang)
        self.cmb_lang.currentIndexChanged.connect(self._populate_matrix_table)
        frow.addWidget(self.cmb_lang)
        vlay.addLayout(frow)

        split = QtWidgets.QSplitter(QtCore.Qt.Orientation.Horizontal)

        self.tbl_repos = QtWidgets.QTableWidget(0, 7)
        self.tbl_repos.setHorizontalHeaderLabels(["Layer", "Repository", "Plane", "Language", "Status", "Latency", "SHA3 Proof"])
        self.tbl_repos.setAlternatingRowColors(True)
        self.tbl_repos.setSelectionBehavior(QtWidgets.QAbstractItemView.SelectionBehavior.SelectRows)
        self.tbl_repos.setEditTriggers(QtWidgets.QAbstractItemView.EditTrigger.NoEditTriggers)
        self.tbl_repos.verticalHeader().setVisible(False)
        hdr = self.tbl_repos.horizontalHeader()
        hdr.setSectionResizeMode(QtWidgets.QHeaderView.ResizeMode.Interactive)
        hdr.setSectionResizeMode(1, QtWidgets.QHeaderView.ResizeMode.Stretch)
        self.tbl_repos.setColumnWidth(0, 52)
        self.tbl_repos.setColumnWidth(2, 74)
        self.tbl_repos.setColumnWidth(3, 94)
        self.tbl_repos.setColumnWidth(4, 78)
        self.tbl_repos.setColumnWidth(5, 84)
        self.tbl_repos.setColumnWidth(6, 126)
        self.tbl_repos.itemSelectionChanged.connect(self._on_matrix_row_selected)
        split.addWidget(self.tbl_repos)

        # Inspector pane
        insp = QtWidgets.QFrame()
        insp.setProperty("class", "card")
        il = QtWidgets.QVBoxLayout(insp)
        il.setContentsMargins(14, 12, 14, 12)
        il.setSpacing(8)

        self.lbl_repo_name = QtWidgets.QLabel("Select a repository")
        self.lbl_repo_name.setStyleSheet("font-size:16px; font-weight:800; color:#7dd3fc;")
        il.addWidget(self.lbl_repo_name)

        self.lbl_repo_meta = QtWidgets.QLabel("")
        self.lbl_repo_meta.setWordWrap(True)
        self.lbl_repo_meta.setProperty("class", "muted")
        il.addWidget(self.lbl_repo_meta)

        b1 = QtWidgets.QHBoxLayout()
        self.btn_repo_run = QtWidgets.QPushButton("Run Live Verification")
        self.btn_repo_run.setProperty("class", "emeraldBtn")
        self.btn_repo_run.clicked.connect(self._run_selected_repo)
        self.btn_repo_build = QtWidgets.QPushButton("Build Native Binary")
        self.btn_repo_build.setProperty("class", "primaryBtn")
        self.btn_repo_build.clicked.connect(self._build_selected_repo)
        b1.addWidget(self.btn_repo_run)
        b1.addWidget(self.btn_repo_build)
        il.addLayout(b1)

        b2 = QtWidgets.QHBoxLayout()
        self.btn_repo_gui = QtWidgets.QPushButton("Launch Native Sub-GUI")
        self.btn_repo_gui.setProperty("class", "violetBtn")
        self.btn_repo_gui.clicked.connect(self._launch_selected_subgui)
        self.btn_repo_web = QtWidgets.QPushButton("Open Live Web Lab")
        self.btn_repo_web.setProperty("class", "ghostBtn")
        self.btn_repo_web.clicked.connect(lambda: webbrowser.open(REPO_BY_NAME[self._selected_repo].lab_url))
        b2.addWidget(self.btn_repo_gui)
        b2.addWidget(self.btn_repo_web)
        il.addLayout(b2)

        self.txt_repo_out = QtWidgets.QPlainTextEdit()
        self.txt_repo_out.setProperty("class", "console")
        self.txt_repo_out.setReadOnly(True)
        il.addWidget(self.txt_repo_out, 1)

        split.addWidget(insp)
        split.setSizes([690, 520])
        vlay.addWidget(split, 1)
        return w

    def _populate_matrix_table(self) -> None:
        q = self.inp_search.text().strip().lower()
        pid = self.cmb_plane.currentData() or 0
        lang = self.cmb_lang.currentData() or ""

        filtered = []
        for r in REPOS:
            if pid and r.plane != pid:
                continue
            if lang and r.language != lang:
                continue
            if q and q not in f"{r.name} {r.language} {r.tagline} {r.guarantee}".lower():
                continue
            filtered.append(r)

        snap = self.orch.results_snapshot()
        self.tbl_repos.setRowCount(len(filtered))
        for row, r in enumerate(filtered):
            res = snap.get(r.name)
            st = res.status if res else self.orch.probe_status(r)
            ms = f"{res.elapsed_ms:.1f} ms" if res else "—"
            pf = res.proof_hex[:14] if res else "—"

            vals = [f"L{r.layer:02d}", r.name, f"Plane {PLANE_BY_ID[r.plane].roman}", r.language, st, ms, pf]
            for col, text in enumerate(vals):
                item = QtWidgets.QTableWidgetItem(text)
                if col == 1:
                    item.setData(QtCore.Qt.ItemDataRole.UserRole, r.name)
                    item.setFont(QtGui.QFont("JetBrains Mono", 10, QtGui.QFont.Weight.Bold))
                if col == 4:
                    fg = "#4ade80" if st == "PASSED" else ("#fb7185" if st == "FAILED" else ("#38bdf8" if st == "READY" else "#fbbf24"))
                    item.setForeground(QtGui.QColor(fg))
                    item.setFont(QtGui.QFont("JetBrains Mono", 9, QtGui.QFont.Weight.Bold))
                self.tbl_repos.setItem(row, col, item)
        self._update_repo_inspector()

    def _on_matrix_row_selected(self) -> None:
        rows = self.tbl_repos.selectionModel().selectedRows()
        if not rows:
            return
        it = self.tbl_repos.item(rows[0].row(), 1)
        if it:
            self._selected_repo = it.data(QtCore.Qt.ItemDataRole.UserRole)
            self._update_repo_inspector()

    def _update_repo_inspector(self) -> None:
        r = REPO_BY_NAME[self._selected_repo]
        rp, bp = self.orch.resolve_executable(r)
        res = self.orch.results_snapshot().get(r.name)
        self.lbl_repo_name.setText(f"jdishongh3/{r.name}  [Layer {r.layer} • {r.language}]")
        self.lbl_repo_meta.setText(
            f"<b>Plane {PLANE_BY_ID[r.plane].roman}:</b> {PLANE_BY_ID[r.plane].short_name}<br>"
            f"<b>Mission:</b> {r.tagline}<br>"
            f"<b>Cryptographic Guarantee:</b> {r.guarantee}<br>"
            f"<b>ATT&amp;CK / ATLAS Tags:</b> <code>{', '.join(r.attack_tags)}</code><br>"
            f"<b>Local Path:</b> <code>{rp or 'Not cloned locally'}</code><br>"
            f"<b>Executable:</b> <code>{bp or 'Click Build Native Binary'}</code>"
        )
        self.btn_repo_gui.setEnabled(bool(r.gui_command and rp))
        if res:
            self.txt_repo_out.setPlainText(
                f"STATUS  : {res.status} ({res.elapsed_ms:.1f} ms) | Exit={res.exit_code}\n"
                f"COMMAND : {res.command}\n"
                f"SUMMARY : {res.summary}\n"
                f"SHA3    : {res.proof_hex}\n"
                f"{'='*72}\n{res.output}"
            )
        else:
            self.txt_repo_out.setPlainText(
                f"Engine '{r.name}' ready.\nClick 'Run Live Verification' to build (if needed) and execute its real verification suite."
            )

    def _run_selected_repo(self) -> None:
        name = self._selected_repo
        self.btn_repo_run.setEnabled(False)
        self.txt_repo_out.setPlainText(f"Running live verification for {name}...")
        self._launch_task(
            self.orch.run_repo,
            name,
            on_done=self._on_single_repo_done,
            on_error=lambda err: (
                self.btn_repo_run.setEnabled(True),
                self.txt_repo_out.setPlainText(f"Verification error for {name}: {err}"),
            ),
        )

    def _build_selected_repo(self) -> None:
        spec = REPO_BY_NAME[self._selected_repo]
        self.btn_repo_build.setEnabled(False)
        self.txt_repo_out.setPlainText(f"Building {spec.name} out-of-tree into ~/.cache/aegis-omni/bin/ ...")

        def _do():
            return self.orch.ensure_built(spec, force=True)

        def _done(tup):
            self.btn_repo_build.setEnabled(True)
            ok, bp, msg = tup
            self.txt_repo_out.setPlainText(f"Build {'SUCCEEDED' if ok else 'FAILED'}: {msg}\nBinary: {bp}")
            self._log_feed(f"[BUILD] {spec.name}: {msg}")
            self._refresh_all_views()

        self._launch_task(
            _do,
            on_done=_done,
            on_error=lambda err: (
                self.btn_repo_build.setEnabled(True),
                self.txt_repo_out.setPlainText(f"Build error for {spec.name}: {err}"),
            ),
        )

    def _launch_selected_subgui(self) -> None:
        spec = REPO_BY_NAME[self._selected_repo]
        rp = self.orch.locate(spec)
        if not rp or not spec.gui_command:
            return
        exe = rp / spec.gui_command[0]
        if not exe.is_file():
            self._log_feed(f"[GUI] Sub-GUI executable not found: {exe}")
            return
        cmd = [str(exe), *spec.gui_command[1:]]
        try:
            subprocess.Popen(cmd, cwd=str(rp))
            self._log_feed(f"[GUI] Launched native desktop workstation: {' '.join(cmd)}")
        except OSError as exc:
            self._log_feed(f"[GUI] Failed to launch {exe}: {exc}")

    def _on_single_repo_done(self, res: RepoRunResult) -> None:
        self.btn_repo_run.setEnabled(True)
        self._log_feed(f"[VERIFY] {res.repo} -> {res.status} ({res.elapsed_ms:.1f}ms) | {res.summary}")
        self._refresh_all_views()

    def _jump_to_repo(self, repo_name: str) -> None:
        self._selected_repo = repo_name
        self.switch_workspace(2)
        self._update_repo_inspector()
        for row in range(self.tbl_repos.rowCount()):
            it = self.tbl_repos.item(row, 1)
            if it and it.data(QtCore.Qt.ItemDataRole.UserRole) == repo_name:
                self.tbl_repos.selectRow(row)
                break

    # =========================================================================
    # WORKSPACE 4: Post-Quantum, Blind FHE & 3-of-5 Threshold MPC Vault
    # =========================================================================
    def _build_ws_pq_vault(self) -> QtWidgets.QWidget:
        w = QtWidgets.QWidget()
        vlay = QtWidgets.QVBoxLayout(w)
        vlay.setContentsMargins(16, 12, 16, 14)
        vlay.setSpacing(10)

        top_card = QtWidgets.QFrame()
        top_card.setProperty("class", "card")
        tl = QtWidgets.QVBoxLayout(top_card)
        tl.setContentsMargins(14, 12, 14, 12)
        tl.setSpacing(8)
        hdr = QtWidgets.QLabel("Post-Quantum Cryptography, Blind TFHE Cloud & Zero-Reconstruction 3-of-5 Threshold MPC")
        hdr.setProperty("class", "sectionTitle")
        tl.addWidget(hdr)

        bgrid = QtWidgets.QGridLayout()
        bgrid.setSpacing(8)
        actions = [
            ("Cerberus-PQ: Live OpenSSL 3.6.5 Threshold Proof", self._pq_cerberus_openssl, "emeraldBtn"),
            ("Cerberus-PQ: Mint Threshold PQ X.509v3 CA", self._pq_mint_threshold_ca, "primaryBtn"),
            ("BlindGate-FHE: Zig 30-PBS Blind Cloud Demo", lambda: self._pq_run_custom("blindgate-fhe", ["demo"]), "violetBtn"),
            ("ZK-Trajectory: Rust zk-STARK 10-Attack Chaos", lambda: self._pq_run_custom("zk-trajectory", ["chaos"]), "ghostBtn"),
            ("Lattice && Signet: AVX2 Dudect Proofs", self._pq_asm_proofs, "ghostBtn"),
            ("Trinity-PQC: Complete NIST PQ Trinity Chaos", lambda: self._pq_run_custom("trinity-pqc", ["chaos"]), "ghostBtn"),
        ]
        for idx, (label, fn, css) in enumerate(actions):
            b = QtWidgets.QPushButton(label)
            b.setProperty("class", css)
            b.clicked.connect(fn)
            bgrid.addWidget(b, idx // 3, idx % 3)
        tl.addLayout(bgrid)
        vlay.addWidget(top_card)

        # Mosca Interactive Quantum Horizon
        mosca_card = QtWidgets.QFrame()
        mosca_card.setProperty("class", "card")
        ml = QtWidgets.QVBoxLayout(mosca_card)
        ml.setContentsMargins(14, 10, 14, 10)
        self.mosca_chart = MoscaQuantumChartWidget()
        ml.addWidget(self.mosca_chart)

        srow = QtWidgets.QHBoxLayout()
        self.sl_x = self._make_slider(srow, "Shelf-Life X (yrs):", 1, 15, 7)
        self.sl_y = self._make_slider(srow, "Migration Y (yrs):", 1, 10, 3)
        self.sl_z = self._make_slider(srow, "CRQC Horizon Z (yrs):", 3, 20, 8)
        ml.addLayout(srow)
        vlay.addWidget(mosca_card)

        self.txt_pq_out = QtWidgets.QPlainTextEdit()
        self.txt_pq_out.setProperty("class", "console")
        self.txt_pq_out.setReadOnly(True)
        self.txt_pq_out.setPlainText(
            "Unified Post-Quantum & Blind Cloud Control Room ready.\n"
            "Click any action above to execute live NIST FIPS 203/204/205, 3-of-5 Threshold MPC, Zig TFHE+PBS, or Rust zk-STARK proofs."
        )
        vlay.addWidget(self.txt_pq_out, 1)
        return w

    def _make_slider(self, layout: QtWidgets.QHBoxLayout, label: str, lo: int, hi: int, val: int) -> QtWidgets.QSlider:
        lbl = QtWidgets.QLabel(f"{label} {val}")
        lbl.setStyleSheet("font-family:'JetBrains Mono',monospace; font-size:11.5px; color:#93c5fd;")
        sl = QtWidgets.QSlider(QtCore.Qt.Orientation.Horizontal)
        sl.setRange(lo, hi)
        sl.setValue(val)
        def _upd(_v):
            lbl.setText(f"{label} {sl.value()}")
            self.mosca_chart.set_params(self.sl_x.value(), self.sl_y.value(), self.sl_z.value())
        sl.valueChanged.connect(_upd)
        layout.addWidget(lbl)
        layout.addWidget(sl, 1)
        return sl

    def _pq_run_custom(self, repo_name: str, args: list[str]) -> None:
        self.txt_pq_out.setPlainText(f"Running {repo_name} {' '.join(args)} ...")
        def _do():
            spec = REPO_BY_NAME[repo_name]
            ok, bp, msg = self.orch.ensure_built(spec)
            if not ok or not bp:
                return f"Build/locate failed: {msg}"
            p = subprocess.run([str(bp), *args], capture_output=True, text=True, timeout=120)
            self.orch.ledger.append(f"pq-vault:{repo_name}", 4, "PASSED" if p.returncode == 0 else "FAILED", f"{repo_name} {' '.join(args)}")
            return (p.stdout + "\n" + p.stderr).strip()
        self._launch_task(_do, on_done=lambda txt: (self.txt_pq_out.setPlainText(txt), self._refresh_all_views()))

    def _pq_cerberus_openssl(self) -> None:
        self._pq_run_custom("cerberus-pq", ["openssl-interop"])

    def _pq_mint_threshold_ca(self) -> None:
        self.txt_pq_out.setPlainText("Minting Zero-Single-Key 3-of-5 Threshold PQ X.509v3 Root CA + Leaf & verifying via `openssl verify`...")
        def _do():
            spec = REPO_BY_NAME["cerberus-pq"]
            ok, bp, msg = self.orch.ensure_built(spec)
            if not ok or not bp:
                return f"cerberus-pq unavailable: {msg}"
            with tempfile.TemporaryDirectory(prefix="omni_tca_") as td:
                p1 = subprocess.run([str(bp), "mint-threshold-ca", "--out", td], capture_output=True, text=True, timeout=30)
                if p1.returncode != 0:
                    self.orch.ledger.append("cerberus-pq:threshold-ca", 4, "FAILED", f"mint-threshold-ca exited {p1.returncode}")
                    return f"mint-threshold-ca failed (exit={p1.returncode}):\n{p1.stdout.strip()}\n{p1.stderr.strip()}"
                if not shutil.which("openssl"):
                    self.orch.ledger.append("cerberus-pq:threshold-ca", 4, "FAILED", "openssl binary not found")
                    return f"{p1.stdout.strip()}\n\nERROR: openssl executable not found on PATH."
                p2 = subprocess.run(
                    ["openssl", "verify", "-CAfile", f"{td}/threshold_ca.pem", f"{td}/threshold_leaf.pem"],
                    capture_output=True, text=True, timeout=15,
                )
                ok_verify = (p2.returncode == 0) and ("OK" in p2.stdout)
                self.orch.ledger.append("cerberus-pq:threshold-ca", 4, "PASSED" if ok_verify else "FAILED", p2.stdout.strip())
                return f"{p1.stdout.strip()}\n\n$ openssl verify -CAfile threshold_ca.pem threshold_leaf.pem\n{p2.stdout.strip()} {p2.stderr.strip()}"
        self._launch_task(_do, on_done=lambda txt: (self.txt_pq_out.setPlainText(txt), self._refresh_all_views()))

    def _pq_asm_proofs(self) -> None:
        self.txt_pq_out.setPlainText("Running bare-metal AVX2 x86-64 Assembly lattice-asm (ML-KEM-768) + signet-pq-asm (ML-DSA-65)...")
        def _do():
            r1 = self.orch.run_repo("lattice-asm")
            r2 = self.orch.run_repo("signet-pq-asm")
            return f"=== lattice-asm ({r1.elapsed_ms:.1f}ms) ===\n{r1.output}\n\n=== signet-pq-asm ({r2.elapsed_ms:.1f}ms) ===\n{r2.output}"
        self._launch_task(_do, on_done=lambda txt: (self.txt_pq_out.setPlainText(txt), self._refresh_all_views()))

    # =========================================================================
    # WORKSPACE 5: Formal Verification (Lean 4), Capabilities & Policy Lab
    # =========================================================================
    def _build_ws_formal_lab(self) -> QtWidgets.QWidget:
        w = QtWidgets.QWidget()
        split = QtWidgets.QSplitter(QtCore.Qt.Orientation.Horizontal)
        outer = QtWidgets.QVBoxLayout(w)
        outer.setContentsMargins(16, 12, 16, 14)
        outer.addWidget(split)

        # Left: Instant Live ProofGate PolicyVM + Airlock Evaluator
        left = QtWidgets.QFrame()
        left.setProperty("class", "card")
        ll = QtWidgets.QVBoxLayout(left)
        ll.setContentsMargins(14, 12, 14, 12)
        ll.setSpacing(9)
        lh = QtWidgets.QLabel("ProofGate-Lean PolicyVM Sandbox (Instant C11)")
        lh.setProperty("class", "sectionTitle")
        ll.addWidget(lh)

        form = QtWidgets.QFormLayout()
        self.fm_tier = QtWidgets.QSpinBox(); self.fm_tier.setRange(0, 3); self.fm_tier.setValue(3)
        self.fm_cost = QtWidgets.QSpinBox(); self.fm_cost.setRange(0, 500000); self.fm_cost.setSingleStep(1000); self.fm_cost.setValue(15000)
        self.fm_cum = QtWidgets.QSpinBox(); self.fm_cum.setRange(0, 500000); self.fm_cum.setSingleStep(1000); self.fm_cum.setValue(5000)
        self.fm_cap = QtWidgets.QSpinBox(); self.fm_cap.setRange(1000, 500000); self.fm_cap.setSingleStep(5000); self.fm_cap.setValue(25000)
        self.fm_taint = QtWidgets.QCheckBox("Untrusted RAG Entered Session (effTaint = TAINTED)")
        self.fm_hitl = QtWidgets.QCheckBox("Cryptographic Passkey HITL Quorum Signed")
        self.fm_utag = QtWidgets.QCheckBox("Simulate Room-1 Unicode Tag Smuggling (U+E0000)")
        self.fm_hitl.setChecked(True)

        form.addRow("Action Risk Tier (0..3):", self.fm_tier)
        form.addRow("Proposed Action Cost ($):", self.fm_cost)
        form.addRow("Cumulative Session Spend ($):", self.fm_cum)
        form.addRow("Hard Budget Cap ($):", self.fm_cap)
        ll.addLayout(form)
        ll.addWidget(self.fm_taint)
        ll.addWidget(self.fm_hitl)
        ll.addWidget(self.fm_utag)

        self.lbl_fm_verdict = QtWidgets.QLabel("")
        self.lbl_fm_verdict.setWordWrap(True)
        ll.addWidget(self.lbl_fm_verdict)
        ll.addStretch(1)

        for sig in (self.fm_tier.valueChanged, self.fm_cost.valueChanged, self.fm_cum.valueChanged,
                    self.fm_cap.valueChanged, self.fm_taint.toggled, self.fm_hitl.toggled, self.fm_utag.toggled):
            sig.connect(self._eval_formal_sandbox)
        self._eval_formal_sandbox()
        split.addWidget(left)

        # Right: Live Formal Engines (Lean 4, FlowProof, CapChain, Trajectory-Gap, VeriEvolve)
        right = QtWidgets.QFrame()
        right.setProperty("class", "card")
        rl = QtWidgets.QVBoxLayout(right)
        rl.setContentsMargins(14, 12, 14, 12)
        rl.setSpacing(8)
        rh = QtWidgets.QLabel("Lean 4 Theorem Prover, Model Checker & Capability Engines")
        rh.setProperty("class", "sectionTitle")
        rl.addWidget(rh)

        rgrid = QtWidgets.QGridLayout()
        rgrid.setSpacing(8)
        for idx, (lbl, fn, css) in enumerate([
            ("Lean 4: PolicyVM Bytecode", lambda: self._run_formal_bin("proofgate-lean", ["compile"]), "violetBtn"),
            ("Lean 4: 10K-Step Fuzz", lambda: self._run_formal_bin("proofgate-lean", ["fuzz"]), "emeraldBtn"),
            ("FlowProof: BMC + Min-Cut", lambda: self._run_formal_repo("flowproof"), "primaryBtn"),
            ("CapChain: Macaroons", lambda: self._run_formal_repo("capchain"), "ghostBtn"),
            ("Trajectory-Gap: mcp.lock", lambda: self._run_formal_repo("trajectory-gap"), "ghostBtn"),
            ("VeriEvolve: Code Proofs", lambda: self._run_formal_repo("verievolve"), "ghostBtn"),
        ]):
            b = QtWidgets.QPushButton(lbl)
            b.setProperty("class", css)
            b.clicked.connect(fn)
            rgrid.addWidget(b, idx // 3, idx % 3)
        rl.addLayout(rgrid)

        self.txt_formal_out = QtWidgets.QPlainTextEdit()
        self.txt_formal_out.setProperty("class", "console")
        self.txt_formal_out.setReadOnly(True)
        self.txt_formal_out.setPlainText(
            "Click any formal verification engine above to execute real Lean 4 compiled bytecode, Bounded Model Checking, or Macaroon capability proofs."
        )
        rl.addWidget(self.txt_formal_out, 1)
        split.addWidget(right)
        split.setSizes([450, 740])
        return w

    def _eval_formal_sandbox(self) -> None:
        res = self.core.policy_eval(
            session_tainted=self.fm_taint.isChecked(),
            input_tainted=self.fm_utag.isChecked(),
            airlock_blocked=self.fm_utag.isChecked(),
            tier=self.fm_tier.value(),
            hitl_signed=self.fm_hitl.isChecked(),
            cost=self.fm_cost.value(),
            cum_spend=self.fm_cum.value(),
            spend_cap=self.fm_cap.value(),
        )
        if res.allowed:
            self.lbl_fm_verdict.setStyleSheet(
                "background:rgba(34,197,94,0.14);border:1px solid #22c55e;border-radius:9px;"
                "padding:12px;color:#bbf7d0;font-family:'JetBrains Mono',monospace;font-size:12px;"
            )
        else:
            self.lbl_fm_verdict.setStyleSheet(
                "background:rgba(244,63,94,0.14);border:1px solid #f43f5e;border-radius:9px;"
                "padding:12px;color:#fecdd3;font-family:'JetBrains Mono',monospace;font-size:12px;"
            )
        self.lbl_fm_verdict.setText(
            f"VERDICT   : {'ALLOW (COMMITTED)' if res.allowed else 'DENY (BLOCKED)'}\n"
            f"REASON    : {res.reason}\n"
            f"NEW SPEND : ${res.new_spend:,} / ${self.fm_cap.value():,}\n"
            f"SHA3 PROOF: {res.proof_hex[:36]}..."
        )

    def _run_formal_bin(self, repo_name: str, args: list[str]) -> None:
        self.txt_formal_out.setPlainText(f"Executing {repo_name} {' '.join(args)}...")
        def _do():
            spec = REPO_BY_NAME[repo_name]
            _, bp = self.orch.resolve_executable(spec)
            if not bp:
                return f"{repo_name} binary not found locally."
            p = subprocess.run([str(bp), *args], capture_output=True, text=True, timeout=30)
            self.orch.ledger.append(f"formal:{repo_name}", 3, "PASSED" if p.returncode == 0 else "FAILED", f"{repo_name} {' '.join(args)}")
            return (p.stdout + "\n" + p.stderr).strip()
        self._launch_task(_do, on_done=lambda txt: (self.txt_formal_out.setPlainText(txt), self._refresh_all_views()))

    def _run_formal_repo(self, repo_name: str) -> None:
        self.txt_formal_out.setPlainText(f"Running {repo_name}...")
        self._launch_task(
            self.orch.run_repo, repo_name,
            on_done=lambda r: (self.txt_formal_out.setPlainText(f"[{r.status} • {r.elapsed_ms:.1f}ms]\n{r.output}"), self._refresh_all_views()),
        )

    # =========================================================================
    # WORKSPACE 6: Purple-Team ATT&CK x ATLAS Matrix & RFC 6962 Merkle Ledger
    # =========================================================================
    def _build_ws_purple_ledger(self) -> QtWidgets.QWidget:
        w = QtWidgets.QWidget()
        vlay = QtWidgets.QVBoxLayout(w)
        vlay.setContentsMargins(16, 12, 16, 14)
        vlay.setSpacing(10)

        top = QtWidgets.QFrame()
        top.setProperty("class", "card")
        tl = QtWidgets.QVBoxLayout(top)
        tl.setContentsMargins(14, 10, 14, 10)
        tl.setSpacing(8)
        th = QtWidgets.QLabel("Unified MITRE ATT&CK × MITRE ATLAS × PQC-HNDL Coverage Matrix (Click Cell to Inspect Defenders)")
        th.setProperty("class", "sectionTitle")
        tl.addWidget(th)
        self.attack_matrix = AttackAtlasMatrixWidget()
        self.attack_matrix.techniqueSelected.connect(self._on_technique_clicked)
        tl.addWidget(self.attack_matrix)
        self.lbl_tech_info = QtWidgets.QLabel("Click any technique tile above to see its defending repositories across Planes I–VI.")
        self.lbl_tech_info.setProperty("class", "muted")
        tl.addWidget(self.lbl_tech_info)
        vlay.addWidget(top)

        # Bottom: Tamper-Evident Merkle Ledger + Export Controls
        bot = QtWidgets.QFrame()
        bot.setProperty("class", "card")
        bl = QtWidgets.QVBoxLayout(bot)
        bl.setContentsMargins(14, 10, 14, 10)
        bl.setSpacing(8)

        bh = QtWidgets.QHBoxLayout()
        lbl_l = QtWidgets.QLabel("RFC 6962 Binary Merkle Ledger (C11 SHA3)")
        lbl_l.setProperty("class", "sectionTitle")
        bh.addWidget(lbl_l, 1)

        for lbl, fn, css in [
            ("Verify Merkle Chain", self._verify_merkle_clicked, "emeraldBtn"),
            ("Run 1-Bit Tamper Proof", self._tamper_test_clicked, "dangerBtn"),
            ("Export HTML + SARIF + CBOM + JSON", self._export_dossier_dialog, "primaryBtn"),
        ]:
            b = QtWidgets.QPushButton(lbl)
            b.setProperty("class", css)
            b.clicked.connect(fn)
            bh.addWidget(b)
        bl.addLayout(bh)

        self.lbl_merkle_status = QtWidgets.QLabel("Merkle integrity active.")
        self.lbl_merkle_status.setStyleSheet("font-family:'JetBrains Mono',monospace; font-size:11.5px; color:#6ee7b7;")
        bl.addWidget(self.lbl_merkle_status)

        self.tbl_ledger = QtWidgets.QTableWidget(0, 7)
        self.tbl_ledger.setHorizontalHeaderLabels(["Seq", "UTC Timestamp", "Source", "Plane", "Verdict", "Leaf Hash", "Merkle Root"])
        self.tbl_ledger.setAlternatingRowColors(True)
        self.tbl_ledger.verticalHeader().setVisible(False)
        self.tbl_ledger.setEditTriggers(QtWidgets.QAbstractItemView.EditTrigger.NoEditTriggers)
        lhdr = self.tbl_ledger.horizontalHeader()
        lhdr.setSectionResizeMode(QtWidgets.QHeaderView.ResizeMode.Interactive)
        lhdr.setSectionResizeMode(2, QtWidgets.QHeaderView.ResizeMode.Stretch)
        self.tbl_ledger.setColumnWidth(0, 48)
        self.tbl_ledger.setColumnWidth(1, 165)
        self.tbl_ledger.setColumnWidth(3, 58)
        self.tbl_ledger.setColumnWidth(4, 215)
        self.tbl_ledger.setColumnWidth(5, 138)
        self.tbl_ledger.setColumnWidth(6, 138)
        bl.addWidget(self.tbl_ledger, 1)

        vlay.addWidget(bot, 1)
        return w

    def _on_technique_clicked(self, tid: str, defenders: list[str]) -> None:
        self.lbl_tech_info.setText(f"<b>{tid}</b> defended by <b>{len(defenders)}</b> live engine(s): <code>{', '.join(defenders)}</code>")

    def _verify_merkle_clicked(self) -> None:
        ok, msg = self.orch.ledger.verify_integrity()
        self.lbl_merkle_status.setStyleSheet(f"font-family:'JetBrains Mono',monospace;font-size:11.5px;color:{'#4ade80' if ok else '#fb7185'};")
        self.lbl_merkle_status.setText(msg)

    def _tamper_test_clicked(self) -> None:
        ok, msg = self.orch.ledger.tamper_self_test()
        self.lbl_merkle_status.setStyleSheet(f"font-family:'JetBrains Mono',monospace;font-size:11.5px;color:{'#fbbf24' if ok else '#fb7185'};")
        self.lbl_merkle_status.setText(msg)

    # =========================================================================
    # Full 24-Repo Sweep, Exporters & Global Refresh
    # =========================================================================
    def start_full_sweep(self) -> None:
        if self._sweep_running:
            self._log_feed("[SWEEP] Live 24-repo sweep already in progress.")
            return
        self._sweep_running = True
        self.prog_bar.setRange(0, len(REPOS))
        self.prog_bar.setValue(0)
        self.prog_bar.setFormat("Verifying %v / 24...")
        self._log_feed("[SWEEP] Launching live polyglot verification across all 24 @jdishongh3 repositories...")
        self._launch_task(
            self.orch.run_full_sweep,
            max_workers=6,
            pass_progress=True,
            on_progress=self._on_sweep_progress,
            on_done=self._on_sweep_done,
            on_error=self._on_sweep_error,
        )

    def _on_sweep_progress(self, res: RepoRunResult, done: int, total: int) -> None:
        self.prog_bar.setValue(done)
        self.prog_bar.setFormat(f"Verified {done}/{total}")
        self._log_feed(f"[{done:02d}/{total}] {res.repo:<16} {res.status:<7} {res.elapsed_ms:7.1f}ms | {res.summary[:72]}")
        self._refresh_all_views()

    def _on_sweep_done(self, results: list[RepoRunResult]) -> None:
        self._sweep_running = False
        passed = sum(1 for r in results if r.passed)
        self.prog_bar.setValue(len(results))
        self.prog_bar.setFormat(f"Complete ({passed}/{len(results)} PASS)")
        self._log_feed(f"[SWEEP COMPLETE] {passed}/{len(results)} repositories verified live | Merkle Root={self.orch.ledger.root_hex[:24]}...")
        self._refresh_all_views()

    def _on_sweep_error(self, err: str) -> None:
        self._sweep_running = False
        self.prog_bar.setFormat("Sweep Error")
        self._log_feed(f"[SWEEP ERROR] {err}")

    def _export_dossier_dialog(self) -> None:
        out_dir = QtWidgets.QFileDialog.getExistingDirectory(self, "Select Export Directory for AEGIS-OMNI Cryptographic Dossier", str(Path.home()))
        if not out_dir:
            return
        d = Path(out_dir)
        f_html = export_html_dossier(self.orch, d / "aegis_omni_dossier.html", self._last_verdict)
        f_json = export_signed_receipt(self.orch, d / "aegis_omni_receipt.json", self._last_verdict)
        f_sarif = export_sarif(self.orch, d / "aegis_omni.sarif.json", self._last_verdict)
        f_cbom = export_cyclonedx_cbom(self.orch, d / "aegis_omni_cbom.cdx.json")
        self._log_feed(f"[EXPORT] Wrote HTML, Signed JSON, SARIF 2.1.0 & CycloneDX 1.6 CBOM to {d}")
        QtWidgets.QMessageBox.information(
            self,
            "AEGIS-OMNI Dossier Exported",
            f"Exported 4 board-ready cryptographic artifacts:\n\n• {f_html}\n• {f_json}\n• {f_sarif}\n• {f_cbom}",
        )

    def _open_palette(self) -> None:
        dlg = QuickPaletteDialog(self)
        if dlg.exec() == QtWidgets.QDialog.DialogCode.Accepted and dlg.selected_action:
            kind, val = dlg.selected_action
            if kind == "ws":
                self.switch_workspace(int(val))
            elif kind == "repo":
                self._jump_to_repo(val)
            elif kind == "act" and val == "sweep":
                self.start_full_sweep()
            elif kind == "act" and val == "export":
                self._export_dossier_dialog()

    def _launch_task(
        self,
        fn: Callable[..., Any],
        *args,
        pass_progress: bool = False,
        on_progress: Callable | None = None,
        on_done: Callable | None = None,
        on_error: Callable[[str], None] | None = None,
        **kwargs,
    ) -> None:
        worker = _TaskRunnable(fn, *args, pass_progress=pass_progress, **kwargs)
        self._active_workers.append(worker)

        def _cleanup():
            if worker in self._active_workers:
                self._active_workers.remove(worker)

        def _handle_error(err: str) -> None:
            _cleanup()
            self._log_feed(f"[ERROR] {err}")
            if on_error:
                on_error(err)

        if on_progress:
            worker.signals.progress.connect(on_progress)
        if on_done:
            worker.signals.finished.connect(lambda res: (_cleanup(), on_done(res)))
        else:
            worker.signals.finished.connect(lambda _res: _cleanup())
        worker.signals.error.connect(_handle_error)
        self.pool.start(worker)

    def _log_feed(self, msg: str) -> None:
        self.txt_feed.appendPlainText(msg)

    def _refresh_all_views(self) -> None:
        snap = self.orch.results_snapshot()
        statuses = {r.name: (snap[r.name].status if r.name in snap else self.orch.probe_status(r)) for r in REPOS}
        passed = sum(1 for v in statuses.values() if v == "PASSED")
        ready = sum(1 for v in statuses.values() if v in ("PASSED", "READY", "BUILDABLE"))
        score, grade = self.orch.composite_score(host_audit=self._host_audit)
        ha = self._host_audit

        self.kpi_engines.set_data(f"{passed} / {len(REPOS)}", f"{ready}/24 discovered locally", "#34d399" if passed == len(REPOS) else "#38bdf8")
        self.kpi_score.set_data(f"{score} / 100", f"Grade {grade} • 6 Defense Planes", "#34d399" if score >= 90 else "#38bdf8")
        self.kpi_core.set_data(f"{ha.score} / 100", f"ASLR={ha.aslr_level} • 0 RWX • C11 Core")
        self.kpi_merkle.set_data(f"{len(self.orch.ledger.entries)} Seals", f"Root {self.orch.ledger.root_hex[:14]}...")
        self.lbl_merkle_badge.setText(f"MERKLE: {self.orch.ledger.root_hex[:18]}...")

        self.radar.update_state(statuses, score, grade)
        self.attack_matrix.update_coverage(statuses)

        for pl in PLANES:
            prepos = [r for r in REPOS if r.plane == pl.plane_id]
            ppass = sum(1 for r in prepos if statuses.get(r.name) == "PASSED")
            pfound = sum(1 for r in prepos if statuses.get(r.name) != "NOT_CLONED")
            self.plane_labels[pl.plane_id].setText(f"{ppass}/{len(prepos)} verified ({pfound} local)")

        self._populate_matrix_table()
        self._refresh_ledger_table()

    def _refresh_ledger_table(self) -> None:
        entries = list(reversed(self.orch.ledger.entries))
        self.tbl_ledger.setRowCount(len(entries))
        for row, e in enumerate(entries):
            vals = [str(e.seq), e.timestamp, e.source, f"P{e.plane}" if e.plane else "ALL", e.verdict, e.leaf_hex[:16], e.merkle_root_hex[:16]]
            for col, txt in enumerate(vals):
                it = QtWidgets.QTableWidgetItem(txt)
                if col == 4:
                    col_hex = "#4ade80" if "PASS" in txt or "AUTH" in txt else "#fb7185"
                    it.setForeground(QtGui.QColor(col_hex))
                self.tbl_ledger.setItem(row, col, it)


def launch_gui(orch: OmniOrchestrator | None = None) -> int:
    app = QtWidgets.QApplication.instance() or QtWidgets.QApplication([])
    app.setApplicationName("AEGIS-OMNI")
    win = AegisOmniWindow(orch)
    win.show()
    return app.exec()
