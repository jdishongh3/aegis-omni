"""Custom HiDPI QPainter Enterprise Visualizations for AEGIS-OMNI."""

from __future__ import annotations

import math
from typing import Callable

from PyQt6 import QtCore, QtGui, QtWidgets

from aegis_omni.catalog import PLANE_BY_ID, PLANES, REPOS
from aegis_omni.pipeline import PlaneStageVerdict


class KpiTile(QtWidgets.QFrame):
    """Crisp executive KPI tile with colored top indicator bar."""

    def __init__(self, title: str, value: str, subtitle: str, accent: str = "#38bdf8", parent=None) -> None:
        super().__init__(parent)
        self.setProperty("class", "kpiCard")
        self.setObjectName("kpiTile")
        self.setMinimumHeight(86)
        lay = QtWidgets.QVBoxLayout(self)
        lay.setContentsMargins(13, 10, 13, 10)
        lay.setSpacing(3)

        bar = QtWidgets.QFrame()
        bar.setFixedHeight(3)
        bar.setStyleSheet(f"background-color: {accent}; border-radius: 2px;")
        lay.addWidget(bar)

        self.lbl_title = QtWidgets.QLabel(title.upper())
        self.lbl_title.setStyleSheet("color:#8196b8; font-size:10px; font-weight:700; letter-spacing:0.6px;")
        lay.addWidget(self.lbl_title)

        self.lbl_value = QtWidgets.QLabel(value)
        self.lbl_value.setStyleSheet(f"color:{accent}; font-size:21px; font-weight:800;")
        lay.addWidget(self.lbl_value)

        self.lbl_sub = QtWidgets.QLabel(subtitle)
        self.lbl_sub.setStyleSheet("color:#93a6c4; font-size:11px;")
        self.lbl_sub.setWordWrap(False)
        lay.addWidget(self.lbl_sub)

    def set_data(self, value: str, subtitle: str | None = None, accent: str | None = None) -> None:
        self.lbl_value.setText(value)
        if subtitle is not None:
            self.lbl_sub.setText(subtitle)
        if accent is not None:
            self.lbl_value.setStyleSheet(f"color:{accent}; font-size:21px; font-weight:800;")


class DefenseRadarWidget(QtWidgets.QWidget):
    """Interactive Concentric 6-Plane, 24-Repository Defense-in-Depth Radar Ring."""

    repoClicked = QtCore.pyqtSignal(str)

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.setMinimumSize(460, 410)
        self.setMouseTracking(True)
        self._statuses: dict[str, str] = {r.name: "READY" for r in REPOS}
        self._score: int = 92
        self._grade: str = "A"
        self._hovered: str | None = None
        self._node_pos: dict[str, tuple[float, float]] = {}

    def update_state(self, statuses: dict[str, str], score: int, grade: str) -> None:
        self._statuses = dict(statuses)
        self._score = score
        self._grade = grade
        self.update()

    @staticmethod
    def _status_color(status: str, plane_hex: str) -> QtGui.QColor:
        if status == "PASSED":
            return QtGui.QColor("#22c55e")
        if status == "FAILED":
            return QtGui.QColor("#f43f5e")
        if status == "READY":
            return QtGui.QColor(plane_hex)
        if status == "BUILDABLE":
            return QtGui.QColor("#f59e0b")
        return QtGui.QColor("#64748b")

    def paintEvent(self, event) -> None:  # noqa: N802
        p = QtGui.QPainter(self)
        p.setRenderHint(QtGui.QPainter.RenderHint.Antialiasing)
        w, h = self.width(), self.height()
        p.fillRect(self.rect(), QtGui.QColor("#070c17"))

        cx, cy = w * 0.50, h * 0.51
        max_r = min(w, h) * 0.42
        inner_r = max_r * 0.23
        ring_step = (max_r - inner_r) / 6.0

        # Crosshair gridlines
        grid_pen = QtGui.QPen(QtGui.QColor("#142038"), 1, QtCore.Qt.PenStyle.DashLine)
        p.setPen(grid_pen)
        for deg in range(0, 360, 30):
            rad = math.radians(deg)
            p.drawLine(
                QtCore.QPointF(cx + inner_r * math.cos(rad), cy + inner_r * math.sin(rad)),
                QtCore.QPointF(cx + max_r * math.cos(rad), cy + max_r * math.sin(rad)),
            )

        # 6 Concentric Plane Rings
        self._node_pos.clear()
        for idx, plane in enumerate(PLANES):
            r = inner_r + (idx + 1) * ring_step
            pcol = QtGui.QColor(plane.color)
            ring_col = QtGui.QColor(pcol.red(), pcol.green(), pcol.blue(), 75)
            p.setPen(QtGui.QPen(ring_col, 1.4))
            p.setBrush(QtCore.Qt.BrushStyle.NoBrush)
            p.drawEllipse(QtCore.QPointF(cx, cy), r, r)

            # Plane Roman badge at top-left angle of each ring
            lbl_ang = math.radians(-115 + idx * 9)
            lx = cx + (r - 1) * math.cos(lbl_ang)
            ly = cy + (r - 1) * math.sin(lbl_ang)
            p.setFont(QtGui.QFont("JetBrains Mono", 8, QtGui.QFont.Weight.Bold))
            p.setPen(QtGui.QColor(pcol.red(), pcol.green(), pcol.blue(), 190))
            p.drawText(QtCore.QRectF(lx - 14, ly - 8, 28, 16), QtCore.Qt.AlignmentFlag.AlignCenter, f"P{plane.roman}")

            # Plot repos on this plane ring
            plane_repos = [rep for rep in REPOS if rep.plane == plane.plane_id]
            n = len(plane_repos)
            base_angles = (-62.0, -34.0, -18.0, 12.0, 26.0, 68.0)
            base_angle = base_angles[idx]
            for k, rep in enumerate(plane_repos):
                ang = math.radians(base_angle + (360.0 / max(n, 1)) * k)
                nx = cx + r * math.cos(ang)
                ny = cy + r * math.sin(ang)
                self._node_pos[rep.name] = (nx, ny)
                st = self._statuses.get(rep.name, "READY")
                ncol = self._status_color(st, plane.color)

                is_hov = (self._hovered == rep.name)
                # Halo glow
                glow = QtGui.QColor(ncol.red(), ncol.green(), ncol.blue(), 95 if is_hov else 42)
                p.setPen(QtCore.Qt.PenStyle.NoPen)
                p.setBrush(glow)
                p.drawEllipse(QtCore.QPointF(nx, ny), 13.0 if is_hov else 9.5, 13.0 if is_hov else 9.5)

                # Core node dot
                p.setBrush(ncol)
                p.setPen(QtGui.QPen(QtGui.QColor("#050810"), 1.5))
                p.drawEllipse(QtCore.QPointF(nx, ny), 6.2 if is_hov else 5.0, 6.2 if is_hov else 5.0)

                # Compact non-cluttered label
                short_map = {
                    "sigil-asm": "sigil", "anvil-asm": "anvil", "razor-asm": "razor",
                    "agentcage": "agentcage", "ironvm-c": "ironvm", "sentinel-linux": "sentinel",
                    "laminar-cpp": "laminar", "bytewarden-java": "bytewarden", "mcp-lattice": "mcp-lat",
                    "trajectory-gap": "traj-gap", "verievolve": "verievolve", "proofgate-lean": "proofgate",
                    "flowproof": "flowproof", "capchain": "capchain", "zk-trajectory": "zk-stark",
                    "lattice-asm": "lattice", "signet-pq-asm": "signet", "quorum-pq": "quorum",
                    "blindgate-fhe": "blindgate", "trinity-pqc": "trinity", "cerberus-pq": "cerberus",
                    "mainframe-aegis": "mainframe", "purpletrace": "purpletrace", "vanguard-pq": "vanguard",
                }
                short = short_map.get(rep.name, rep.name)
                p.setFont(QtGui.QFont("JetBrains Mono", 9 if is_hov else 8,
                                      QtGui.QFont.Weight.Bold if is_hov else QtGui.QFont.Weight.Medium))
                p.setPen(QtGui.QColor("#ffffff") if is_hov else QtGui.QColor("#dbeafe"))
                on_right = math.cos(ang) >= 0
                tx = nx + (9 if on_right else -98)
                ty = ny - 8
                align = QtCore.Qt.AlignmentFlag.AlignLeft if on_right else QtCore.Qt.AlignmentFlag.AlignRight
                p.drawText(QtCore.QRectF(tx, ty, 88, 16), align | QtCore.Qt.AlignmentFlag.AlignVCenter, short)

        # Center Sovereign Core Emblem
        grad = QtGui.QRadialGradient(cx, cy, inner_r)
        grad.setColorAt(0.0, QtGui.QColor("#0f2542"))
        grad.setColorAt(1.0, QtGui.QColor("#08101f"))
        p.setBrush(grad)
        p.setPen(QtGui.QPen(QtGui.QColor("#38bdf8"), 2.0))
        p.drawEllipse(QtCore.QPointF(cx, cy), inner_r - 2, inner_r - 2)

        p.setPen(QtGui.QColor("#34d399") if self._score >= 85 else QtGui.QColor("#38bdf8"))
        p.setFont(QtGui.QFont("Inter", 18, QtGui.QFont.Weight.Black))
        p.drawText(QtCore.QRectF(cx - 48, cy - 22, 96, 26), QtCore.Qt.AlignmentFlag.AlignCenter, f"{self._score}")
        p.setPen(QtGui.QColor("#93c5fd"))
        p.setFont(QtGui.QFont("JetBrains Mono", 9, QtGui.QFont.Weight.Bold))
        p.drawText(QtCore.QRectF(cx - 48, cy + 4, 96, 16), QtCore.Qt.AlignmentFlag.AlignCenter, f"GRADE {self._grade}")
        p.setPen(QtGui.QColor("#64748b"))
        p.setFont(QtGui.QFont("Inter", 8))
        p.drawText(QtCore.QRectF(cx - 48, cy + 19, 96, 14), QtCore.Qt.AlignmentFlag.AlignCenter, "24 ENGINES")

        # Bottom legend strip
        legend = [("#22c55e", "Verified PASS"), ("#38bdf8", "Ready"), ("#f59e0b", "Buildable"), ("#f43f5e", "Failed"), ("#64748b", "Not Cloned")]
        lx = 14
        ly = h - 18
        p.setFont(QtGui.QFont("Inter", 8))
        for col, txt in legend:
            p.setPen(QtCore.Qt.PenStyle.NoPen)
            p.setBrush(QtGui.QColor(col))
            p.drawEllipse(QtCore.QPointF(lx + 4, ly + 5), 4.0, 4.0)
            p.setPen(QtGui.QColor("#94a3b8"))
            p.drawText(QtCore.QRectF(lx + 12, ly - 2, 82, 16), QtCore.Qt.AlignmentFlag.AlignLeft, txt)
            lx += 88

    def mouseMoveEvent(self, event) -> None:  # noqa: N802
        pos = event.position()
        hit = None
        for name, (nx, ny) in self._node_pos.items():
            if math.hypot(pos.x() - nx, pos.y() - ny) <= 13.0:
                hit = name
                break
        if hit != self._hovered:
            self._hovered = hit
            self.setCursor(QtCore.Qt.CursorShape.PointingHandCursor if hit else QtCore.Qt.CursorShape.ArrowCursor)
            self.setToolTip(f"Click to inspect & run {hit}" if hit else "")
            self.update()

    def mousePressEvent(self, event) -> None:  # noqa: N802
        if self._hovered:
            self.repoClicked.emit(self._hovered)


class PipelineFlowWidget(QtWidgets.QWidget):
    """Live 6-Stage Proof-Carrying Trajectory Pipeline Flow Diagram (clickable stages)."""

    stageSelected = QtCore.pyqtSignal(int)

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.setMinimumHeight(148)
        self.setMaximumHeight(165)
        self.setMouseTracking(True)
        self._stages: list[PlaneStageVerdict] = []
        self._selected: int = 0
        self._rects: list[QtCore.QRectF] = []

    def set_stages(self, stages: list[PlaneStageVerdict]) -> None:
        self._stages = list(stages)
        self.update()

    def paintEvent(self, event) -> None:  # noqa: N802
        p = QtGui.QPainter(self)
        p.setRenderHint(QtGui.QPainter.RenderHint.Antialiasing)
        w, h = self.width(), self.height()
        p.fillRect(self.rect(), QtGui.QColor("#060b15"))

        n = 6
        pad_x = 14
        gap = 18
        card_w = max(110.0, (w - 2 * pad_x - (n - 1) * gap) / n)
        card_h = h - 28.0
        y0 = 14.0
        self._rects = []

        for idx in range(n):
            x0 = pad_x + idx * (card_w + gap)
            rect = QtCore.QRectF(x0, y0, card_w, card_h)
            self._rects.append(rect)
            plane = PLANES[idx]
            st = self._stages[idx] if idx < len(self._stages) else None

            if st is None:
                border = QtGui.QColor("#243654")
                bg = QtGui.QColor("#0b1324")
                badge_txt = "STANDBY"
                badge_col = QtGui.QColor("#64748b")
            elif st.status == "PASS":
                border = QtGui.QColor("#22c55e")
                bg = QtGui.QColor("#071e17")
                badge_txt = f"PASS • {st.elapsed_ms:.1f}ms"
                badge_col = QtGui.QColor("#4ade80")
            elif st.status == "MITIGATED":
                border = QtGui.QColor("#f59e0b")
                bg = QtGui.QColor("#211808")
                badge_txt = f"MITIGATED • {st.elapsed_ms:.1f}ms"
                badge_col = QtGui.QColor("#fbbf24")
            else:
                border = QtGui.QColor("#f43f5e")
                bg = QtGui.QColor("#240911")
                badge_txt = f"BLOCKED • {st.elapsed_ms:.1f}ms"
                badge_col = QtGui.QColor("#fb7185")

            # Connector arrow to next stage
            if idx < n - 1:
                ax1 = x0 + card_w + 2
                ax2 = x0 + card_w + gap - 3
                ay = y0 + card_h * 0.5
                p.setPen(QtGui.QPen(border, 2.0))
                p.drawLine(QtCore.QPointF(ax1, ay), QtCore.QPointF(ax2, ay))
                poly = QtGui.QPolygonF([
                    QtCore.QPointF(ax2, ay),
                    QtCore.QPointF(ax2 - 6, ay - 4),
                    QtCore.QPointF(ax2 - 6, ay + 4),
                ])
                p.setBrush(border)
                p.drawPolygon(poly)

            p.setBrush(bg)
            p.setPen(QtGui.QPen(border, 2.4 if idx == self._selected else 1.5))
            p.drawRoundedRect(rect, 10, 10)

            p.setFont(QtGui.QFont("JetBrains Mono", 9, QtGui.QFont.Weight.Bold))
            p.setPen(QtGui.QColor(plane.color))
            p.drawText(QtCore.QRectF(x0 + 8, y0 + 8, card_w - 16, 16), QtCore.Qt.AlignmentFlag.AlignLeft, f"PLANE {plane.roman}")

            p.setFont(QtGui.QFont("Inter", 10, QtGui.QFont.Weight.Bold))
            p.setPen(QtGui.QColor("#f1f5f9"))
            p.drawText(QtCore.QRectF(x0 + 8, y0 + 25, card_w - 16, 18), QtCore.Qt.AlignmentFlag.AlignLeft, plane.short_name)

            p.setFont(QtGui.QFont("JetBrains Mono", 8, QtGui.QFont.Weight.Bold))
            p.setPen(badge_col)
            p.drawText(QtCore.QRectF(x0 + 8, y0 + 48, card_w - 16, 16), QtCore.Qt.AlignmentFlag.AlignLeft, badge_txt)

            detail = st.headline if st else "Awaiting execution"
            p.setFont(QtGui.QFont("Inter", 8))
            p.setPen(QtGui.QColor("#94a3b8"))
            p.drawText(
                QtCore.QRectF(x0 + 8, y0 + 68, card_w - 16, card_h - 74),
                QtCore.Qt.AlignmentFlag.AlignLeft | QtCore.Qt.TextFlag.TextWordWrap,
                detail,
            )

    def mousePressEvent(self, event) -> None:  # noqa: N802
        pos = event.position()
        for idx, rect in enumerate(self._rects):
            if rect.contains(pos):
                self._selected = idx
                self.stageSelected.emit(idx)
                self.update()
                break


class MoscaQuantumChartWidget(QtWidgets.QWidget):
    """Interactive Mosca's Theorem (X + Y > Z) Post-Quantum Risk Horizon Plot."""

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.setMinimumHeight(190)
        self._x = 7   # Data confidentiality shelf-life (years)
        self._y = 3   # Enterprise PQC migration duration (years)
        self._z = 8   # Estimated CRQC horizon (years)

    def set_params(self, x: int, y: int, z: int) -> None:
        self._x = max(0, int(x))
        self._y = max(0, int(y))
        self._z = max(0, int(z))
        self.update()

    def paintEvent(self, event) -> None:  # noqa: N802
        p = QtGui.QPainter(self)
        p.setRenderHint(QtGui.QPainter.RenderHint.Antialiasing)
        w, h = self.width(), self.height()
        p.fillRect(self.rect(), QtGui.QColor("#070c17"))

        pad_l, pad_r, pad_t, pad_b = 24, 24, 34, 36
        plot_w = max(100, w - pad_l - pad_r)
        max_yrs = 20.0
        exposed = (self._x + self._y) > self._z

        # Header verdict
        p.setFont(QtGui.QFont("JetBrains Mono", 10, QtGui.QFont.Weight.Bold))
        p.setPen(QtGui.QColor("#fb7185") if exposed else QtGui.QColor("#34d399"))
        verdict = (
            f"MOSCA ALERT (X+Y = {self._x + self._y}y > Z = {self._z}y): HARVEST-NOW-DECRYPT-LATER EXPOSURE ACTIVE"
            if exposed
            else f"QUANTUM SAFE MARGIN (X+Y = {self._x + self._y}y <= Z = {self._z}y): MIGRATION COMPLETES BEFORE CRQC"
        )
        p.drawText(QtCore.QRectF(pad_l, 8, plot_w, 20), QtCore.Qt.AlignmentFlag.AlignLeft, verdict)

        # Year axis ticks
        base_y = h - pad_b
        p.setPen(QtGui.QPen(QtGui.QColor("#1e2d4a"), 1))
        p.drawLine(pad_l, base_y, w - pad_r, base_y)
        p.setFont(QtGui.QFont("JetBrains Mono", 8))
        for yr in range(0, 21, 2):
            xx = pad_l + (yr / max_yrs) * plot_w
            p.setPen(QtGui.QPen(QtGui.QColor("#142038"), 1))
            p.drawLine(int(xx), pad_t, int(xx), base_y)
            p.setPen(QtGui.QColor("#7f93b2"))
            p.drawText(QtCore.QRectF(xx - 18, base_y + 6, 36, 16), QtCore.Qt.AlignmentFlag.AlignCenter, f"{2026 + yr}")

        # Stacked X (Data Shelf Life) + Y (Migration) Bar
        bar_y = pad_t + 26
        bar_h = 34
        wx = (min(self._x, max_yrs) / max_yrs) * plot_w
        wy = (min(self._y, max(0.0, max_yrs - self._x)) / max_yrs) * plot_w

        p.setPen(QtCore.Qt.PenStyle.NoPen)
        p.setBrush(QtGui.QColor("#0284c7"))
        p.drawRoundedRect(QtCore.QRectF(pad_l, bar_y, wx, bar_h), 5, 5)
        p.setBrush(QtGui.QColor("#7c3aed"))
        p.drawRoundedRect(QtCore.QRectF(pad_l + wx, bar_y, wy, bar_h), 5, 5)

        p.setFont(QtGui.QFont("Inter", 9, QtGui.QFont.Weight.Bold))
        p.setPen(QtGui.QColor("#ffffff"))
        if wx > 45:
            p.drawText(QtCore.QRectF(pad_l, bar_y, wx, bar_h), QtCore.Qt.AlignmentFlag.AlignCenter, f"X={self._x}y")
        if wy > 45:
            p.drawText(QtCore.QRectF(pad_l + wx, bar_y, wy, bar_h), QtCore.Qt.AlignmentFlag.AlignCenter, f"Y={self._y}y")

        # Z CRQC Horizon Line
        zx = pad_l + (min(self._z, max_yrs) / max_yrs) * plot_w
        p.setPen(QtGui.QPen(QtGui.QColor("#f43f5e"), 2.4, QtCore.Qt.PenStyle.DashLine))
        p.drawLine(int(zx), pad_t + 8, int(zx), base_y)
        p.setFont(QtGui.QFont("JetBrains Mono", 8, QtGui.QFont.Weight.Bold))
        p.setPen(QtGui.QColor("#fda4af"))
        p.drawText(QtCore.QRectF(min(zx - 46, w - pad_r - 110), bar_y + bar_h + 10, 120, 18),
                   QtCore.Qt.AlignmentFlag.AlignCenter, f"CRQC Z={self._z}y ({2026+self._z})")


class AttackAtlasMatrixWidget(QtWidgets.QWidget):
    """Clickable 12-Cell Unified MITRE ATT&CK x ATLAS x PQC-HNDL Coverage Grid."""

    techniqueSelected = QtCore.pyqtSignal(str, list)

    CELLS: tuple[tuple[str, str, str], ...] = (
        ("AML.T0051", "Indirect Prompt Injection", "ATLAS"),
        ("AML.T0048", "Agentic Policy Escalation", "ATLAS"),
        ("AML.T0053", "MCP Tool / Rug-Pull Abuse", "ATLAS"),
        ("AML.T0054", "Adversarial Evasion", "ATLAS"),
        ("T1055", "Process / JIT Injection", "ATT&CK"),
        ("T1059", "Command / Syscall Execution", "ATT&CK"),
        ("T1611", "Container / Sandbox Escape", "ATT&CK"),
        ("T1190", "JVM Deserialization RCE", "ATT&CK"),
        ("T1195", "Supply-Chain Lock Tamper", "ATT&CK"),
        ("T1565", "ERP / Mainframe Fraud", "ATT&CK"),
        ("PQC-HNDL", "Harvest-Now-Decrypt-Later", "QUANTUM"),
        ("PQC-TIMING", "Timing / Fault Side-Channel", "QUANTUM"),
    )

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self._statuses: dict[str, str] = {}
        lay = QtWidgets.QGridLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(8)
        self._btns: dict[str, QtWidgets.QPushButton] = {}

        for idx, (tid, label, dom) in enumerate(self.CELLS):
            defenders = [r.name for r in REPOS if tid in r.attack_tags]
            btn = QtWidgets.QPushButton(f"{tid}  [{dom.replace('&', '&&')}]\n{label}\n{len(defenders)} defender engine(s)")
            btn.setCursor(QtCore.Qt.CursorShape.PointingHandCursor)
            btn.setMinimumHeight(70)
            btn.clicked.connect(lambda _=False, t=tid, d=defenders: self.techniqueSelected.emit(t, d))
            lay.addWidget(btn, idx // 4, idx % 4)
            self._btns[tid] = btn
        self.update_coverage({})

    def update_coverage(self, statuses: dict[str, str]) -> None:
        self._statuses = dict(statuses)
        for tid, label, dom in self.CELLS:
            defenders = [r.name for r in REPOS if tid in r.attack_tags]
            passed = sum(1 for d in defenders if self._statuses.get(d) == "PASSED")
            btn = self._btns[tid]
            btn.setText(f"{tid}  •  {dom.replace('&', '&&')}\n{label}\n{passed}/{len(defenders)} live verified")
            if passed == len(defenders) and defenders:
                bg, bd, fg = "rgba(34,197,94,0.16)", "#22c55e", "#bbf7d0"
            elif passed > 0:
                bg, bd, fg = "rgba(56,189,248,0.14)", "#38bdf8", "#bae6fd"
            else:
                bg, bd, fg = "#0b1324", "#223454", "#cbd5e1"
            btn.setStyleSheet(
                f"QPushButton{{background:{bg};border:1px solid {bd};border-radius:9px;color:{fg};"
                f"text-align:left;padding:8px 10px;font-size:11.5px;font-weight:600;}}"
                f"QPushButton:hover{{border-color:#ffffff;}}"
            )
