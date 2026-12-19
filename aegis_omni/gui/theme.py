"""Obsidian & Quantum Cyan Enterprise QSS Stylesheet for AEGIS-OMNI (PyQt6)."""

OMNI_QSS = """
QMainWindow, QWidget {
    background-color: #050810;
    color: #e6eefb;
    font-family: "Inter", "DejaVu Sans", "Liberation Sans", sans-serif;
    font-size: 13px;
}

QFrame#Sidebar {
    background-color: #080e1a;
    border-right: 1px solid #1a2842;
}

QFrame#TopBar {
    background-color: #080e1a;
    border-bottom: 1px solid #1a2842;
}

QLabel#BrandTitle {
    font-family: "JetBrains Mono", "DejaVu Sans Mono", monospace;
    font-size: 18px;
    font-weight: 800;
    color: #f8fafc;
    letter-spacing: 1.2px;
}

QLabel#BrandSub {
    font-size: 11px;
    color: #7c90b0;
}

QLabel#CoreBadge {
    background-color: rgba(56, 189, 248, 0.13);
    border: 1px solid rgba(56, 189, 248, 0.48);
    border-radius: 7px;
    color: #7dd3fc;
    font-family: "JetBrains Mono", "DejaVu Sans Mono", monospace;
    font-size: 10.5px;
    font-weight: 700;
    padding: 6px 8px;
}

QLabel#MerkleBadge {
    background-color: rgba(52, 211, 153, 0.12);
    border: 1px solid rgba(52, 211, 153, 0.42);
    border-radius: 7px;
    color: #6ee7b7;
    font-family: "JetBrains Mono", "DejaVu Sans Mono", monospace;
    font-size: 10px;
    font-weight: 700;
    padding: 5px 8px;
}

QPushButton.navBtn {
    background-color: transparent;
    border: 1px solid transparent;
    border-radius: 9px;
    color: #93a6c4;
    text-align: left;
    padding: 10px 12px;
    font-size: 13px;
    font-weight: 600;
}

QPushButton.navBtn:hover {
    background-color: #0f1a2e;
    color: #f8fafc;
}

QPushButton.navBtn[active="true"] {
    background-color: rgba(56, 189, 248, 0.14);
    border: 1px solid #38bdf8;
    color: #ffffff;
}

QPushButton.primaryBtn {
    background-color: #0284c7;
    border: 1px solid #38bdf8;
    border-radius: 8px;
    color: #ffffff;
    font-weight: 700;
    padding: 8px 15px;
}

QPushButton.primaryBtn:hover {
    background-color: #0369a1;
}

QPushButton.emeraldBtn {
    background-color: #059669;
    border: 1px solid #34d399;
    border-radius: 8px;
    color: #ffffff;
    font-weight: 700;
    padding: 8px 14px;
}

QPushButton.emeraldBtn:hover {
    background-color: #047857;
}

QPushButton.violetBtn {
    background-color: #5b21b6;
    border: 1px solid #a78bfa;
    border-radius: 8px;
    color: #ffffff;
    font-weight: 700;
    padding: 8px 14px;
}

QPushButton.violetBtn:hover {
    background-color: #4c1d95;
}

QPushButton.dangerBtn {
    background-color: rgba(244, 63, 94, 0.18);
    border: 1px solid #f43f5e;
    border-radius: 8px;
    color: #fecdd3;
    font-weight: 700;
    padding: 8px 14px;
}

QPushButton.dangerBtn:hover {
    background-color: rgba(244, 63, 94, 0.30);
}

QPushButton.ghostBtn {
    background-color: #0d1627;
    border: 1px solid #223454;
    border-radius: 8px;
    color: #cbd5e1;
    font-weight: 600;
    padding: 7px 12px;
}

QPushButton.ghostBtn:hover {
    border-color: #38bdf8;
    color: #ffffff;
}

QFrame.card {
    background-color: #0a1120;
    border: 1px solid #1a2944;
    border-radius: 12px;
}

QFrame.kpiCard {
    background-color: #0b1324;
    border: 1px solid #1c2d4a;
    border-radius: 11px;
}

QLabel.sectionTitle {
    font-size: 15px;
    font-weight: 700;
    color: #f1f5f9;
}

QLabel.muted {
    color: #8ba0bf;
    font-size: 12px;
}

QLineEdit, QComboBox, QSpinBox, QPlainTextEdit, QTextEdit {
    background-color: #070d18;
    border: 1px solid #213252;
    border-radius: 8px;
    color: #e6eefb;
    padding: 6px 10px;
    selection-background-color: #0284c7;
}

QLineEdit:focus, QComboBox:focus, QSpinBox:focus, QPlainTextEdit:focus {
    border-color: #38bdf8;
}

QPlainTextEdit.console {
    background-color: #04070e;
    border: 1px solid #192742;
    border-radius: 9px;
    color: #cbd5e1;
    font-family: "JetBrains Mono", "DejaVu Sans Mono", monospace;
    font-size: 11.5px;
    padding: 8px;
}

QTableWidget {
    background-color: #070d18;
    alternate-background-color: #0b1322;
    border: 1px solid #1b2a46;
    border-radius: 10px;
    gridline-color: #16233b;
    color: #e2e8f0;
    selection-background-color: rgba(56, 189, 248, 0.22);
    selection-color: #ffffff;
}

QHeaderView::section {
    background-color: #0c1527;
    color: #8da2c0;
    border: none;
    border-bottom: 1px solid #1f3050;
    padding: 7px 8px;
    font-size: 11px;
    font-weight: 700;
    text-transform: uppercase;
}

QProgressBar {
    background-color: #0a1222;
    border: 1px solid #1d2e4c;
    border-radius: 6px;
    text-align: center;
    color: #e2e8f0;
    font-weight: 700;
    font-size: 11px;
    min-height: 16px;
}

QProgressBar::chunk {
    background-color: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #0284c7, stop:1 #34d399);
    border-radius: 5px;
}

QCheckBox {
    spacing: 7px;
    color: #d8e3f5;
    font-weight: 600;
}

QCheckBox::indicator {
    width: 16px;
    height: 16px;
    border-radius: 4px;
    border: 1px solid #2b4166;
    background-color: #080f1d;
}

QCheckBox::indicator:checked {
    background-color: #0284c7;
    border-color: #38bdf8;
}

QScrollBar:vertical {
    background: #060a12;
    width: 10px;
    margin: 0;
}
QScrollBar::handle:vertical {
    background: #1d2e4d;
    border-radius: 5px;
    min-height: 24px;
}
QScrollBar::handle:vertical:hover {
    background: #38bdf8;
}
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {
    height: 0;
}
"""
