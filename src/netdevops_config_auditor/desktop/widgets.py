"""Shared native controls for the local operator desktop."""

from html import escape
from pathlib import Path

from PySide6.QtCore import QSize, Qt
from PySide6.QtGui import QColor, QIcon, QPainter, QPen, QPixmap
from PySide6.QtSvg import QSvgRenderer
from PySide6.QtWidgets import (
    QAbstractItemView,
    QComboBox,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QPushButton,
    QSpinBox,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

PATHS = {
    "mark": "M2 7 12 2 22 7 12 12Z M2 12l10 5 10-5 M2 17l10 5 10-5",
    "grid": "M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z",
    "run": "M5 4l15 8-15 8z",
    "device": "M3 4h18v6H3z M3 14h18v6H3z M6 7h1 M6 17h1 M16 7h2 M16 17h2",
    "clock": "M3 12a9 9 0 1 0 3-6.7L3 8m0-5v5h5 M12 7v5l4 2",
    "folder": "M2 19V5h7l2 3h10v3 M2 19l3-8h17l-3 8z",
    "download": "M4 15v5h16v-5 M12 3v12m-5-5 5 5 5-5",
    "help": "M12 21a9 9 0 1 1 0-18 9 9 0 1 1 0 18 M9.5 9a2.5 2.5 0 1 1 3.5 2.4q-1 .6-1 2 M12 16.5h.1",
    "plus": "M5 12h14 M12 5v14",
    "check": "M3 12.5 9 18 21 6",
    "diff": "M3 7h17l-4-4 M21 17H4l4 4",
    "shield": "M12 2l8 3v6q0 7-8 11-8-4-8-11V5z M8 11l3 3 5-5",
    "alert": "M12 3 2 21h20z M12 9v5 M12 17h.1",
    "lock": "M5 10h14v11H5z M8 10V7a4 4 0 0 1 8 0v3 M12 14v3",
    "list": "M5 4h14v16H5z M9 8h6 M9 12h6 M9 16h4",
    "search": "M17 10a7 7 0 1 1-14 0 7 7 0 1 1 14 0m-2 5 6 6",
}
TEAL = "#006f66"
COLORS = {
    "error": "#b02c41",
    "drift": "#a14c00",
    "violation": "#8342b3",
    "compliant": TEAL,
    "backed_up": TEAL,
}
STYLE = """
QWidget{color:#132d42;font-size:14px}
QMainWindow,QDialog,QWidget#page{background:#f3f6f9}
QFrame#side{background:#10283d}
QFrame#side QLabel{color:#a0b9c9;font-size:12px}
QFrame#side QLabel#brand{color:white;font-size:20px;font-weight:700}
QFrame#side QLabel#tag{background:transparent;padding:0 0 0 2px;font-size:11px;letter-spacing:1.5px;font-weight:600;color:#75dfca}
QFrame#side QPushButton{background:transparent;color:#d2e1ec;border:0;text-align:left;padding:12px 13px;font-size:14px}
QFrame#side QPushButton:hover{background:#193a52}
QFrame#side QPushButton:checked{background:#24526a;color:white;font-weight:650}
QLabel{background:transparent}
QLabel#h1{font-size:27px;font-weight:700;letter-spacing:-.55px}
QLabel#h2{font-size:18px;font-weight:650}
QLabel#metric{font-size:29px;font-weight:700}
QLabel#muted{color:#536877;font-size:13px}
QLabel#caption{color:#586f80;font-size:11px;letter-spacing:1px;font-weight:700}
QLabel#tag{background:#d8f3ed;color:#006b61;font-size:12px;font-weight:600;border-radius:5px;padding:5px 9px}
QLabel#error{color:#b02c41;font-size:13px;font-weight:600}
QFrame#card{background:white;border:1px solid #dbe3ea;border-radius:12px}
QFrame#line{background:#e1e8ee;max-height:1px}
QPushButton{background:white;border:1px solid #ced9e1;border-radius:7px;padding:8px 13px;font-weight:550}
QPushButton:hover{background:#edf5f6}
QPushButton#primary{background:#00766b;color:white;border:1px solid #00766b}
QPushButton#primary:hover{background:#005f56}
QPushButton:focus,QLineEdit:focus,QComboBox:focus,QSpinBox:focus{border:2px solid #139584}
QPushButton:disabled,QPushButton#primary:disabled{color:#7c909f;background:#ecf1f4;border-color:#e1e8ee}
QLineEdit,QSpinBox,QComboBox,QPlainTextEdit{background:white;border:1px solid #cdd9e2;border-radius:6px;padding:7px 9px;selection-background-color:#00766b;selection-color:white}
QComboBox::drop-down{border:none;width:24px}
QSpinBox::up-button,QSpinBox::down-button{border:none;width:17px}
QComboBox QAbstractItemView{background:white;selection-background-color:#d8f3ed;selection-color:#132d42}
QTableWidget{background:white;border:0;outline:none;gridline-color:#e8edf1;selection-background-color:#e1f3f1;selection-color:#123749}
QTableWidget::item{padding:0 7px;border-bottom:1px solid #e9eef2}
QTableWidget::item:selected{background:#e1f3f1}
QHeaderView::section{background:#f4f7fa;color:#53697c;font-size:12px;padding:9px 8px;border:none;border-bottom:1px solid #dfe7ed;font-weight:600}
QTableCornerButton::section{background:#f4f7fa;border:none}
QScrollArea{background:transparent;border:none}
QScrollBar:vertical{background:#eff3f7;width:11px}
QScrollBar::handle:vertical{background:#b8c8d3;border-radius:5px;min-height:28px}
QScrollBar::add-line:vertical,QScrollBar::sub-line:vertical{height:0px}
QProgressBar{border:0;border-radius:3px;background:#e3ebef;max-height:6px}
QProgressBar::chunk{background:#009989;border-radius:3px}
"""


def icon(name, color="#39556b", size=20):
    raw = f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><path d="{PATHS[name]}" fill="none" stroke="{color}" stroke-width="1.9" stroke-linejoin="round" stroke-linecap="round"/></svg>'
    pix = QPixmap(size * 2, size * 2)
    pix.fill(Qt.transparent)
    painter = QPainter(pix)
    QSvgRenderer(raw.encode()).render(painter)
    painter.end()
    pix.setDevicePixelRatio(2)
    return QIcon(pix)


def label(text="", kind="", wrap=False):
    w = QLabel()
    w.setTextFormat(Qt.PlainText)
    w.setText(text)
    w.setObjectName(kind)
    w.setWordWrap(wrap)
    return w


def button(text, slot=None, glyph="", primary=False, nav=False):
    w = QPushButton(text)
    w.setCursor(Qt.PointingHandCursor)
    if glyph:
        w.setIcon(icon(glyph, "#c3e7ed" if nav else "#ffffff" if primary else "#3c5d73"))
        w.setIconSize(QSize(18, 18))
    if primary:
        w.setObjectName("primary")
    if slot:
        w.clicked.connect(slot)
    return w


def _arrow(widget, x, y, direction):
    painter = QPainter(widget)
    painter.setRenderHint(QPainter.Antialiasing)
    painter.setPen(QPen(QColor("#526c80" if widget.isEnabled() else "#a3b4c3"), 1.6))
    painter.drawLine(x - 4, y - direction * 2, x, y + direction * 2)
    painter.drawLine(x, y + direction * 2, x + 4, y - direction * 2)
    painter.end()


class Choice(QComboBox):
    def paintEvent(self, event):
        super().paintEvent(event)
        _arrow(self, self.width() - 14, self.height() // 2, 1)


class Number(QSpinBox):
    def paintEvent(self, event):
        super().paintEvent(event)
        _arrow(self, self.width() - 11, self.height() // 4 + 1, -1)
        _arrow(self, self.width() - 11, 3 * self.height() // 4 - 1, 1)


def combo(values):
    w = Choice()
    w.addItems(values)
    return w


def layout(parent=None, horizontal=False, gap=12, margin=0):
    box = (QHBoxLayout if horizontal else QVBoxLayout)(parent)
    box.setContentsMargins(*([margin] * 4))
    box.setSpacing(gap)
    return box


def row(*items, gap=10):
    box = layout(horizontal=True, gap=gap)
    for item in items:
        if item is None:
            box.addStretch()
        else:
            box.addWidget(item)
    return box


def card(parent, margin=18, gap=12, stretch=0):
    frame = QFrame()
    frame.setObjectName("card")
    parent.addWidget(frame, stretch)
    return layout(frame, margin=margin, gap=gap)


def line():
    w = QFrame()
    w.setObjectName("line")
    w.setFixedHeight(1)
    return w


def table(names, editable=False):
    w = QTableWidget(0, len(names))
    w.setHorizontalHeaderLabels(names)
    w.setShowGrid(False)
    w.setAlternatingRowColors(False)
    w.setSelectionMode(QAbstractItemView.SingleSelection)
    w.setSelectionBehavior(QAbstractItemView.SelectRows)
    w.verticalHeader().hide()
    w.verticalHeader().setDefaultSectionSize(43)
    w.horizontalHeader().setDefaultAlignment(Qt.AlignLeft | Qt.AlignVCenter)
    w.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
    w.horizontalHeader().setMinimumSectionSize(80)
    if not editable:
        w.setEditTriggers(QAbstractItemView.NoEditTriggers)
    return w


def populate(w, values, *, bold=(), colors=None):
    i = w.rowCount()
    w.insertRow(i)
    for j, value in enumerate(values):
        item = QTableWidgetItem(str(value))
        item.setToolTip("<qt>" + escape(str(value)) + "</qt>")
        if j in bold:
            font = item.font()
            font.setBold(True)
            item.setFont(font)
        if colors and j in colors:
            item.setForeground(QColor(colors[j]))
        w.setItem(i, j, item)
    return i


class Picker(QWidget):
    def __init__(self, hint="", directory=False):
        super().__init__()
        self.edit = QLineEdit()
        self.edit.setPlaceholderText(hint)
        self.edit.setAccessibleName(hint)
        self.directory = directory
        box = layout(self, True, 6)
        box.addWidget(self.edit, 1)
        browse = button("Browse", self.browse, "folder")
        browse.setAccessibleName(f"Browse for {hint}")
        box.addWidget(browse)

    def browse(self):
        if self.directory:
            value = QFileDialog.getExistingDirectory(self, "Choose directory")
        else:
            value = QFileDialog.getOpenFileName(self, "Choose file")[0]
        if value:
            self.edit.setText(value)

    def path(self):
        value = self.edit.text().strip()
        return Path(value).expanduser() if value else None
