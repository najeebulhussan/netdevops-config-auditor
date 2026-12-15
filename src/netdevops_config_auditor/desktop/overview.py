"""Browse a verified fleet snapshot and inspect selected changes privately."""

from PySide6.QtCore import Qt
from PySide6.QtGui import QColor, QFontDatabase, QPainter, QSyntaxHighlighter, QTextCharFormat
from PySide6.QtWidgets import (
    QDialog,
    QFileDialog,
    QHeaderView,
    QLineEdit,
    QMessageBox,
    QPlainTextEdit,
    QWidget,
)

from .. import archive
from ..history import ISSUES
from ..policy import SEVERITIES
from ..report import HINTS, LABELS
from .model import csv_report
from .widgets import (
    COLORS,
    TEAL,
    button,
    card,
    combo,
    icon,
    label,
    layout,
    line,
    populate,
    row,
    table,
)


class Trail(QWidget):
    def __init__(self):
        super().__init__()
        self.states = []
        self.setFixedHeight(26)

    def display(self, states):
        self.states = states[-12:]
        self.setAccessibleName(", ".join(LABELS[s] for s in self.states))
        self.setToolTip(self.accessibleName())
        self.update()

    def paintEvent(self, event):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        p.setPen(Qt.NoPen)
        width = self.width() / 12
        for i, status in enumerate([None] * (12 - len(self.states)) + self.states):
            p.setBrush(QColor(COLORS.get(status, "#e5edf1")))
            p.drawRoundedRect(round(width * i), 3, int(width) - 4, 18, 3, 3)
        p.end()


class DiffColors(QSyntaxHighlighter):
    def highlightBlock(self, text):
        for prefix, ink, background in [
            ("+", "#006045", "#dbf7e9"),
            ("-", "#a62c44", "#ffe4ea"),
            ("@@", "#215687", "#e1f1ff"),
        ]:
            if text.startswith(prefix):
                fmt = QTextCharFormat()
                fmt.setForeground(QColor(ink))
                fmt.setBackground(QColor(background))
                self.setFormat(0, len(text), fmt)
                return


class Overview(QWidget):
    def __init__(self, app):
        super().__init__()
        self.app = app
        self.items = []
        self.visible = []
        self.snapshot = None
        self.selected = None
        base = layout(self, gap=18, margin=25)
        header = layout(gap=4)
        self.source = label("", "tag")
        self.title = label("Fleet overview", "h1")
        self.summary = label("", "muted")
        header.addLayout(row(self.title, self.source, None))
        header.addWidget(self.summary)
        bar = layout(horizontal=True)
        bar.addLayout(header, 1)
        bar.addWidget(button("Open run", app.open_run, "folder"))
        bar.addWidget(button("New audit", lambda: app.navigate(1), "plus", True))
        base.addLayout(bar)
        metrics = layout(horizontal=True, gap=13)
        base.addLayout(metrics)
        self.metrics = []
        for glyph, color in [
            ("shield", TEAL),
            ("diff", "#a14c00"),
            ("list", "#8342b3"),
            ("alert", "#b02c41"),
        ]:
            area = card(metrics, 16, 5, 1)
            title = label("", "muted")
            image = label()
            image.setPixmap(icon(glyph, color, 22).pixmap(22, 22))
            area.addLayout(row(title, None, image))
            amount = label("0", "metric")
            area.addWidget(amount)
            note = label("", "muted")
            area.addWidget(note)
            self.metrics.append((title, amount, note))
        body = layout(horizontal=True, gap=15)
        base.addLayout(body, 1)
        left = card(body, 15, 13, 1)
        self.search = QLineEdit()
        self.search.setPlaceholderText("Find a device")
        self.search.setClearButtonEnabled(True)
        self.search.addAction(icon("search"), QLineEdit.LeadingPosition)
        self.search.setAccessibleName("Find a device")
        self.filters = combo(
            ["All results", "Needs review", "Drift", "Policy", "Errors", "Resolved"]
        )
        self.filters.setAccessibleName("Filter results")
        self.vendor = combo(["All platforms", "Cisco IOS", "Huawei VRP"])
        self.vendor.setAccessibleName("Filter platforms")
        left.addLayout(row(self.search, self.filters, self.vendor))
        self.grid = table(["Device", "Platform", "Result", "Incident", "Lines"])
        self.grid.horizontalHeader().setSectionResizeMode(0, QHeaderView.Stretch)
        self.grid.setSortingEnabled(False)
        self.grid.currentCellChanged.connect(self.show_selected)
        self.grid.cellDoubleClicked.connect(lambda *_: self.inspect())
        self.grid.setAccessibleName("Audited devices")
        left.addWidget(self.grid, 1)
        self.shown = label("", "muted")
        self.csv = button("Export CSV", self.export_csv, "download")
        left.addLayout(row(self.shown, None, self.csv))
        right = card(body, 18, 11)
        right.parentWidget().setFixedWidth(285)
        self.alias = label("Select a device", "h2", True)
        self.identity = label("", "muted", True)
        right.addWidget(label("DEVICE DETAILS", "caption"))
        right.addWidget(self.alias)
        right.addWidget(self.identity)
        right.addWidget(line())
        self.reason = label("", "", True)
        right.addWidget(self.reason)
        self.control = label("", "muted", True)
        right.addWidget(self.control)
        self.more = button("View all failed checks", self.show_checks, "list")
        self.more.hide()
        right.addWidget(self.more)
        self.detail = label("", "muted", True)
        right.addWidget(self.detail)
        right.addStretch()
        right.addWidget(label("RECENT RUNS", "caption"))
        self.trail = Trail()
        right.addWidget(self.trail)
        right.addLayout(row(label("Oldest", "muted"), None, label("Latest", "muted")))
        self.review = button("Review diff", self.inspect, "diff", True)
        self.export = button("Export backup", self.export_backup, "download")
        right.addWidget(self.review)
        right.addWidget(self.export)
        self.protection = label("", "muted")
        self.delivery = label("", "muted")
        base.addLayout(row(self.protection, None, self.delivery))
        self.search.textChanged.connect(self.filter)
        self.filters.currentIndexChanged.connect(self.filter)
        self.vendor.currentIndexChanged.connect(self.filter)

    def show_run(self, snapshot, data, synthetic=False):
        self.snapshot = snapshot
        self.synthetic = synthetic
        self.source.setText(
            "Sample data"
            if synthetic
            else ("Live SSH" if data["source"] == "live" else "Offline replay")
        )
        backup = data["mode"] == "backup"
        self.title.setText("Fleet backup" if backup else "Fleet overview")
        self.items = sorted(
            data["devices"],
            key=lambda r: (
                r["status"] not in ISSUES,
                SEVERITIES.index(r["violations"][0]["severity"]) if r["violations"] else 5,
                r["status"] != "error",
                r["name"].casefold(),
            ),
        )
        total = len(self.items)
        saved = sum(bool(r["backup"]) for r in self.items)
        passed = sum(r["status"] not in ISSUES for r in self.items)

        def count(state):
            return sum(r["status"] == state for r in self.items)

        checks = sum(len(r["violations"]) for r in self.items)
        added = sum(r["added"] for r in self.items)
        removed = sum(r["removed"] for r in self.items)
        time = data["started_at"][:19].replace("T", "  ")
        self.summary.setText(
            f"{time} UTC    /    {total} devices    /    {total - passed} need review"
        )
        stats = [
            (
                "Backed up" if backup else "Compliant",
                f"{passed} / {total}",
                f"{total - passed} need review",
            ),
            (
                "Config drift",
                count("drift"),
                f"+{added} added, −{removed} removed" if not backup else "No comparison",
            ),
            (
                "Policy failures",
                checks,
                f"{data.get('policy_checks', 0)} checks evaluated"
                if data.get("policy_sha256")
                else "No policy selected",
            ),
            ("Device errors", count("error"), f"{saved} backups saved"),
        ]
        for labels, values in zip(self.metrics, stats, strict=True):
            for widget, value in zip(labels, values, strict=True):
                widget.setText(str(value))
        self.protection.setText(
            "Encrypted  /  Manifest authenticated"
            if snapshot.vault
            else "Plaintext  /  Checksums verified, unsigned"
        )
        alerts = data["notifications"]
        self.delivery.setText(
            "   ·   ".join(
                f"{key.title()} {alerts[key]}" for key in ("webhook", "telegram") if key in alerts
            )
            or "Notifications off"
        )
        self.search.clear()
        self.filters.setCurrentIndex(0)
        self.vendor.setCurrentIndex(0)
        self.filter()

    def filter(self):
        text = self.search.text().casefold().strip()
        status = self.filters.currentIndex()
        vendor = self.vendor.currentIndex()
        self.visible = []
        self.grid.setRowCount(0)
        for r in self.items:
            kind = r["status"]
            if vendor and r["platform"] != ("ios" if vendor == 1 else "vrp"):
                continue
            match = [
                True,
                kind in ISSUES,
                kind == "drift",
                bool(r["violations"]),
                kind == "error",
                r["transition"] == "resolved",
            ]
            if not match[status] or text not in r["name"].casefold():
                continue
            self.visible.append(r)
            delta = f"+{r['added']}  −{r['removed']}" if r["diff"] else "—"
            populate(
                self.grid,
                [
                    r["name"],
                    "Cisco IOS" if r["platform"] == "ios" else "Huawei VRP",
                    LABELS[kind],
                    r["transition"].title(),
                    delta,
                ],
                bold=(0, 2),
                colors={2: COLORS[kind]},
            )
        self.shown.setText(f"{len(self.visible)} of {len(self.items)} devices")
        self.csv.setEnabled(bool(self.visible))
        if self.visible:
            self.grid.selectRow(0)
        self.show_selected()

    def show_selected(self):
        pos = self.grid.currentRow()
        r = self.visible[pos] if 0 <= pos < len(self.visible) else None
        self.selected = r
        self.review.setEnabled(bool(r and r["diff"]))
        self.export.setEnabled(bool(r and r["backup"]))
        self.alias.setText(r["name"] if r else "No matching device")
        self.identity.setText(
            f"{r['platform'].upper()}    /    {LABELS[r['status']]}    /    {r['transition'].title()}"
            if r
            else ""
        )
        self.trail.display(r["trail"] if r else [])
        self.reason.setText(
            HINTS.get(r["error"] or r["status"], r["error"] or "")
            if r
            else "Clear the search or change filters."
        )
        self.more.setVisible(bool(r and len(r["violations"]) > 3))
        self.control.setText(
            "\n".join(f"{v['severity'].upper()}   {v['id']}" for v in r["violations"][:3])
            if r
            else ""
        )
        self.detail.setText(
            f"{len(r['violations'])} failed {'check' if len(r['violations']) == 1 else 'checks'}  ·  {r.get('elapsed_ms', 0)} ms"
            if r
            else ""
        )

    def show_checks(self):
        if not self.selected:
            return
        dialog = QDialog(self)
        dialog.setWindowTitle("Failed checks")
        dialog.resize(640, 440)
        box = layout(dialog, margin=20)
        box.addWidget(label(self.selected["name"], "h1"))
        rules = table(["Severity", "Control ID"])
        rules.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeToContents)
        for item in self.selected["violations"]:
            populate(rules, [item["severity"].title(), item["id"]])
        box.addWidget(rules, 1)
        box.addLayout(row(None, button("Close", dialog.accept)))
        dialog.exec()
        dialog.deleteLater()

    def export_csv(self):
        path = QFileDialog.getSaveFileName(
            self, "Export visible summary", "device-summary.csv", "CSV (*.csv)"
        )[0]
        if path:
            self.app.safe(
                lambda: self.app.create_text(self.app.output_path(path), csv_report(self.visible))
            )

    def export_backup(self):
        r = self.selected
        if not r or not r["backup"]:
            return
        path = QFileDialog.getSaveFileName(
            self, "Export private plaintext backup to a new file", r["name"] + ".cfg"
        )[0]
        if path:
            self.app.safe(
                lambda: archive.export(self.snapshot, r["name"], self.app.output_path(path), False)
            )

    def inspect(self):
        if not self.selected or not self.selected["diff"]:
            return
        if (
            not self.synthetic
            and QMessageBox.question(
                self,
                "Private diff",
                "Configuration changes may contain credentials. Show the unredacted diff on this screen?",
                QMessageBox.Yes | QMessageBox.No,
                QMessageBox.No,
            )
            != QMessageBox.Yes
        ):
            return
        self.app.safe(self._inspect)

    def _inspect(self):
        name = self.selected["name"]
        data = self.snapshot.read(f"diffs/{name}.diff").decode()
        dialog = QDialog(self)
        dialog.setWindowTitle("Change review")
        dialog.resize(830, 530)
        box = layout(dialog, margin=20)
        box.addWidget(label(name, "h1"))
        box.addWidget(label("Golden baseline (−)     /     Running configuration (+)", "muted"))
        view = QPlainTextEdit()
        view.setReadOnly(True)
        view.setLineWrapMode(QPlainTextEdit.NoWrap)
        view.setFont(QFontDatabase.systemFont(QFontDatabase.FixedFont))
        view.highlight = DiffColors(view.document())
        view.setPlainText(data)
        box.addWidget(view, 1)
        box.addLayout(
            row(
                label("Private content   /   Changes are read-only", "muted"),
                None,
                button("Close", dialog.accept),
            )
        )
        dialog.exec()
        view.clear()
        dialog.deleteLater()
