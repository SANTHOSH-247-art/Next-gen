"""Reusable UI widgets: Metric cards, technical status tags, vector bar charts, and region cropper."""

from __future__ import annotations

from typing import Dict, Optional

from PySide6.QtCore import QPoint, QRect, Qt, Signal
from PySide6.QtGui import QColor, QFont, QImage, QMouseEvent, QPainter, QPen, QPixmap
from PySide6.QtWidgets import QFrame, QLabel, QSizePolicy, QVBoxLayout, QWidget


def make_card(object_name: str = "Card") -> QFrame:
    frame = QFrame()
    frame.setObjectName(object_name)
    return frame


def severity_badge_style(severity: str) -> str:
    sev = (severity or "NONE").upper()
    if sev == "CRITICAL":
        bg, fg, bd = "rgba(220,38,38,0.14)", "#fca5a5", "rgba(220,38,38,0.45)"
    elif sev == "HIGH":
        bg, fg, bd = "rgba(239,68,68,0.12)", "#f87171", "rgba(239,68,68,0.40)"
    elif sev == "MEDIUM":
        bg, fg, bd = "rgba(234,179,8,0.12)", "#fde047", "rgba(234,179,8,0.38)"
    elif sev == "LOW":
        bg, fg, bd = "rgba(59,130,246,0.12)", "#93c5fd", "rgba(59,130,246,0.38)"
    else:
        bg, fg, bd = "rgba(34,197,94,0.12)", "#86efac", "rgba(34,197,94,0.35)"
    return (
        f"background-color:{bg}; color:{fg}; border:1px solid {bd}; "
        f"border-radius:4px; padding:3px 9px; font-family:'Cascadia Mono','Consolas',monospace; "
        f"font-weight:600; font-size:11px;"
    )


def status_pill_style(active: bool, warn_if_false: bool = False) -> str:
    if active:
        return (
            "background-color:rgba(34,197,94,0.12); color:#4ade80; "
            "border:1px solid rgba(34,197,94,0.35); border-radius:4px; "
            "padding:3px 9px; font-family:'Cascadia Mono','Consolas',monospace; "
            "font-weight:600; font-size:10.5px;"
        )
    if warn_if_false:
        return (
            "background-color:rgba(234,179,8,0.12); color:#facc15; "
            "border:1px solid rgba(234,179,8,0.35); border-radius:4px; "
            "padding:3px 9px; font-family:'Cascadia Mono','Consolas',monospace; "
            "font-weight:600; font-size:10.5px;"
        )
    return (
        "background-color:rgba(239,68,68,0.12); color:#f87171; "
        "border:1px solid rgba(239,68,68,0.35); border-radius:4px; "
        "padding:3px 9px; font-family:'Cascadia Mono','Consolas',monospace; "
        "font-weight:600; font-size:10.5px;"
    )


class MetricTile(QFrame):
    """Restrained enterprise KPI tile with tracked micro-labels and tabular monospace figures."""

    def __init__(self, title: str, subtitle: str = "", accent_hex: str = "#f3f5f8") -> None:
        super().__init__()
        self.setObjectName("Card")
        self._accent = accent_hex
        layout = QVBoxLayout(self)
        layout.setContentsMargins(15, 13, 15, 13)
        layout.setSpacing(3)

        self.title_lbl = QLabel(title.upper())
        self.title_lbl.setStyleSheet(
            "font-size:10.5px; font-weight:600; letter-spacing:0.6px; color:#788396;"
        )

        # Use crisp neutral off-white for standard telemetry; reserve semantic color only for alert states
        val_color = "#f87171" if accent_hex.lower() == "#ef4444" else "#f3f5f8"
        self.value_lbl = QLabel("0")
        self.value_lbl.setStyleSheet(
            f"font-family:'Cascadia Mono','Consolas','Segoe UI'; font-size:25px; "
            f"font-weight:600; color:{val_color}; margin-top:2px;"
        )

        self.sub_lbl = QLabel(subtitle)
        self.sub_lbl.setStyleSheet("font-size:11px; color:#5c6678;")

        layout.addWidget(self.title_lbl)
        layout.addWidget(self.value_lbl)
        if subtitle:
            layout.addWidget(self.sub_lbl)

    def set_value(self, value: int | str, subtitle: Optional[str] = None) -> None:
        self.value_lbl.setText(str(value))
        if subtitle is not None:
            self.sub_lbl.setText(subtitle)


class HorizontalBreakdownChart(QWidget):
    """Vector-painted horizontal distribution chart with restrained slate-cobalt shading."""

    def __init__(self, empty_message: str = "No security events recorded yet.") -> None:
        super().__init__()
        self._data: Dict[str, int] = {}
        self._empty_msg = empty_message
        self.setMinimumHeight(148)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)

    def set_data(self, data: Dict[str, int]) -> None:
        self._data = dict(data)
        self.update()

    def paintEvent(self, _event) -> None:
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        rect = self.rect()

        if not self._data or sum(self._data.values()) == 0:
            painter.setPen(QColor("#596475"))
            painter.setFont(QFont("Segoe UI", 9))
            painter.drawText(rect, Qt.AlignmentFlag.AlignCenter, self._empty_msg)
            painter.end()
            return

        items = list(self._data.items())[:6]
        max_val = max(v for _, v in items) or 1
        row_h = min(26, max(20, (rect.height() - 12) // max(1, len(items))))
        label_w = 140
        count_w = 44
        bar_max_w = max(40, rect.width() - label_w - count_w - 18)

        # Semantic severity colors if keys match severity bands, else cohesive cobalt-slate scale
        sev_colors = {
            "CRITICAL": "#dc2626",
            "HIGH": "#ef4444",
            "MEDIUM": "#eab308",
            "LOW": "#3b82f6",
        }
        mono_scale = ["#3b82f6", "#2f6fd6", "#285cb8", "#234e9c", "#1e4282", "#1a376b"]

        y = 8
        for idx, (label, val) in enumerate(items):
            painter.setPen(QColor("#b8c2d1"))
            painter.setFont(QFont("Cascadia Mono", 9))
            painter.drawText(
                QRect(2, y, label_w - 8, row_h),
                Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft,
                label,
            )

            track_rect = QRect(label_w, y + 6, bar_max_w, row_h - 12)
            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(QColor("#090b10"))
            painter.drawRoundedRect(track_rect, 3, 3)

            fill_w = max(4, int((val / max_val) * bar_max_w))
            fill_rect = QRect(label_w, y + 6, fill_w, row_h - 12)
            bar_hex = sev_colors.get(label.upper(), mono_scale[idx % len(mono_scale)])
            painter.setBrush(QColor(bar_hex))
            painter.drawRoundedRect(fill_rect, 3, 3)

            painter.setPen(QColor("#dce2ec"))
            painter.drawText(
                QRect(label_w + bar_max_w + 8, y, count_w, row_h),
                Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft,
                str(val),
            )
            y += row_h

        painter.end()


class ScaledImagePreview(QLabel):
    """Displays an image scaled smoothly to fit while keeping aspect ratio."""

    def __init__(self, placeholder: str = "No image loaded") -> None:
        super().__init__(placeholder)
        self._orig_pixmap: Optional[QPixmap] = None
        self.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.setMinimumSize(260, 175)
        self.setStyleSheet(
            "background-color:#080a0e; border:1px solid #1e2532; border-radius:6px; color:#5c6678; font-size:12px;"
        )

    def set_image_bytes(self, data: Optional[bytes], fallback_text: str = "No image preview") -> None:
        if not data:
            self._orig_pixmap = None
            self.setPixmap(QPixmap())
            self.setText(fallback_text)
            return
        img = QImage.fromData(data)
        if img.isNull():
            self._orig_pixmap = None
            self.setText("Unable to decode image preview")
            return
        self._orig_pixmap = QPixmap.fromImage(img)
        self._refresh_scaled()

    def resizeEvent(self, event) -> None:
        super().resizeEvent(event)
        self._refresh_scaled()

    def _refresh_scaled(self) -> None:
        if self._orig_pixmap is None or self._orig_pixmap.isNull():
            return
        scaled = self._orig_pixmap.scaled(
            max(40, self.width() - 12),
            max(40, self.height() - 12),
            Qt.AspectRatioMode.KeepAspectRatio,
            Qt.TransformationMode.SmoothTransformation,
        )
        self.setPixmap(scaled)


class InteractiveRegionSelector(QWidget):
    """Allows dragging a rectangle over an imported document/image to Teach PrivacyGuard."""

    regionSelected = Signal(int, int, int, int)

    def __init__(self) -> None:
        super().__init__()
        self._pixmap: Optional[QPixmap] = None
        self._drag_start: Optional[QPoint] = None
        self._drag_current: Optional[QPoint] = None
        self._draw_rect: QRect = QRect()
        self.setMinimumSize(460, 270)
        self.setCursor(Qt.CursorShape.CrossCursor)

    def load_image_bytes(self, raw_bytes: bytes) -> bool:
        qimg = QImage.fromData(raw_bytes)
        if qimg.isNull():
            return False
        self._pixmap = QPixmap.fromImage(qimg)
        self._drag_start = None
        self._drag_current = None
        self.update()
        return True

    def _compute_target_rect(self) -> QRect:
        if not self._pixmap or self._pixmap.isNull():
            return QRect()
        avail = self.rect().adjusted(8, 8, -8, -8)
        pw, ph = self._pixmap.width(), self._pixmap.height()
        scale = min(avail.width() / max(1, pw), avail.height() / max(1, ph))
        dw, dh = int(pw * scale), int(ph * scale)
        dx = avail.x() + (avail.width() - dw) // 2
        dy = avail.y() + (avail.height() - dh) // 2
        return QRect(dx, dy, dw, dh)

    def paintEvent(self, _event) -> None:
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        painter.fillRect(self.rect(), QColor("#080a0e"))
        painter.setPen(QPen(QColor("#1e2532"), 1))
        painter.drawRoundedRect(self.rect().adjusted(0, 0, -1, -1), 6, 6)

        if not self._pixmap or self._pixmap.isNull():
            painter.setPen(QColor("#5c6678"))
            painter.drawText(
                self.rect(),
                Qt.AlignmentFlag.AlignCenter,
                "Import an image or PDF page, then drag a selection rectangle around sensitive text.",
            )
            painter.end()
            return

        target = self._compute_target_rect()
        self._draw_rect = target
        painter.drawPixmap(target, self._pixmap)

        if self._drag_start and self._drag_current:
            sel = QRect(self._drag_start, self._drag_current).normalized().intersected(target)
            if sel.width() > 2 and sel.height() > 2:
                painter.fillRect(sel, QColor(59, 130, 246, 48))
                painter.setPen(QPen(QColor("#3b82f6"), 1.5, Qt.PenStyle.SolidLine))
                painter.drawRect(sel)

        painter.end()

    def mousePressEvent(self, event: QMouseEvent) -> None:
        if event.button() == Qt.MouseButton.LeftButton and self._pixmap:
            self._drag_start = event.position().toPoint()
            self._drag_current = self._drag_start
            self.update()

    def mouseMoveEvent(self, event: QMouseEvent) -> None:
        if self._drag_start is not None:
            self._drag_current = event.position().toPoint()
            self.update()

    def mouseReleaseEvent(self, event: QMouseEvent) -> None:
        if event.button() == Qt.MouseButton.LeftButton and self._drag_start and self._pixmap:
            self._drag_current = event.position().toPoint()
            target = self._draw_rect
            sel = QRect(self._drag_start, self._drag_current).normalized().intersected(target)
            self.update()
            if sel.width() >= 8 and sel.height() >= 8 and target.width() > 0 and target.height() > 0:
                sx = self._pixmap.width() / float(target.width())
                sy = self._pixmap.height() / float(target.height())
                ix = int((sel.x() - target.x()) * sx)
                iy = int((sel.y() - target.y()) * sy)
                iw = max(1, int(sel.width() * sx))
                ih = max(1, int(sel.height() * sy))
                self.regionSelected.emit(ix, iy, iw, ih)
