"""Local Computer Vision engine: Offline OCR (RapidOCR ONNX), Face Detection (OpenCV), and Image Masking."""

from __future__ import annotations

import io
import os
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional, Tuple

os.environ.setdefault("OPENCV_LOG_LEVEL", "ERROR")

import cv2
import numpy as np
from PIL import Image

from privacyguard.models import BoundingBox


@dataclass
class OCRLine:
    """Single text line extracted locally from an image with pixel coordinates."""

    text: str
    confidence: float
    x: int
    y: int
    width: int
    height: int
    char_start: int = 0
    char_end: int = 0


def _iou(a: BoundingBox, b: BoundingBox) -> float:
    x1 = max(a.x, b.x)
    y1 = max(a.y, b.y)
    x2 = min(a.x + a.width, b.x + b.width)
    y2 = min(a.y + a.height, b.y + b.height)
    inter = max(0, x2 - x1) * max(0, y2 - y1)
    if inter <= 0:
        return 0.0
    union = (a.width * a.height) + (b.width * b.height) - inter
    return inter / union if union > 0 else 0.0


def _deduplicate_boxes(boxes: List[BoundingBox], iou_threshold: float = 0.35) -> List[BoundingBox]:
    if not boxes:
        return []
    ordered = sorted(boxes, key=lambda b: (b.width * b.height, b.confidence), reverse=True)
    kept: List[BoundingBox] = []
    for cand in ordered:
        if all(_iou(cand, ex) < iou_threshold for ex in kept):
            kept.append(cand)
    return kept


class LocalVisionEngine:
    """Provides local OCR, face detection, region feature extraction, and image blurring/masking."""

    def __init__(self) -> None:
        self._ocr = None
        self._ocr_error: Optional[str] = None
        self._yunet = None
        self._face_lock = threading.Lock()
        self._face_error: Optional[str] = None
        self._init_ocr()
        self._init_face_detector()

    def _init_ocr(self) -> None:
        try:
            from rapidocr_onnxruntime import RapidOCR

            self._ocr = RapidOCR()
            self._ocr_error = None
        except Exception as exc:
            self._ocr = None
            self._ocr_error = str(exc)

    def _init_face_detector(self) -> None:
        model_path = (
            Path(__file__).resolve().parent.parent
            / "models_local"
            / "face_detection_yunet_2023mar.onnx"
        )
        if not model_path.exists():
            self._yunet = None
            self._face_error = f"Local YuNet model missing at {model_path}"
            return
        try:
            self._yunet = cv2.FaceDetectorYN.create(
                str(model_path),
                "",
                (320, 320),
                score_threshold=0.60,
                nms_threshold=0.35,
                top_k=500,
            )
            self._face_error = None
        except Exception as exc:
            self._yunet = None
            self._face_error = str(exc)

    @property
    def ocr_available(self) -> bool:
        return self._ocr is not None

    @property
    def ocr_status_detail(self) -> str:
        if self._ocr is not None:
            return "Ready (RapidOCR ONNX local CPU engine)"
        return f"Unavailable ({self._ocr_error or 'not initialized'})"

    @property
    def face_detection_available(self) -> bool:
        return self._yunet is not None

    @property
    def face_status_detail(self) -> str:
        if self._yunet is not None:
            return "Ready (OpenCV YuNet ONNX local neural face detector)"
        return f"Unavailable ({self._face_error or 'not initialized'})"

    @staticmethod
    def decode_image(image_bytes: bytes) -> np.ndarray:
        """Decode image bytes into an OpenCV BGR ndarray safely."""
        pil_img = Image.open(io.BytesIO(image_bytes)).convert("RGB")
        rgb = np.array(pil_img, dtype=np.uint8)
        return cv2.cvtColor(rgb, cv2.COLOR_RGB2BGR)

    @staticmethod
    def encode_image(bgr: np.ndarray, fmt: str = "PNG") -> bytes:
        rgb = cv2.cvtColor(bgr, cv2.COLOR_BGR2RGB)
        pil_img = Image.fromarray(rgb)
        buf = io.BytesIO()
        save_fmt = "JPEG" if fmt.upper() in ("JPG", "JPEG") else "PNG"
        pil_img.save(buf, format=save_fmt)
        return buf.getvalue()

    def extract_ocr_lines(self, bgr: np.ndarray) -> Tuple[str, List[OCRLine]]:
        """Run local OCR on a BGR image and return joined full text + positioned lines."""
        if self._ocr is None:
            return "", []
        result, _elapsed = self._ocr(bgr)
        if not result:
            return "", []

        lines: List[OCRLine] = []
        h_img, w_img = bgr.shape[:2]
        cursor = 0
        text_parts: List[str] = []

        for item in result:
            box_pts, text, score = item[0], str(item[1]).strip(), float(item[2])
            if not text:
                continue
            xs = [float(pt[0]) for pt in box_pts]
            ys = [float(pt[1]) for pt in box_pts]
            x1 = max(0, int(min(xs)))
            y1 = max(0, int(min(ys)))
            x2 = min(w_img, int(max(xs)))
            y2 = min(h_img, int(max(ys)))
            if x2 <= x1 or y2 <= y1:
                continue

            start = cursor
            end = start + len(text)
            lines.append(
                OCRLine(
                    text=text,
                    confidence=score,
                    x=x1,
                    y=y1,
                    width=x2 - x1,
                    height=y2 - y1,
                    char_start=start,
                    char_end=end,
                )
            )
            text_parts.append(text)
            cursor = end + 1  # +1 for newline joiner

        return "\n".join(text_parts), lines

    def extract_text_from_region(
        self, image_bytes: bytes, x: int, y: int, width: int, height: int
    ) -> str:
        """Extract OCR text from a user-marked rectangle (Teach PrivacyGuard Method 2)."""
        bgr = self.decode_image(image_bytes)
        h_img, w_img = bgr.shape[:2]
        x1 = max(0, min(w_img - 1, int(x)))
        y1 = max(0, min(h_img - 1, int(y)))
        x2 = max(x1 + 1, min(w_img, int(x + width)))
        y2 = max(y1 + 1, min(h_img, int(y + height)))
        crop = bgr[y1:y2, x1:x2]
        # Upscale small crops + add white border padding for reliable OCR on tight selections
        if crop.shape[0] < 80 or crop.shape[1] < 200:
            crop = cv2.resize(crop, None, fx=2.0, fy=2.0, interpolation=cv2.INTER_CUBIC)
        padded = cv2.copyMakeBorder(crop, 16, 16, 16, 16, cv2.BORDER_CONSTANT, value=(255, 255, 255))
        full_text, _ = self.extract_ocr_lines(padded)
        return full_text.strip()

    def detect_faces(self, bgr: np.ndarray) -> List[BoundingBox]:
        """Detect human faces locally using OpenCV YuNet ONNX neural detector."""
        if self._yunet is None:
            return []
        h_img, w_img = bgr.shape[:2]
        if h_img < 16 or w_img < 16:
            return []

        # Resize very large images for fast YuNet inference while mapping coordinates back accurately
        max_dim = 1280
        scale = 1.0
        infer_img = bgr
        if max(h_img, w_img) > max_dim:
            scale = max_dim / float(max(h_img, w_img))
            infer_img = cv2.resize(
                bgr,
                (max(16, int(w_img * scale)), max(16, int(h_img * scale))),
                interpolation=cv2.INTER_AREA,
            )

        ih, iw = infer_img.shape[:2]
        raw_boxes: List[BoundingBox] = []
        with self._face_lock:
            self._yunet.setInputSize((iw, ih))
            _retval, faces = self._yunet.detect(infer_img)

        if faces is not None:
            inv_scale = 1.0 / scale
            for row in faces:
                fx = float(row[0]) * inv_scale
                fy = float(row[1]) * inv_scale
                fw = float(row[2]) * inv_scale
                fh = float(row[3]) * inv_scale
                conf = float(row[14]) if len(row) > 14 else 0.85
                pad_x = int(fw * 0.08)
                pad_y = int(fh * 0.10)
                bx = max(0, int(fx) - pad_x)
                by = max(0, int(fy) - pad_y)
                bw = min(w_img - bx, int(fw) + 2 * pad_x)
                bh = min(h_img - by, int(fh) + 2 * pad_y)
                if bw > 8 and bh > 8:
                    raw_boxes.append(
                        BoundingBox(
                            x=bx,
                            y=by,
                            width=bw,
                            height=bh,
                            region_type="FACE",
                            category="FACE",
                            confidence=conf,
                        )
                    )
        return _deduplicate_boxes(raw_boxes, iou_threshold=0.35)

    @staticmethod
    def map_span_to_boxes(
        span_start: int,
        span_end: int,
        category: str,
        confidence: float,
        lines: List[OCRLine],
        img_w: int,
        img_h: int,
    ) -> List[BoundingBox]:
        """Map a detected character span in OCR full-text back to tight image BoundingBoxes."""
        boxes: List[BoundingBox] = []
        for line in lines:
            if span_end <= line.char_start or span_start >= line.char_end:
                continue
            line_len = max(1, line.char_end - line.char_start)
            rel_start = max(0, span_start - line.char_start)
            rel_end = min(line_len, span_end - line.char_start)

            frac_start = max(0.0, (rel_start / line_len) - 0.03)
            frac_end = min(1.0, (rel_end / line_len) + 0.03)

            sub_x1 = max(0, int(line.x + line.width * frac_start) - 4)
            sub_x2 = min(img_w, int(line.x + line.width * frac_end) + 4)
            sub_y1 = max(0, line.y - 4)
            sub_y2 = min(img_h, line.y + line.height + 4)

            if sub_x2 > sub_x1 and sub_y2 > sub_y1:
                boxes.append(
                    BoundingBox(
                        x=sub_x1,
                        y=sub_y1,
                        width=sub_x2 - sub_x1,
                        height=sub_y2 - sub_y1,
                        region_type="TEXT",
                        category=category,
                        confidence=confidence,
                    )
                )
        return boxes

    def sanitize_image_bytes(
        self,
        image_bytes: bytes,
        regions: List[BoundingBox],
        mode: str = "blur",
        output_format: str = "PNG",
    ) -> bytes:
        """Blur (irreversible mosaic + Gaussian blur) or solid-mask sensitive image regions."""
        bgr = self.decode_image(image_bytes)
        if not regions:
            return self.encode_image(bgr, fmt=output_format)

        out = bgr.copy()
        h_img, w_img = out.shape[:2]

        for reg in regions:
            x1 = max(0, min(w_img - 1, reg.x))
            y1 = max(0, min(h_img - 1, reg.y))
            x2 = max(x1 + 1, min(w_img, reg.x + reg.width))
            y2 = max(y1 + 1, min(h_img, reg.y + reg.height))

            if mode == "mask":
                cv2.rectangle(out, (x1, y1), (x2, y2), (28, 24, 20), thickness=-1)
                cv2.rectangle(out, (x1, y1), (x2, y2), (180, 110, 50), thickness=1)
            else:
                roi = out[y1:y2, x1:x2]
                rh, rw = roi.shape[:2]
                # Step 1: Pixelate (destroy high-frequency character glyphs against deblurring)
                block = max(6, min(rh, rw) // 5)
                small_w = max(1, rw // block)
                small_h = max(1, rh // block)
                mosaic = cv2.resize(roi, (small_w, small_h), interpolation=cv2.INTER_AREA)
                mosaic = cv2.resize(mosaic, (rw, rh), interpolation=cv2.INTER_NEAREST)
                # Step 2: Smooth with strong odd-kernel Gaussian blur
                kx = max(15, (rw // 3) | 1)
                ky = max(15, (rh // 3) | 1)
                blurred = cv2.GaussianBlur(mosaic, (kx, ky), 0)
                out[y1:y2, x1:x2] = blurred

        return self.encode_image(out, fmt=output_format)
