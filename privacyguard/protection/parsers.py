"""Modular file-format parser and sanitized-copy generator (TXT, CSV, PDF, PNG, JPG/JPEG, DOCX)."""

from __future__ import annotations

import csv
import hashlib
import io
from pathlib import Path
from typing import Optional, Set, Tuple

from privacyguard.detection.engine import DetectionEngine
from privacyguard.models import RedactionStyle, ScanResult

SUPPORTED_TEXT_EXTS: Set[str] = {".txt"}
SUPPORTED_CSV_EXTS: Set[str] = {".csv"}
SUPPORTED_PDF_EXTS: Set[str] = {".pdf"}
SUPPORTED_IMAGE_EXTS: Set[str] = {".png", ".jpg", ".jpeg"}
SUPPORTED_DOCX_EXTS: Set[str] = {".docx"}

ALL_SUPPORTED_EXTENSIONS: Set[str] = (
    SUPPORTED_TEXT_EXTS
    | SUPPORTED_CSV_EXTS
    | SUPPORTED_PDF_EXTS
    | SUPPORTED_IMAGE_EXTS
    | SUPPORTED_DOCX_EXTS
)


def decode_text_bytes(raw: bytes) -> str:
    for enc in ("utf-8-sig", "utf-8", "utf-16", "cp1252", "latin-1"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", errors="replace")


class FileScannerService:
    """Scans supported document/image formats locally and builds sanitized file copies."""

    def __init__(self, engine: DetectionEngine, max_file_bytes: int = 25 * 1024 * 1024) -> None:
        self.engine = engine
        self.max_file_bytes = max_file_bytes

    @staticmethod
    def is_supported_extension(ext: str) -> bool:
        return ext.lower() in ALL_SUPPORTED_EXTENSIONS

    def scan_file(
        self,
        file_path: Path,
        *,
        workflow: str = "file_scan",
        enable_ner: bool = True,
    ) -> ScanResult:
        p = Path(file_path)
        if not p.exists() or not p.is_file():
            return ScanResult(
                source_type="file",
                source_ref=p.name,
                error="File does not exist or is not a regular file.",
            )
        size = p.stat().st_size
        if size > self.max_file_bytes:
            return ScanResult(
                source_type="file",
                source_ref=p.name,
                file_type=p.suffix.lower().lstrip("."),
                error=f"File size ({size:,} bytes) exceeds safe local scan limit ({self.max_file_bytes:,} bytes).",
            )
        raw_bytes = p.read_bytes()
        return self.scan_bytes(
            raw_bytes,
            filename=p.name,
            workflow=workflow,
            enable_ner=enable_ner,
        )

    def scan_bytes(
        self,
        raw_bytes: bytes,
        *,
        filename: str,
        workflow: str = "file_scan",
        enable_ner: bool = True,
    ) -> ScanResult:
        filename = Path(filename).name or "upload.bin"
        ext = Path(filename).suffix.lower()
        file_hash = hashlib.sha256(raw_bytes).hexdigest()

        if len(raw_bytes) > self.max_file_bytes:
            return ScanResult(
                source_type="file",
                source_ref=filename,
                file_type=ext.lstrip("."),
                file_hash_sha256=file_hash,
                error=f"Payload exceeds maximum scan size ({self.max_file_bytes:,} bytes).",
            )

        if ext not in ALL_SUPPORTED_EXTENSIONS:
            return ScanResult(
                source_type="file",
                source_ref=filename,
                file_type=ext.lstrip(".") or "unknown",
                file_hash_sha256=file_hash,
                error=(
                    f"Unsupported file format '{ext or 'no-extension'}'. "
                    f"Supported formats: TXT, CSV, PDF, PNG, JPG/JPEG, DOCX."
                ),
            )

        try:
            if ext in SUPPORTED_TEXT_EXTS:
                text = decode_text_bytes(raw_bytes)
                res = self.engine.scan_text(
                    text,
                    source_type="file",
                    source_ref=filename,
                    workflow=workflow,
                    enable_ner=enable_ner,
                )
                res.file_type = "txt"
                res.file_hash_sha256 = file_hash
                return res

            if ext in SUPPORTED_CSV_EXTS:
                text = decode_text_bytes(raw_bytes)
                res = self.engine.scan_text(
                    text,
                    source_type="file",
                    source_ref=filename,
                    workflow=workflow,
                    enable_ner=enable_ner,
                )
                res.file_type = "csv"
                res.file_hash_sha256 = file_hash
                return res

            if ext in SUPPORTED_IMAGE_EXTS:
                out_fmt = "JPEG" if ext in (".jpg", ".jpeg") else "PNG"
                res, _sanitized = self.engine.scan_image_bytes(
                    raw_bytes,
                    source_type="file",
                    source_ref=filename,
                    workflow=workflow,
                    enable_ner=enable_ner,
                    detect_faces=True,
                    output_format=out_fmt,
                )
                res.file_type = ext.lstrip(".")
                res.file_hash_sha256 = file_hash
                return res

            if ext in SUPPORTED_DOCX_EXTS:
                text = self._extract_docx_text(raw_bytes)
                res = self.engine.scan_text(
                    text,
                    source_type="file",
                    source_ref=filename,
                    workflow=workflow,
                    enable_ner=enable_ner,
                )
                res.file_type = "docx"
                res.file_hash_sha256 = file_hash
                return res

            if ext in SUPPORTED_PDF_EXTS:
                res = self._scan_pdf_bytes(raw_bytes, filename=filename, workflow=workflow, enable_ner=enable_ner)
                res.file_hash_sha256 = file_hash
                return res

        except Exception as exc:
            return ScanResult(
                source_type="file",
                source_ref=filename,
                file_type=ext.lstrip("."),
                file_hash_sha256=file_hash,
                error=f"Failed to parse {filename}: {exc}",
            )

        return ScanResult(
            source_type="file",
            source_ref=filename,
            file_hash_sha256=file_hash,
            error="Unhandled file format.",
        )

    def create_sanitized_bytes(
        self,
        raw_bytes: bytes,
        *,
        filename: str,
        workflow: str = "sanitized_export",
        redaction_style: RedactionStyle = RedactionStyle.PLACEHOLDER,
        mask_mode: str = "blur",
    ) -> Tuple[ScanResult, bytes, str]:
        """Inspect raw file bytes and return (ScanResult, sanitized_file_bytes, sanitized_filename)."""
        safe_base = Path(filename).name or "upload.bin"
        p = Path(safe_base)
        filename = safe_base
        ext = p.suffix.lower()
        sanitized_name = f"{p.stem}_sanitized{p.suffix}"

        if ext not in ALL_SUPPORTED_EXTENSIONS:
            raise ValueError(f"Unsupported format '{ext}' cannot be sanitized automatically.")

        if ext in SUPPORTED_TEXT_EXTS:
            text = decode_text_bytes(raw_bytes)
            res = self.engine.scan_text(
                text,
                source_type="file",
                source_ref=filename,
                workflow=workflow,
                redaction_style=redaction_style,
            )
            res.file_type = "txt"
            out_bytes = (res.sanitized_text or "").encode("utf-8")
            return res, out_bytes, sanitized_name

        if ext in SUPPORTED_CSV_EXTS:
            text = decode_text_bytes(raw_bytes)
            full_res = self.engine.scan_text(
                text,
                source_type="file",
                source_ref=filename,
                workflow=workflow,
                redaction_style=redaction_style,
            )
            full_res.file_type = "csv"
            # Sanitize cell-by-cell so CSV quoting/delimiters stay structurally valid
            reader = csv.reader(io.StringIO(text))
            out_buf = io.StringIO()
            writer = csv.writer(out_buf, lineterminator="\n")
            for row in reader:
                clean_row = []
                for cell in row:
                    cell_scan = self.engine.scan_text(
                        cell,
                        source_type="file",
                        source_ref=filename,
                        workflow=workflow,
                        redaction_style=redaction_style,
                        record_rule_hits=False,
                    )
                    clean_row.append(cell_scan.sanitized_text if cell_scan.sanitized_text is not None else cell)
                writer.writerow(clean_row)
            return full_res, out_buf.getvalue().encode("utf-8"), sanitized_name

        if ext in SUPPORTED_IMAGE_EXTS:
            out_fmt = "JPEG" if ext in (".jpg", ".jpeg") else "PNG"
            res, clean_img = self.engine.scan_image_bytes(
                raw_bytes,
                source_type="file",
                source_ref=filename,
                workflow=workflow,
                detect_faces=True,
                mask_mode=mask_mode,
                output_format=out_fmt,
            )
            res.file_type = ext.lstrip(".")
            return res, clean_img, sanitized_name

        if ext in SUPPORTED_DOCX_EXTS:
            res, clean_docx = self._sanitize_docx_bytes(
                raw_bytes, filename=filename, workflow=workflow, redaction_style=redaction_style
            )
            return res, clean_docx, sanitized_name

        if ext in SUPPORTED_PDF_EXTS:
            res, clean_pdf = self._sanitize_pdf_bytes(
                raw_bytes,
                filename=filename,
                workflow=workflow,
                redaction_style=redaction_style,
                mask_mode=mask_mode,
            )
            return res, clean_pdf, sanitized_name

        raise ValueError(f"Unsupported file extension: {ext}")

    @staticmethod
    def _extract_docx_text(raw_bytes: bytes) -> str:
        import docx

        doc = docx.Document(io.BytesIO(raw_bytes))
        chunks = [para.text for para in doc.paragraphs if para.text]
        for table in doc.tables:
            for row in table.rows:
                row_txt = " | ".join(cell.text.strip() for cell in row.cells if cell.text.strip())
                if row_txt:
                    chunks.append(row_txt)
        return "\n".join(chunks)

    def _sanitize_docx_bytes(
        self,
        raw_bytes: bytes,
        *,
        filename: str,
        workflow: str,
        redaction_style: RedactionStyle,
    ) -> Tuple[ScanResult, bytes]:
        import docx

        full_text = self._extract_docx_text(raw_bytes)
        full_res = self.engine.scan_text(
            full_text,
            source_type="file",
            source_ref=filename,
            workflow=workflow,
            redaction_style=redaction_style,
        )
        full_res.file_type = "docx"

        doc = docx.Document(io.BytesIO(raw_bytes))
        for para in doc.paragraphs:
            if para.text:
                p_res = self.engine.scan_text(
                    para.text,
                    source_type="file",
                    source_ref=filename,
                    workflow=workflow,
                    redaction_style=redaction_style,
                    record_rule_hits=False,
                )
                if p_res.has_sensitive_data and p_res.sanitized_text is not None:
                    para.text = p_res.sanitized_text

        for table in doc.tables:
            for row in table.rows:
                for cell in row.cells:
                    for para in cell.paragraphs:
                        if para.text:
                            c_res = self.engine.scan_text(
                                para.text,
                                source_type="file",
                                source_ref=filename,
                                workflow=workflow,
                                redaction_style=redaction_style,
                                record_rule_hits=False,
                            )
                            if c_res.has_sensitive_data and c_res.sanitized_text is not None:
                                para.text = c_res.sanitized_text

        out = io.BytesIO()
        doc.save(out)
        return full_res, out.getvalue()

    def _scan_pdf_bytes(
        self, raw_bytes: bytes, *, filename: str, workflow: str, enable_ner: bool
    ) -> ScanResult:
        import pymupdf as fitz

        doc = fitz.open(stream=raw_bytes, filetype="pdf")
        try:
            page_texts = []
            # Also inspect PDF document metadata fields (Author, Title, Subject, Keywords)
            if doc.metadata:
                meta_vals = [
                    str(v).strip()
                    for k, v in doc.metadata.items()
                    if k in ("title", "author", "subject", "keywords", "creator") and v and str(v).strip()
                ]
                if meta_vals:
                    page_texts.append("\n".join(meta_vals))

            ocr_used = False
            total_faces = 0
            all_regions = []
            seen_xrefs = set()

            for page_idx in range(min(len(doc), 50)):
                page = doc[page_idx]
                txt = page.get_text("text").strip()
                if txt:
                    page_texts.append(txt)

                page_images = page.get_images(full=True)
                if page_images and self.engine.vision.ocr_available:
                    # Inspect embedded raster images even on hybrid pages that also contain text!
                    for img_info in page_images:
                        xref = img_info[0]
                        if xref in seen_xrefs:
                            continue
                        seen_xrefs.add(xref)
                        try:
                            img_bytes = doc.extract_image(xref)["image"]
                        except Exception:
                            continue
                        img_res, _ = self.engine.scan_image_bytes(
                            img_bytes,
                            source_type="file",
                            source_ref=f"{filename}#img{xref}",
                            workflow=workflow,
                            enable_ner=enable_ner,
                            record_rule_hits=False,
                        )
                        ocr_used = True
                        total_faces += img_res.faces_detected
                        all_regions.extend(img_res.image_regions)
                        bgr = self.engine.vision.decode_image(img_bytes)
                        raw_ocr, _ = self.engine.vision.extract_ocr_lines(bgr)
                        if raw_ocr:
                            page_texts.append(raw_ocr)
                elif not txt and self.engine.vision.ocr_available:
                    # Vector/drawing-only page without text or XObject image: rasterize page
                    pix = page.get_pixmap(dpi=150)
                    img_bytes = pix.tobytes("png")
                    img_res, _ = self.engine.scan_image_bytes(
                        img_bytes,
                        source_type="file",
                        source_ref=f"{filename}#page{page_idx + 1}",
                        workflow=workflow,
                        enable_ner=enable_ner,
                        record_rule_hits=False,
                    )
                    ocr_used = True
                    total_faces += img_res.faces_detected
                    all_regions.extend(img_res.image_regions)
                    bgr = self.engine.vision.decode_image(img_bytes)
                    raw_ocr, _ = self.engine.vision.extract_ocr_lines(bgr)
                    if raw_ocr:
                        page_texts.append(raw_ocr)

            combined_text = "\n\n".join(page_texts)
            res = self.engine.scan_text(
                combined_text,
                source_type="file",
                source_ref=filename,
                workflow=workflow,
                enable_ner=enable_ner,
            )
            res.file_type = "pdf"
            res.ocr_used = ocr_used
            res.faces_detected = total_faces
            res.image_regions = all_regions
            if total_faces > 0 or all_regions:
                res.risk = self.engine.risk_engine.evaluate(
                    res.matches, all_regions, faces_detected=total_faces, workflow=workflow
                )
            return res
        finally:
            doc.close()

    def _sanitize_pdf_bytes(
        self,
        raw_bytes: bytes,
        *,
        filename: str,
        workflow: str,
        redaction_style: RedactionStyle,
        mask_mode: str,
    ) -> Tuple[ScanResult, bytes]:
        import pymupdf as fitz

        scan_res = self._scan_pdf_bytes(raw_bytes, filename=filename, workflow=workflow, enable_ner=True)
        doc = fitz.open(stream=raw_bytes, filetype="pdf")
        try:
            # 1. Strip PDF Info dictionary metadata and XMP XML packet so secrets never leak via metadata
            doc.set_metadata({})
            try:
                doc.del_xml_metadata()
            except Exception:
                pass

            unique_targets = sorted(
                {m.raw_value for m in scan_res.matches if m.raw_value and len(m.raw_value.strip()) >= 2},
                key=len,
                reverse=True,
            )
            label_map = {}
            for m in scan_res.matches:
                if m.raw_value and m.raw_value not in label_map:
                    if redaction_style == RedactionStyle.FULL_MASK:
                        label_map[m.raw_value] = "********"
                    else:
                        cat = m.category.replace("CUSTOM:", "")
                        label_map[m.raw_value] = f"[{cat}_REDACTED]"

            sanitized_xrefs = set()
            for page in doc:
                txt = page.get_text("text").strip()
                page_images = page.get_images(full=True)

                # 2. Sanitize embedded raster images on BOTH image-only AND hybrid text+image pages!
                if page_images and self.engine.vision.ocr_available:
                    for img_info in page_images:
                        xref = img_info[0]
                        if xref in sanitized_xrefs:
                            continue
                        sanitized_xrefs.add(xref)
                        try:
                            img_bytes = doc.extract_image(xref)["image"]
                        except Exception:
                            continue
                        img_res, clean_png = self.engine.scan_image_bytes(
                            img_bytes,
                            source_type="file",
                            source_ref=f"{filename}#img{xref}",
                            workflow=workflow,
                            mask_mode=mask_mode,
                            output_format="PNG",
                            record_rule_hits=False,
                        )
                        if img_res.has_sensitive_data:
                            page.replace_image(xref, stream=clean_png)

                # 3. Truly redact embedded PDF text streams (preserving already-sanitized images)
                if txt:
                    redacted_on_page = False
                    for target in unique_targets:
                        rects = page.search_for(target)
                        for rect in rects:
                            page.add_redact_annot(
                                rect,
                                text=label_map.get(target, "[REDACTED]"),
                                fontsize=8,
                                fill=(0.12, 0.14, 0.18),
                                text_color=(0.92, 0.95, 1.0),
                            )
                            redacted_on_page = True
                    if redacted_on_page:
                        page.apply_redactions(images=fitz.PDF_REDACT_IMAGE_NONE)
                elif not page_images and self.engine.vision.ocr_available:
                    pix = page.get_pixmap(dpi=150)
                    img_bytes = pix.tobytes("png")
                    _ires, clean_png = self.engine.scan_image_bytes(
                        img_bytes,
                        source_type="file",
                        source_ref=filename,
                        workflow=workflow,
                        mask_mode=mask_mode,
                        output_format="PNG",
                        record_rule_hits=False,
                    )
                    rect = page.rect
                    page.clean_contents()
                    page.add_redact_annot(rect, fill=(1, 1, 1))
                    page.apply_redactions()
                    page.insert_image(rect, stream=clean_png)

            clean_bytes = doc.tobytes(garbage=4, deflate=True)
            return scan_res, clean_bytes
        finally:
            doc.close()
