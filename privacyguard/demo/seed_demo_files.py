"""Generates synthetic files on disk for live demonstrations without fabricating DB metrics."""

from __future__ import annotations

import csv
import io
from pathlib import Path
from typing import Dict

from privacyguard.app_core import PrivacyGuardCore
from privacyguard.bridge.demo_portal import (
    generate_synthetic_agent_screenshot_png,
    make_synthetic_aadhaar,
)


def generate_demo_sample_pack(core: PrivacyGuardCore, output_dir: Path) -> Dict[str, Path]:
    """Create synthetic TXT, CSV, PDF, DOCX, and PNG demo fixtures in `output_dir`."""
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    syn_aadhaar = make_synthetic_aadhaar("48291037462")
    created: Dict[str, Path] = {}

    # 1. Demo 1 & 2: Synthetic KYC TXT document
    txt_path = out / "demo1_synthetic_kyc_record.txt"
    txt_path.write_text(
        "SYNTHETIC CUSTOMER ONBOARDING RECORD (FOR DEMO ONLY)\n"
        "----------------------------------------------------\n"
        "Applicant Name: Rahul Sharma\n"
        f"Aadhaar Identifier: {syn_aadhaar}\n"
        "PAN Identifier: ABCDE1234F\n"
        "Email Address: rahul.sharma@example.com\n"
        "Mobile Number: +91 98765 43210\n"
        "UPI Handle: rahulsharma@okicici\n"
        "Portal Temp Password: DemoVault#9841!\n",
        encoding="utf-8",
    )
    created["kyc_txt"] = txt_path

    # 2. Demo 3: Synthetic Vendor Payout CSV
    csv_path = out / "demo3_synthetic_vendor_payouts.csv"
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(["Vendor_Contact", "PAN", "GSTIN", "Email", "UPI_ID", "Payout_INR"])
    writer.writerow(
        [
            "Priya Nair",
            "AAACN1234P",
            "27AAACN1234P1Z5",
            "priya.nair@example.org",
            "priyanair@oksbi",
            "45000",
        ]
    )
    writer.writerow(
        [
            "Arjun Mehta",
            "ABCPM5678K",
            "29ABCPM5678K1Z2",
            "arjun.mehta@example.com",
            "arjunm@ybl",
            "62500",
        ]
    )
    csv_path.write_text(buf.getvalue(), encoding="utf-8")
    created["vendor_csv"] = csv_path

    # 3. Demo 3: Synthetic PDF with embedded credentials & PII
    pdf_path = out / "demo3_synthetic_cloud_handover.pdf"
    import pymupdf as fitz

    doc = fitz.open()
    page = doc.new_page(width=595, height=842)
    pdf_lines = [
        "SYNTHETIC INFRASTRUCTURE & COMPLIANCE HANDOVER",
        "",
        "Account Owner: Rahul Sharma",
        "Contact Email: rahul@example.com",
        "Registered Phone: +91 98765 43210",
        "Tax PAN: ABCDE1234F",
        f"Synthetic Aadhaar: {syn_aadhaar}",
        "",
        "Staging API Key: sk-proj-SyntheticDemoSecretKey9876543210",
        "AWS Access Key: AKIAIOSFODNN7EXAMPLE",
        "",
        "(All identifiers above are synthetic test fixtures.)",
    ]
    y = 72
    for idx, line in enumerate(pdf_lines):
        size = 14 if idx == 0 else 11
        page.insert_text((54, y), line, fontsize=size)
        y += 22
    doc.save(str(pdf_path))
    doc.close()
    created["handover_pdf"] = pdf_path

    # 4. Synthetic DOCX Memo
    docx_path = out / "demo3_synthetic_audit_memo.docx"
    import docx

    wdoc = docx.Document()
    wdoc.add_heading("Synthetic Security Audit Memo", level=1)
    wdoc.add_paragraph(
        "My name is Rahul Sharma. Please verify account PAN ABCDE1234F and contact "
        "rahul@example.com or +91 98765 43210."
    )
    wdoc.add_paragraph("Service password = SynAuditPass!2026")
    wdoc.save(str(docx_path))
    created["memo_docx"] = docx_path

    # 5. Demo 5 & Teach Method 2: Synthetic Screenshot with Face + Sensitive IDs + Custom Stamp
    png_path = out / "demo5_synthetic_kyc_screenshot.png"
    png_bytes = generate_synthetic_agent_screenshot_png(
        core,
        synthetic_aadhaar=syn_aadhaar,
        synthetic_pan="ABCDE1234F",
        synthetic_email="rahul@example.com",
    )
    # Add a clear confidential stamp box at the bottom for Teach PrivacyGuard Method 2 region selection!
    import cv2

    bgr = core.engine.vision.decode_image(png_bytes)
    cv2.rectangle(bgr, (255, 390), (620, 424), (235, 242, 255), -1)
    cv2.rectangle(bgr, (255, 390), (620, 424), (55, 95, 180), 1)
    cv2.putText(
        bgr,
        "PROJECT CODE: PRJ-TITAN-9042",
        (268, 413),
        cv2.FONT_HERSHEY_SIMPLEX,
        0.62,
        (30, 58, 138),
        2,
        cv2.LINE_AA,
    )
    png_path.write_bytes(core.engine.vision.encode_image(bgr, fmt="PNG"))
    created["screenshot_png"] = png_path

    # 6. Demo 6: Teach PrivacyGuard Custom Project Identifier Document
    teach_path = out / "demo6_project_titan_roadmap.txt"
    teach_path.write_text(
        "INTERNAL ENGINEERING ARCHITECTURE BRIEF\n"
        "=======================================\n"
        "Initiative Codename: PRJ-TITAN-9042\n"
        "Status: Restricted Pre-Launch Prototype\n"
        "Summary: All benchmark notes tagged with PRJ-TITAN-9042 must remain strictly on-device\n"
        "and must never be shared with external cloud AI assistants.\n",
        encoding="utf-8",
    )
    created["teach_txt"] = teach_path

    return created
