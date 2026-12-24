#!/usr/bin/env python3
"""
metadata_extractor.py — استخراج البيانات الوصفية (Metadata) من ملفات متعددة.

يدعم:
- الصور (JPEG/PNG/WebP...) عبر Pillow (الأبعاد + EXIF إن وُجد)
- ملفات DOCX / XLSX / PPTX عبر قراءة docProps/core.xml و app.xml من حزمة ZIP
- ملفات PDF عبر استخراج حقول /Author, /Creator, /Producer, /Title, /CreationDate

أمثلة:
    python metadata_extractor.py report.docx photo.jpg
    python metadata_extractor.py document.pdf --json
"""

import argparse
import json
import re
import sys
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path
from typing import Any, Dict

from PIL import Image, ExifTags

PDF_FIELD_RE = re.compile(
    rb"/(Author|Creator|Producer|Title|CreationDate|ModDate|Subject|Keywords)\s*\(([^)]*)\)"
)

CORE_NS = {
    "cp": "http://schemas.openxmlformats.org/package/2006/metadata/core-properties",
    "dc": "http://purl.org/dc/elements/1.1/",
    "dcterms": "http://purl.org/dc/terms/",
    "xsi": "http://www.w3.org/2001/XMLSchema-instance",
}


def detect_kind(path: Path) -> str:
    ext = path.suffix.lower()
    if ext == ".pdf":
        return "pdf"
    if ext in (".docx", ".xlsx", ".pptx"):
        return ext[1:]
    if ext in (".jpg", ".jpeg", ".png", ".webp", ".gif", ".tiff", ".bmp"):
        return "image"
    try:
        head = path.read_bytes()[:8]
        if head.startswith(b"%PDF-"):
            return "pdf"
        if head.startswith(b"PK\x03\x04"):
            return "ooxml"
    except OSError:
        pass
    return "unknown"


def extract_image_metadata(path: Path) -> Dict[str, Any]:
    with Image.open(path) as img:
        info: Dict[str, Any] = {
            "format": img.format,
            "size": list(img.size),
            "mode": img.mode,
        }
        exif = img.getexif()
        if exif:
            tags: Dict[str, str] = {}
            for tag_id, value in exif.items():
                tag = ExifTags.TAGS.get(tag_id, str(tag_id))
                if isinstance(value, bytes):
                    value = value.decode("utf-8", errors="replace")
                tags[str(tag)] = str(value)
            info["exif"] = tags
        return info


def _parse_core_xml(xml_bytes: bytes) -> Dict[str, str]:
    out: Dict[str, str] = {}
    try:
        root = ET.fromstring(xml_bytes)
    except ET.ParseError:
        return out
    for elem in root:
        key = elem.tag.split("}", 1)[-1]
        if elem.text and elem.text.strip():
            out[key] = elem.text.strip()
    return out


def extract_ooxml_metadata(path: Path) -> Dict[str, Any]:
    result: Dict[str, Any] = {}
    with zipfile.ZipFile(path, "r") as z:
        names = set(z.namelist())
        if "docProps/core.xml" in names:
            result["core"] = _parse_core_xml(z.read("docProps/core.xml"))
        if "docProps/app.xml" in names:
            result["app"] = _parse_core_xml(z.read("docProps/app.xml"))
        if "word/" in " ".join(names[:5]) or any(n.startswith("word/") for n in names):
            result["type"] = "docx"
        elif any(n.startswith("xl/") for n in names):
            result["type"] = "xlsx"
        elif any(n.startswith("ppt/") for n in names):
            result["type"] = "pptx"
    return result


def extract_pdf_metadata(path: Path) -> Dict[str, str]:
    data = path.read_bytes()
    fields: Dict[str, str] = {}
    for name, value in PDF_FIELD_RE.findall(data):
        key = name.decode("ascii", errors="ignore")
        val = value.decode("latin-1", errors="ignore")
        if key not in fields:
            fields[key] = val
    return fields


def extract_metadata(path: Path) -> Dict[str, Any]:
    if not path.is_file():
        raise FileNotFoundError(f"الملف غير موجود: {path}")

    kind = detect_kind(path)
    entry: Dict[str, Any] = {"file": str(path), "kind": kind}

    if kind == "image":
        entry["data"] = extract_image_metadata(path)
    elif kind in ("docx", "xlsx", "pptx"):
        entry["data"] = extract_ooxml_metadata(path)
    elif kind == "pdf":
        entry["data"] = extract_pdf_metadata(path)
    elif kind == "ooxml":
        entry["data"] = extract_ooxml_metadata(path)
    else:
        entry["data"] = {"note": "نوع غير مدعوم"}
    return entry


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="metadata_extractor.py",
        description="استخراج البيانات الوصفية من الصور و DOCX/XLSX/PPTX و PDF.",
    )
    parser.add_argument("files", nargs="+", type=Path, help="ملف أو أكثر")
    parser.add_argument("--json", action="store_true", help="إخراج JSON")
    args = parser.parse_args()

    reports = []
    for path in args.files:
        try:
            reports.append(extract_metadata(path))
        except Exception as exc:  # noqa: BLE001
            reports.append({"file": str(path), "error": f"{type(exc).__name__}: {exc}"})

    if args.json:
        print(json.dumps(reports, indent=2, ensure_ascii=False))
    else:
        for r in reports:
            print(f"[*] {r.get('file')} ({r.get('kind', '?')})")
            if "error" in r:
                print(f"    ⚠ {r['error']}")
                continue
            data = r.get("data", {})
            if isinstance(data, dict):
                for k, v in data.items():
                    if isinstance(v, dict):
                        print(f"    {k}:")
                        for kk, vv in v.items():
                            print(f"        {kk}: {vv}")
                    else:
                        print(f"    {k}: {v}")
            print()


if __name__ == "__main__":
    main()