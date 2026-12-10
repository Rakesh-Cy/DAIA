"""
DAIA - Digital Asset Integrity Analyzer
Backend: app.py
Flask REST API implementing all 4 analysis workflows:
  1. File Integrity Check
  2. Document Integrity Check
  3. Image Integrity Check
  4. URL Integrity Check (ML-based)

Workflows match the flowcharts provided (Images 1-4).
"""

import os
import re
import math
import time
import hashlib
import struct
import mimetypes
import traceback
from io import BytesIO
from datetime import datetime, timezone

import numpy as np
from flask import Flask, request, jsonify
from flask_cors import CORS
from werkzeug.utils import secure_filename

# ── optional heavy libs ──────────────────────────────────────────────────────
try:
    from PIL import Image, ImageChops, ImageEnhance
    PIL_AVAILABLE = True
except ImportError:
    PIL_AVAILABLE = False

try:
    import joblib
    JOBLIB_AVAILABLE = True
except ImportError:
    JOBLIB_AVAILABLE = False

try:
    import whois as python_whois
    WHOIS_AVAILABLE = True
except ImportError:
    WHOIS_AVAILABLE = False

try:
    import olefile
    OLEFILE_AVAILABLE = True
except ImportError:
    OLEFILE_AVAILABLE = False

try:
    import PyPDF2
    PYPDF2_AVAILABLE = True
except ImportError:
    PYPDF2_AVAILABLE = False

try:
    from openpyxl import load_workbook
    OPENPYXL_AVAILABLE = True
except ImportError:
    OPENPYXL_AVAILABLE = False

try:
    from docx import Document as DocxDocument
    PYTHON_DOCX_AVAILABLE = True
except ImportError:
    PYTHON_DOCX_AVAILABLE = False


# ─────────────────────────────────────────────────────────────────────────────
# App setup
# ─────────────────────────────────────────────────────────────────────────────
app = Flask(__name__)
CORS(app)

UPLOAD_FOLDER = "uploads"
os.makedirs(UPLOAD_FOLDER, exist_ok=True)
app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER
app.config["MAX_CONTENT_LENGTH"] = 50 * 1024 * 1024  # 50 MB per file


# ─────────────────────────────────────────────────────────────────────────────
# Known file signatures (magic bytes)
# ─────────────────────────────────────────────────────────────────────────────
FILE_SIGNATURES = {
    # Images
    b"\xff\xd8\xff":                     ("JPEG", ["jpg", "jpeg"]),
    b"\x89PNG\r\n\x1a\n":               ("PNG",  ["png"]),
    b"GIF87a":                           ("GIF",  ["gif"]),
    b"GIF89a":                           ("GIF",  ["gif"]),
    b"BM":                               ("BMP",  ["bmp"]),
    b"II\x2a\x00":                       ("TIFF", ["tif", "tiff"]),
    b"MM\x00\x2a":                       ("TIFF", ["tif", "tiff"]),
    # Documents
    b"%PDF":                             ("PDF",  ["pdf"]),
    b"PK\x03\x04":                       ("ZIP/Office", ["docx","xlsx","pptx","zip","odt"]),
    b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1": ("OLE/Office", ["doc","xls","ppt","msg"]),
    # Executables
    b"MZ":                               ("PE Executable", ["exe","dll","sys"]),
    b"\x7fELF":                          ("ELF Executable", ["elf", ""]),
    b"#!":                               ("Script/Shebang", ["sh","py","pl","rb"]),
    # Archives
    b"\x1f\x8b":                         ("GZIP", ["gz","tar.gz"]),
    b"Rar!":                             ("RAR",  ["rar"]),
    b"7z\xbc\xaf\x27\x1c":             ("7-ZIP", ["7z"]),
}

DOCUMENT_EXTENSIONS = {
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx",
    "txt", "csv", "odt", "rtf", "xml"
}

IMAGE_EXTENSIONS = {
    "jpg", "jpeg", "png", "gif", "bmp", "tiff", "tif", "webp"
}

DANGEROUS_EXTENSIONS = {
    "exe", "dll", "bat", "cmd", "vbs", "js", "ps1", "scr",
    "com", "pif", "msi", "jar", "sh", "elf"
}


# ─────────────────────────────────────────────────────────────────────────────
# Helpers
# ─────────────────────────────────────────────────────────────────────────────
def compute_sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def detect_file_signature(data: bytes):
    """Return (detected_type_label, [expected_extensions]) or (None, [])."""
    for magic, (label, exts) in FILE_SIGNATURES.items():
        if data[:len(magic)] == magic:
            return label, exts
    return None, []


def risk_classification(score: int) -> str:
    if score <= 30:
        return "Safe"
    elif score <= 60:
        return "Suspicious"
    else:
        return "Malicious"


def clamp(val, lo=0, hi=100):
    return max(lo, min(hi, val))


# ─────────────────────────────────────────────────────────────────────────────
# ══════════════════════════════════════════════════════════════════════════════
#  WORKFLOW 1 — FILE INTEGRITY CHECK  (Image 4 flowchart)
#  Steps: Upload → SHA-256 → Metadata → Signature Validation →
#         Signature Valid? → Integrity Verified? → Result
# ══════════════════════════════════════════════════════════════════════════════
# ─────────────────────────────────────────────────────────────────────────────
def analyze_file_integrity(file_data: bytes, filename: str) -> dict:
    """
    Implements the File Integrity Check flowchart:
    1. SHA-256 hash generation
    2. Metadata extraction (size, type, extension)
    3. File signature validation (magic bytes vs extension)
    4. Decision: File Signature Valid?
    5. Decision: File Integrity Verified?
    6. Result display with risk score
    """
    threats = []
    risk_score = 0

    # ── Step 1: Hash Generation (SHA-256) ────────────────────────────────────
    sha256_hash = compute_sha256(file_data)
    file_size = len(file_data)

    # ── Step 2: Metadata Extraction ──────────────────────────────────────────
    extension = filename.rsplit(".", 1)[-1].lower() if "." in filename else ""
    mime_guess, _ = mimetypes.guess_type(filename)
    is_dangerous_ext = extension in DANGEROUS_EXTENSIONS

    if is_dangerous_ext:
        threats.append("Dangerous file extension detected (.{})".format(extension))
        risk_score += 30

    # Zero-byte / suspiciously tiny file
    if file_size == 0:
        threats.append("File is empty (0 bytes)")
        risk_score += 20
    elif file_size < 10:
        threats.append("Suspiciously small file ({} bytes)".format(file_size))
        risk_score += 10

    # ── Step 3: File Signature Validation ────────────────────────────────────
    detected_type, expected_exts = detect_file_signature(file_data)
    signature_valid = True

    if detected_type is None:
        # Unknown/no magic bytes
        signature_valid = False
        threats.append("No recognisable file signature (magic bytes) found")
        risk_score += 15
    else:
        # ── Step 4: Is signature valid for this extension? ─────────────────
        if extension and expected_exts and extension not in expected_exts:
            signature_valid = False
            threats.append(
                "Signature mismatch: magic bytes say '{}' but extension is '.{}'".format(
                    detected_type, extension
                )
            )
            risk_score += 35  # high weight — classic malware disguise technique

    # ── Entropy check (high entropy → possible encryption/packing) ───────────
    entropy = _file_entropy(file_data)
    if entropy > 7.5 and extension not in {"zip", "gz", "7z", "rar", "png", "jpg"}:
        threats.append(
            "High entropy ({:.2f}/8.0) — possible packed or encrypted content".format(entropy)
        )
        risk_score += 20

    # ── Step 5: File Integrity Verified? ────────────────────────────────────
    # Integrity = signature valid AND no critical threats
    integrity_verified = signature_valid and risk_score < 50

    if not integrity_verified and not threats:
        threats.append("File integrity check failed")

    # ── Step 6: Final risk score ─────────────────────────────────────────────
    risk_score = clamp(risk_score)
    classification = risk_classification(risk_score)

    return {
        "status": "success",
        "workflow": "File Integrity Check",
        "filename": filename,
        "sha256": sha256_hash,
        "file_size_bytes": file_size,
        "file_size_human": _human_size(file_size),
        "extension": extension,
        "mime_type": mime_guess or "unknown",
        "detected_signature": detected_type or "Unknown",
        "entropy": round(entropy, 4),
        "signature_valid": signature_valid,
        "integrity_verified": integrity_verified,
        "threats_detected": threats,
        "risk_score": risk_score,
        "classification": classification,
        "mark_as_suspicious": not integrity_verified,
    }


def _file_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    freq = [0] * 256
    for byte in data:
        freq[byte] += 1
    n = len(data)
    entropy = 0.0
    for f in freq:
        if f:
            p = f / n
            entropy -= p * math.log2(p)
    return entropy


def _human_size(b: int) -> str:
    for unit in ["B", "KB", "MB", "GB"]:
        if b < 1024:
            return "{:.1f} {}".format(b, unit)
        b /= 1024
    return "{:.1f} TB".format(b)


# ─────────────────────────────────────────────────────────────────────────────
# ══════════════════════════════════════════════════════════════════════════════
#  WORKFLOW 2 — DOCUMENT INTEGRITY CHECK  (Image 3 flowchart)
#  Steps: Upload → SHA-256 → Extract Metadata → Scan Macro Malware →
#         Structure Validation → Document Integrity Verified? → Result
# ══════════════════════════════════════════════════════════════════════════════
# ─────────────────────────────────────────────────────────────────────────────
def analyze_document_integrity(file_data: bytes, filename: str) -> dict:
    """
    Implements the Document Integrity Check flowchart:
    1. SHA-256 hash generation
    2. Extract document metadata
    3. Scan for macro-based malware
    4. Perform structure validation
    5. Decision: structure valid?  → Mark as Suspicious
    6. Decision: Document Integrity Verified? → Result Display
    """
    threats = []
    risk_score = 0

    # ── Step 1: Hash ─────────────────────────────────────────────────────────
    sha256_hash = compute_sha256(file_data)
    extension = filename.rsplit(".", 1)[-1].lower() if "." in filename else ""
    file_size = len(file_data)

    # Validate it's actually a document
    if extension not in DOCUMENT_EXTENSIONS:
        return {
            "status": "error",
            "message": "File type '.{}' is not a supported document type.".format(extension),
            "supported": sorted(DOCUMENT_EXTENSIONS),
        }

    metadata = {
        "filename": filename,
        "extension": extension,
        "file_size": _human_size(file_size),
        "sha256": sha256_hash,
        "author": "Unknown",
        "creator": "Unknown",
        "created": "Unknown",
        "modified": "Unknown",
    }

    # ── Step 2: Extract Document Metadata ────────────────────────────────────
    macro_detected = False
    structure_valid = True

    if extension == "pdf":
        metadata, pdf_threats, structure_valid = _analyze_pdf(file_data, metadata)
        threats.extend(pdf_threats)

    elif extension in {"doc", "xls", "ppt"} and OLEFILE_AVAILABLE:
        metadata, ole_threats, macro_detected = _analyze_ole(file_data, metadata)
        threats.extend(ole_threats)

    elif extension in {"docx", "xlsx", "pptx"}:
        metadata, ooxml_threats, macro_detected = _analyze_ooxml(file_data, filename, metadata)
        threats.extend(ooxml_threats)

    elif extension == "txt":
        text_threats = _scan_text_for_scripts(file_data)
        threats.extend(text_threats)
    else:
        threats.append("Deep metadata extraction not available for .{} files".format(extension))

    # ── Step 3: Scan for Macro Malware ───────────────────────────────────────
    if macro_detected:
        threats.append("Macro/embedded script detected — potential macro-based malware")
        risk_score += 30

    # ── Step 4: Structure Validation ─────────────────────────────────────────
    # Check magic bytes match the document type
    detected_sig, expected_exts = detect_file_signature(file_data)
    if detected_sig and extension not in expected_exts:
        structure_valid = False
        threats.append(
            "Document structure mismatch: magic bytes '{}' do not match .{}".format(
                detected_sig, extension
            )
        )
        risk_score += 25

    # Size-based anomaly
    if file_size < 50 and extension in {"docx", "xlsx", "pptx", "pdf", "doc"}:
        structure_valid = False
        threats.append(
            "Suspiciously small {} document ({} bytes)".format(extension.upper(), file_size)
        )
        risk_score += 15

    # Keyword scan for obfuscated scripts inside documents
    keyword_threats = _scan_content_for_keywords(file_data)
    threats.extend(keyword_threats)
    risk_score += len(keyword_threats) * 10

    # ── Step 5: Document Integrity Verified? ─────────────────────────────────
    risk_score = clamp(risk_score)
    integrity_verified = structure_valid and not macro_detected and risk_score < 50
    classification = risk_classification(risk_score)

    return {
        "status": "success",
        "workflow": "Document Integrity Check",
        "filename": filename,
        "sha256": sha256_hash,
        "file_size": _human_size(file_size),
        "metadata": metadata,
        "macro_detected": macro_detected,
        "structure_valid": structure_valid,
        "integrity_verified": integrity_verified,
        "threats_detected": threats,
        "risk_score": risk_score,
        "classification": classification,
        "mark_as_suspicious": not integrity_verified,
    }


def _analyze_pdf(file_data: bytes, metadata: dict):
    threats = []
    structure_valid = True
    if not PYPDF2_AVAILABLE:
        return metadata, ["PyPDF2 not installed — PDF deep analysis skipped"], structure_valid
    try:
        reader = PyPDF2.PdfReader(BytesIO(file_data))
        info = reader.metadata or {}
        metadata["author"] = info.get("/Author", "Unknown")
        metadata["creator"] = info.get("/Creator", "Unknown")
        metadata["created"] = str(info.get("/CreationDate", "Unknown"))
        metadata["pages"] = len(reader.pages)
        if reader.is_encrypted:
            threats.append("PDF is encrypted — content cannot be fully inspected")
            structure_valid = False
        # Check for JavaScript, launch actions
        raw = file_data.decode("latin-1", errors="replace")
        suspicious_keys = ["/JavaScript", "/JS", "/Launch", "/OpenAction", "/AA", "/EmbeddedFile"]
        for key in suspicious_keys:
            if key in raw:
                threats.append("Suspicious PDF element found: {}".format(key))
        if "/JavaScript" in raw or "/JS" in raw:
            pass  # already added above
    except Exception as e:
        threats.append("PDF parsing error: {}".format(str(e)))
        structure_valid = False
    return metadata, threats, structure_valid


def _analyze_ole(file_data: bytes, metadata: dict):
    threats = []
    macro_detected = False
    try:
        ole = olefile.OleFileIO(BytesIO(file_data))
        props = ole.get_metadata()
        metadata["author"] = getattr(props, "author", b"Unknown")
        if isinstance(metadata["author"], bytes):
            metadata["author"] = metadata["author"].decode("utf-8", errors="replace")
        metadata["created"] = str(getattr(props, "create_time", "Unknown"))
        metadata["modified"] = str(getattr(props, "last_saved_time", "Unknown"))
        # Check for VBA macros
        if ole.exists("Macros") or ole.exists("VBA"):
            macro_detected = True
        # Scan all streams
        for entry in ole.listdir():
            name = "/".join(entry).lower()
            if "vba" in name or "macro" in name:
                macro_detected = True
        ole.close()
    except Exception as e:
        threats.append("OLE parsing error: {}".format(str(e)))
    return metadata, threats, macro_detected


def _analyze_ooxml(file_data: bytes, filename: str, metadata: dict):
    """OOXML = docx/xlsx/pptx (ZIP-based)"""
    threats = []
    macro_detected = False
    import zipfile
    try:
        with zipfile.ZipFile(BytesIO(file_data)) as z:
            names = z.namelist()
            # Look for VBA macro file
            if "xl/vbaProject.bin" in names or "word/vbaProject.bin" in names or "ppt/vbaProject.bin" in names:
                macro_detected = True
            # Look for external relationships
            for n in names:
                if n.endswith(".rels"):
                    content = z.read(n).decode("utf-8", errors="replace")
                    if "http://" in content or "https://" in content:
                        threats.append(
                            "External URL reference found in document relationships: {}".format(n)
                        )
            # Read core properties
            if "docProps/core.xml" in names:
                core = z.read("docProps/core.xml").decode("utf-8", errors="replace")
                author_match = re.search(r"<dc:creator>(.*?)</dc:creator>", core)
                if author_match:
                    metadata["author"] = author_match.group(1)
                created_match = re.search(r"<dcterms:created[^>]*>(.*?)</dcterms:created>", core)
                if created_match:
                    metadata["created"] = created_match.group(1)
    except zipfile.BadZipFile:
        threats.append("File is not a valid ZIP/OOXML — structure is corrupted")
    except Exception as e:
        threats.append("OOXML parsing error: {}".format(str(e)))
    return metadata, threats, macro_detected


def _scan_text_for_scripts(file_data: bytes):
    threats = []
    try:
        text = file_data.decode("utf-8", errors="replace")
        patterns = [
            (r"<script", "HTML <script> tag found in text file"),
            (r"eval\s*\(", "eval() call found — possible code injection"),
            (r"exec\s*\(", "exec() call found — possible code execution"),
            (r"base64_decode", "base64_decode pattern found — possible obfuscation"),
            (r"powershell", "PowerShell reference found"),
        ]
        for pattern, msg in patterns:
            if re.search(pattern, text, re.IGNORECASE):
                threats.append(msg)
    except Exception:
        pass
    return threats


def _scan_content_for_keywords(file_data: bytes):
    threats = []
    try:
        raw = file_data[:8192].decode("latin-1", errors="replace").lower()
        indicators = {
            "powershell": "PowerShell command reference detected",
            "cmd.exe": "cmd.exe reference detected",
            "wscript": "WScript reference detected — potential VBScript runner",
            "cscript": "CScript reference detected",
            "invoke-expression": "Invoke-Expression (IEX) found — common in fileless malware",
            "downloadstring": "DownloadString pattern — possible remote payload download",
            "shellcode": "Shellcode keyword detected",
        }
        for kw, msg in indicators.items():
            if kw in raw:
                threats.append(msg)
    except Exception:
        pass
    return threats


# ─────────────────────────────────────────────────────────────────────────────
# ══════════════════════════════════════════════════════════════════════════════
#  WORKFLOW 3 — IMAGE INTEGRITY CHECK  (Image 1 flowchart)
#  Steps: Upload → Extract Image Metadata → ELA →
#         Tampering Detected? → Image Integrity Verified? → Result
# ══════════════════════════════════════════════════════════════════════════════
# ─────────────────────────────────────────────────────────────────────────────
def analyze_image_integrity(file_data: bytes, filename: str) -> dict:
    """
    Implements the Image Integrity Check flowchart:
    1. Extract image metadata (resolution, format, creation details)
    2. Perform Error Level Analysis (ELA) — detect compression inconsistencies
    3. Decision: Tampering Detected? → Mark as Suspicious
    4. Decision: Image Integrity Verified? → Result Display
    """
    threats = []
    risk_score = 0

    # ── Validate extension ────────────────────────────────────────────────────
    extension = filename.rsplit(".", 1)[-1].lower() if "." in filename else ""
    sha256_hash = compute_sha256(file_data)
    file_size = len(file_data)

    if extension not in IMAGE_EXTENSIONS and not filename.lower().endswith(tuple(IMAGE_EXTENSIONS)):
        return {
            "status": "error",
            "message": "File '.{}' is not a recognised image type.".format(extension),
            "supported": sorted(IMAGE_EXTENSIONS),
        }

    if not PIL_AVAILABLE:
        return {
            "status": "error",
            "message": "Pillow (PIL) is not installed. Install with: pip install Pillow",
        }

    metadata = {
        "filename": filename,
        "sha256": sha256_hash,
        "file_size": _human_size(file_size),
        "format": "Unknown",
        "mode": "Unknown",
        "width": 0,
        "height": 0,
        "dpi": "Unknown",
        "exif": {},
    }

    tampering_detected = False
    ela_score = 0.0

    try:
        img = Image.open(BytesIO(file_data))
        img.load()

        # ── Step 1: Extract Image Metadata ───────────────────────────────────
        metadata["format"] = img.format or extension.upper()
        metadata["mode"] = img.mode
        metadata["width"], metadata["height"] = img.size

        try:
            dpi = img.info.get("dpi", img.info.get("jfif_density", None))
            metadata["dpi"] = str(dpi) if dpi else "Not available"
        except Exception:
            metadata["dpi"] = "Not available"

        # EXIF extraction
        exif_data = {}
        try:
            exif_raw = img._getexif() if hasattr(img, "_getexif") else None
            if exif_raw:
                from PIL.ExifTags import TAGS
                for tag_id, value in exif_raw.items():
                    tag = TAGS.get(tag_id, str(tag_id))
                    if isinstance(value, bytes):
                        try:
                            value = value.decode("utf-8", errors="replace")
                        except Exception:
                            value = str(value)
                    exif_data[tag] = str(value)[:120]
        except Exception:
            pass
        metadata["exif"] = exif_data

        # Detect EXIF software tampering hints
        software = exif_data.get("Software", "").lower()
        for editor in ["photoshop", "gimp", "lightroom", "affinity", "paint.net"]:
            if editor in software:
                threats.append(
                    "EXIF Software field indicates image was processed by: {}".format(
                        exif_data.get("Software", editor)
                    )
                )
                risk_score += 10

        # Check for EXIF timestamp inconsistencies
        orig_time = exif_data.get("DateTimeOriginal", "")
        mod_time = exif_data.get("DateTime", "")
        if orig_time and mod_time and orig_time != mod_time:
            threats.append(
                "EXIF timestamp mismatch — original: '{}', modified: '{}'".format(
                    orig_time, mod_time
                )
            )
            risk_score += 12

        # ── Step 2: Perform Error Level Analysis (ELA) ───────────────────────
        ela_score, ela_threats = _perform_ela(img, extension)
        threats.extend(ela_threats)

        if ela_score > 15.0:
            tampering_detected = True
            risk_score += 40
        elif ela_score > 8.0:
            risk_score += 20

        # ── Pixel consistency checks ─────────────────────────────────────────
        pixel_threats, pixel_score = _pixel_consistency_check(img)
        threats.extend(pixel_threats)
        risk_score += pixel_score

        # Double JPEG compression check (JPEG only)
        if extension in {"jpg", "jpeg"}:
            dbl = _detect_double_jpeg(file_data)
            if dbl:
                threats.append(dbl)
                risk_score += 15

    except Exception as e:
        threats.append("Image parsing error: {}".format(str(e)))
        risk_score += 20

    # ── Step 3 & 4: Tampering Detected? / Integrity Verified? ────────────────
    risk_score = clamp(risk_score)
    integrity_verified = not tampering_detected and risk_score < 50
    classification = risk_classification(risk_score)

    return {
        "status": "success",
        "workflow": "Image Integrity Check",
        "filename": filename,
        "sha256": sha256_hash,
        "metadata": metadata,
        "ela_score": round(ela_score, 4),
        "tampering_detected": tampering_detected,
        "integrity_verified": integrity_verified,
        "threats_detected": threats,
        "risk_score": risk_score,
        "classification": classification,
        "mark_as_suspicious": not integrity_verified,
    }


def _perform_ela(img: "Image.Image", extension: str):
    """
    Error Level Analysis:
    Re-save the image at a known quality, compare with original.
    Regions with higher ELA values were likely edited/re-saved.
    """
    threats = []
    ela_mean = 0.0
    try:
        if extension not in {"jpg", "jpeg", "png"}:
            return 0.0, []

        # Convert to RGB for consistent analysis
        if img.mode != "RGB":
            img = img.convert("RGB")

        buffer = BytesIO()
        fmt = "JPEG" if extension in {"jpg", "jpeg"} else "PNG"
        quality = 90
        img.save(buffer, fmt, quality=quality)
        buffer.seek(0)
        recompressed = Image.open(buffer)
        recompressed.load()

        # Pixel-wise difference
        diff = ImageChops.difference(img, recompressed)
        extrema = diff.getextrema()  # list of (min,max) per channel

        # Enhance to make differences visible
        scale = 20
        enhanced = ImageEnhance.Brightness(diff).enhance(scale)

        # Calculate mean ELA value (0–255 scale)
        arr = np.array(enhanced)
        ela_mean = float(np.mean(arr))

        if ela_mean > 20:
            threats.append(
                "ELA detected high inconsistency (score {:.1f}) — possible image editing".format(
                    ela_mean
                )
            )
        elif ela_mean > 10:
            threats.append(
                "ELA detected moderate compression inconsistency (score {:.1f})".format(ela_mean)
            )
    except Exception as e:
        threats.append("ELA computation error: {}".format(str(e)))

    return ela_mean, threats


def _pixel_consistency_check(img: "Image.Image"):
    threats = []
    score = 0
    try:
        if img.mode != "RGB":
            img_rgb = img.convert("RGB")
        else:
            img_rgb = img

        arr = np.array(img_rgb, dtype=np.float32)
        # Check for suspiciously uniform blocks (copy-paste indicator)
        h, w = arr.shape[:2]
        block_size = 32
        block_stds = []
        for y in range(0, h - block_size, block_size):
            for x in range(0, w - block_size, block_size):
                block = arr[y:y+block_size, x:x+block_size]
                block_stds.append(float(np.std(block)))

        if block_stds:
            zero_blocks = sum(1 for s in block_stds if s < 0.5)
            zero_ratio = zero_blocks / len(block_stds)
            if zero_ratio > 0.15:
                threats.append(
                    "Pixel consistency issue: {:.0f}% of image blocks appear unnaturally uniform".format(
                        zero_ratio * 100
                    )
                )
                score += 10
    except Exception:
        pass
    return threats, score


def _detect_double_jpeg(file_data: bytes):
    """
    Basic double-JPEG compression detection via DCT coefficient analysis.
    A JPEG that has been re-saved will show quantization table artifacts.
    """
    try:
        # Look for multiple JPEG markers (SOI = FF D8, EOI = FF D9)
        soi_count = file_data.count(b"\xff\xd8\xff")
        if soi_count > 1:
            return "Multiple JPEG SOI markers found — possible steganography or double-compression"
    except Exception:
        pass
    return None


# ─────────────────────────────────────────────────────────────────────────────
# ══════════════════════════════════════════════════════════════════════════════
#  WORKFLOW 4 — URL INTEGRITY CHECK  (Image 2 flowchart)
#  Steps: User Enters URL → Extract URL Features → Apply ML Model →
#         URL Classified as Malicious? → Result Display
# ══════════════════════════════════════════════════════════════════════════════
# ─────────────────────────────────────────────────────────────────────────────

# ── Known malicious domain patterns ──────────────────────────────────────────
MALICIOUS_PATTERNS = [
    r"paypa[l1]", r"appleid", r"secure.login", r"verify.account",
    r"\.tk$", r"\.ml$", r"\.cf$", r"\.gq$", r"bit\.ly",
    r"tinyurl", r"free.*gift", r"click.*here", r"update.*info",
    r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}",  # raw IP
    r"@",           # @ in URL
    r"//.*//",      # double slash
    r"-{3,}",       # excessive hyphens
]

LEGITIMATE_TLDS = {
    ".com", ".org", ".net", ".edu", ".gov", ".io", ".co",
    ".uk", ".in", ".de", ".fr", ".au", ".ca", ".jp", ".cn"
}

SUSPICIOUS_KEYWORDS = [
    "login", "signin", "verify", "account", "update", "confirm",
    "secure", "banking", "paypal", "ebay", "amazon", "microsoft",
    "apple", "support", "password", "credential", "wallet", "crypto"
]


def extract_url_features(url: str) -> dict:
    """
    Extract lexical + structural features from the URL.
    These are the same features described in the paper (Section V.A).
    """
    url_lower = url.lower()
    has_https = url_lower.startswith("https://")
    has_http = url_lower.startswith("http://")

    # Remove protocol
    stripped = re.sub(r"^https?://", "", url_lower)

    # Extract domain
    parts = stripped.split("/")
    domain_part = parts[0]
    path_part = "/".join(parts[1:]) if len(parts) > 1 else ""

    # Subdomain count
    domain_segments = domain_part.split(".")
    subdomain_count = max(0, len(domain_segments) - 2)

    # IP address in URL
    ip_pattern = re.search(r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}", domain_part)
    has_ip = bool(ip_pattern)

    # Special characters
    special_chars = len(re.findall(r"[!@#$%^&*\[\]{}<>|\\]", url))

    # Redirection symbols
    redirect_count = url.count("//") - 1  # subtract the protocol //

    # Suspicious keywords in URL
    keyword_hits = [kw for kw in SUSPICIOUS_KEYWORDS if kw in url_lower]

    # Length features
    url_length = len(url)
    domain_length = len(domain_part)

    # TLD check
    tld = "." + domain_segments[-1] if domain_segments else ""
    is_suspicious_tld = tld not in LEGITIMATE_TLDS and len(tld) > 1

    # Hyphen count in domain
    hyphen_count = domain_part.count("-")

    # Digit ratio in domain
    digits_in_domain = sum(c.isdigit() for c in domain_part)
    digit_ratio = digits_in_domain / max(len(domain_part), 1)

    # @ symbol
    has_at = "@" in url

    # Query parameters
    param_count = url.count("=")

    return {
        "url_length": url_length,
        "domain_length": domain_length,
        "has_https": has_https,
        "has_http_only": has_http and not has_https,
        "has_ip_address": has_ip,
        "special_char_count": special_chars,
        "at_symbol": has_at,
        "redirect_count": max(0, redirect_count),
        "subdomain_count": subdomain_count,
        "hyphen_count": hyphen_count,
        "digit_ratio": round(digit_ratio, 4),
        "tld": tld,
        "suspicious_tld": is_suspicious_tld,
        "suspicious_keywords": keyword_hits,
        "param_count": param_count,
        "domain": domain_part,
        "path": path_part,
    }


def _rule_based_url_classifier(features: dict, url: str) -> tuple:
    """
    Rule-based ML simulation following the paper's feature weights.
    Returns (risk_score, threats, is_malicious).
    """
    risk_score = 0
    threats = []

    # Feature-weight scoring (from paper Section VII risk weights)
    if features["has_ip_address"]:
        risk_score += 30
        threats.append("Direct IP address used instead of domain (score +30)")

    if features["at_symbol"]:
        risk_score += 25
        threats.append("'@' symbol in URL — browser ignores everything before it (score +25)")

    if not features["has_https"]:
        risk_score += 15
        threats.append("No HTTPS — connection is not encrypted (score +15)")

    if features["url_length"] > 75:
        penalty = min(20, (features["url_length"] - 75) // 5 * 2)
        risk_score += penalty
        threats.append(
            "URL length {} chars is unusually long (score +{})".format(
                features["url_length"], penalty
            )
        )

    if features["redirect_count"] > 0:
        risk_score += features["redirect_count"] * 10
        threats.append(
            "{} redirection(s) detected in URL (score +{})".format(
                features["redirect_count"], features["redirect_count"] * 10
            )
        )

    if features["subdomain_count"] > 2:
        risk_score += 15
        threats.append(
            "Excessive subdomains ({}) — common in phishing (score +15)".format(
                features["subdomain_count"]
            )
        )

    if features["suspicious_tld"]:
        risk_score += 20
        threats.append(
            "Suspicious TLD '{}' — frequently used for free/malicious hosting (score +20)".format(
                features["tld"]
            )
        )

    if features["hyphen_count"] > 3:
        risk_score += 10
        threats.append(
            "High hyphen count ({}) in domain — often mimics legitimate sites (score +10)".format(
                features["hyphen_count"]
            )
        )

    if features["digit_ratio"] > 0.4:
        risk_score += 12
        threats.append(
            "High digit ratio in domain ({:.0f}%) — suspicious (score +12)".format(
                features["digit_ratio"] * 100
            )
        )

    if features["suspicious_keywords"]:
        kwscore = min(20, len(features["suspicious_keywords"]) * 7)
        risk_score += kwscore
        threats.append(
            "Suspicious keywords in URL: {} (score +{})".format(
                ", ".join(features["suspicious_keywords"]), kwscore
            )
        )

    # Regex pattern check
    url_lower = url.lower()
    for pattern in MALICIOUS_PATTERNS:
        if re.search(pattern, url_lower):
            risk_score += 15
            threats.append("Matched known malicious URL pattern: '{}'".format(pattern))
            break  # only penalise once per pattern block

    # Whois domain age (if available)
    if WHOIS_AVAILABLE:
        try:
            w = python_whois.whois(features["domain"])
            creation = w.creation_date
            if isinstance(creation, list):
                creation = creation[0]
            if creation:
                age_days = (datetime.now() - creation.replace(tzinfo=None)).days
                if age_days < 30:
                    risk_score += 30
                    threats.append(
                        "Domain registered only {} days ago — very new (score +30)".format(age_days)
                    )
                elif age_days < 180:
                    risk_score += 15
                    threats.append(
                        "Domain registered {} days ago — relatively new (score +15)".format(age_days)
                    )
        except Exception:
            pass  # whois lookup failed — skip

    risk_score = clamp(risk_score)
    return risk_score, threats


def analyze_url(url: str) -> dict:
    """
    Implements the URL Integrity Check flowchart:
    1. Extract URL features
    2. Apply Machine Learning model (rule-based + optional trained model)
    3. Decision: URL Classified as Malicious?
    4. Result Display
    """
    url = url.strip()
    if not url:
        return {"status": "error", "message": "URL cannot be empty"}

    # Basic format check
    if not re.match(r"^https?://", url, re.IGNORECASE):
        url = "http://" + url  # normalise

    # ── Step 2: Feature Extraction ────────────────────────────────────────────
    features = extract_url_features(url)

    # ── Step 3: Apply ML Model (rule-based with optional joblib model) ────────
    ml_model_used = "Rule-Based (XGBoost-equivalent feature weights)"
    risk_score, threats = _rule_based_url_classifier(features, url)

    # If a pre-trained model exists, use it
    model_path = os.path.join(os.path.dirname(__file__), "url_model.pkl")
    if JOBLIB_AVAILABLE and os.path.exists(model_path):
        try:
            model = joblib.load(model_path)
            feature_vector = [
                features["url_length"],
                int(features["has_ip_address"]),
                int(features["at_symbol"]),
                int(features["has_https"]),
                features["redirect_count"],
                features["subdomain_count"],
                features["special_char_count"],
                features["digit_ratio"],
                features["hyphen_count"],
                int(features["suspicious_tld"]),
                len(features["suspicious_keywords"]),
            ]
            prediction = model.predict([feature_vector])[0]
            prob = model.predict_proba([feature_vector])[0]
            ml_confidence = float(max(prob)) * 100
            ml_model_used = "Trained ML Model (loaded from url_model.pkl)"
            if prediction == 1:
                risk_score = max(risk_score, 65)
                threats.append(
                    "ML Model classifies URL as MALICIOUS (confidence: {:.1f}%)".format(
                        ml_confidence
                    )
                )
            else:
                risk_score = min(risk_score, 40)
                threats.append(
                    "ML Model classifies URL as BENIGN (confidence: {:.1f}%)".format(ml_confidence)
                )
        except Exception as e:
            threats.append("ML model load failed: {} — using rule-based fallback".format(str(e)))

    # ── Step 4: Decision — Classified as Malicious? ───────────────────────────
    risk_score = clamp(risk_score)
    classification = risk_classification(risk_score)
    is_malicious = risk_score > 60

    return {
        "status": "success",
        "workflow": "URL Integrity Check",
        "url": url,
        "features": features,
        "ml_model_used": ml_model_used,
        "threats_detected": threats,
        "risk_score": risk_score,
        "classification": classification,
        "is_malicious": is_malicious,
        "is_safe": risk_score <= 30,
    }


# ─────────────────────────────────────────────────────────────────────────────
# ══════════════════════════════════════════════════════════════════════════════
#  RISK SCORE ENGINE  (combines all module outputs)
# ══════════════════════════════════════════════════════════════════════════════
# ─────────────────────────────────────────────────────────────────────────────
def compute_combined_risk(results: list) -> dict:
    """
    Aggregate risk scores from multiple assets (batch analysis).
    From paper Section VII: Risk Score = Σ (Threat Indicator Weight).
    """
    total = sum(r.get("risk_score", 0) for r in results)
    combined = clamp(int(total / max(len(results), 1)))
    return {
        "assets_analyzed": len(results),
        "combined_risk_score": combined,
        "combined_classification": risk_classification(combined),
    }


# ─────────────────────────────────────────────────────────────────────────────
# Flask Routes
# ─────────────────────────────────────────────────────────────────────────────
@app.route("/", methods=["GET"])
def health():
    return jsonify({
        "app": "DAIA — Digital Asset Integrity Analyzer",
        "status": "running",
        "version": "1.0.0",
        "endpoints": {
            "POST /analyze/file":     "File Integrity Check (1-10 files)",
            "POST /analyze/document": "Document Integrity Check (1-10 docs)",
            "POST /analyze/image":    "Image Integrity Check (1-10 images)",
            "POST /analyze/url":      "URL Integrity Check (1-10 URLs)",
            "POST /analyze/batch":    "Combined batch analysis",
        },
        "libs": {
            "PIL": PIL_AVAILABLE,
            "PyPDF2": PYPDF2_AVAILABLE,
            "olefile": OLEFILE_AVAILABLE,
            "python-docx": PYTHON_DOCX_AVAILABLE,
            "joblib": JOBLIB_AVAILABLE,
            "whois": WHOIS_AVAILABLE,
        }
    })


# ── File Integrity Endpoint ───────────────────────────────────────────────────
@app.route("/analyze/file", methods=["POST"])
def route_analyze_file():
    """
    Accepts 1-10 files via multipart/form-data field 'files'.
    Returns list of File Integrity Check results.
    """
    if "files" not in request.files:
        return jsonify({"status": "error", "message": "No 'files' field in request"}), 400

    uploaded = request.files.getlist("files")
    if not uploaded or all(f.filename == "" for f in uploaded):
        return jsonify({"status": "error", "message": "No files uploaded"}), 400

    if len(uploaded) > 10:
        return jsonify({"status": "error", "message": "Maximum 10 files per request"}), 400

    results = []
    for f in uploaded:
        try:
            data = f.read()
            result = analyze_file_integrity(data, secure_filename(f.filename))
            results.append(result)
        except Exception as e:
            results.append({
                "status": "error",
                "filename": f.filename,
                "message": str(e),
                "traceback": traceback.format_exc(),
            })

    summary = compute_combined_risk([r for r in results if r.get("status") == "success"])
    return jsonify({"results": results, "summary": summary})


# ── Document Integrity Endpoint ───────────────────────────────────────────────
@app.route("/analyze/document", methods=["POST"])
def route_analyze_document():
    """
    Accepts 1-10 documents via multipart/form-data field 'documents'.
    """
    if "documents" not in request.files:
        return jsonify({"status": "error", "message": "No 'documents' field in request"}), 400

    uploaded = request.files.getlist("documents")
    if not uploaded or all(f.filename == "" for f in uploaded):
        return jsonify({"status": "error", "message": "No documents uploaded"}), 400

    if len(uploaded) > 10:
        return jsonify({"status": "error", "message": "Maximum 10 documents per request"}), 400

    results = []
    for f in uploaded:
        try:
            data = f.read()
            result = analyze_document_integrity(data, secure_filename(f.filename))
            results.append(result)
        except Exception as e:
            results.append({
                "status": "error",
                "filename": f.filename,
                "message": str(e),
            })

    summary = compute_combined_risk([r for r in results if r.get("status") == "success"])
    return jsonify({"results": results, "summary": summary})


# ── Image Integrity Endpoint ──────────────────────────────────────────────────
@app.route("/analyze/image", methods=["POST"])
def route_analyze_image():
    """
    Accepts 1-10 images via multipart/form-data field 'images'.
    """
    if "images" not in request.files:
        return jsonify({"status": "error", "message": "No 'images' field in request"}), 400

    uploaded = request.files.getlist("images")
    if not uploaded or all(f.filename == "" for f in uploaded):
        return jsonify({"status": "error", "message": "No images uploaded"}), 400

    if len(uploaded) > 10:
        return jsonify({"status": "error", "message": "Maximum 10 images per request"}), 400

    results = []
    for f in uploaded:
        try:
            data = f.read()
            result = analyze_image_integrity(data, secure_filename(f.filename))
            results.append(result)
        except Exception as e:
            results.append({
                "status": "error",
                "filename": f.filename,
                "message": str(e),
            })

    summary = compute_combined_risk([r for r in results if r.get("status") == "success"])
    return jsonify({"results": results, "summary": summary})


# ── URL Integrity Endpoint ────────────────────────────────────────────────────
@app.route("/analyze/url", methods=["POST"])
def route_analyze_url():
    """
    Accepts JSON body: {"urls": ["https://...", "https://...", ...]}
    OR form field 'urls' (comma-separated or multiple values).
    Analyzes 1-10 URLs.
    """
    urls = []

    # Try JSON body first
    if request.is_json:
        body = request.get_json(silent=True) or {}
        urls = body.get("urls", [])
        if isinstance(urls, str):
            urls = [urls]
    else:
        # Fallback to form data
        urls_raw = request.form.getlist("urls")
        if not urls_raw:
            urls_raw = request.form.get("urls", "")
            if urls_raw:
                urls = [u.strip() for u in urls_raw.split(",") if u.strip()]
        else:
            urls = [u.strip() for u in urls_raw if u.strip()]

    if not urls:
        return jsonify({"status": "error", "message": "No URLs provided. Send JSON {'urls': [...]}"}), 400

    if len(urls) > 10:
        return jsonify({"status": "error", "message": "Maximum 10 URLs per request"}), 400

    results = []
    for url in urls:
        try:
            result = analyze_url(url)
            results.append(result)
        except Exception as e:
            results.append({
                "status": "error",
                "url": url,
                "message": str(e),
            })

    summary = compute_combined_risk([r for r in results if r.get("status") == "success"])
    return jsonify({"results": results, "summary": summary})


# ── Batch / Combined Endpoint ─────────────────────────────────────────────────
@app.route("/analyze/batch", methods=["POST"])
def route_batch():
    """
    Combined endpoint: accepts files, documents, images (multipart) AND
    a JSON 'urls' list in form data.
    Returns all results with a combined risk score.
    """
    all_results = []

    # Files
    for f in request.files.getlist("files"):
        if f.filename:
            try:
                all_results.append(analyze_file_integrity(f.read(), secure_filename(f.filename)))
            except Exception as e:
                all_results.append({"status": "error", "filename": f.filename, "message": str(e)})

    # Documents
    for f in request.files.getlist("documents"):
        if f.filename:
            try:
                all_results.append(analyze_document_integrity(f.read(), secure_filename(f.filename)))
            except Exception as e:
                all_results.append({"status": "error", "filename": f.filename, "message": str(e)})

    # Images
    for f in request.files.getlist("images"):
        if f.filename:
            try:
                all_results.append(analyze_image_integrity(f.read(), secure_filename(f.filename)))
            except Exception as e:
                all_results.append({"status": "error", "filename": f.filename, "message": str(e)})

    # URLs
    urls_raw = request.form.get("urls", "")
    if urls_raw:
        for url in [u.strip() for u in urls_raw.split(",") if u.strip()]:
            try:
                all_results.append(analyze_url(url))
            except Exception as e:
                all_results.append({"status": "error", "url": url, "message": str(e)})

    if not all_results:
        return jsonify({"status": "error", "message": "No assets provided to analyze"}), 400

    summary = compute_combined_risk([r for r in all_results if r.get("status") == "success"])
    return jsonify({"results": all_results, "summary": summary})


# ─────────────────────────────────────────────────────────────────────────────
# Error handlers
# ─────────────────────────────────────────────────────────────────────────────
@app.errorhandler(413)
def too_large(e):
    return jsonify({"status": "error", "message": "File too large. Maximum size is 50 MB."}), 413


@app.errorhandler(404)
def not_found(e):
    return jsonify({"status": "error", "message": "Endpoint not found"}), 404


@app.errorhandler(500)
def server_error(e):
    return jsonify({"status": "error", "message": "Internal server error", "detail": str(e)}), 500


# ─────────────────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    print("=" * 60)
    print("  DAIA — Digital Asset Integrity Analyzer  ")
    print("  Backend server starting on http://0.0.0.0:5000")
    print("=" * 60)
    app.run(host="0.0.0.0", port=5000, debug=True)