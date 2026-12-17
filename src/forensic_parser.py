"""Read-only binary forensic parser for JPEG, EXIF/TIFF/GPS, and PNG artifacts.

Uses only the Python 3.12 standard library so experiments remain reproducible
across isolated Windows, Linux VM, or Docker testbeds without external tools.
"""

from __future__ import annotations

import hashlib
import struct
import zlib
from pathlib import Path
from typing import Any

KEY_EXIF_TAGS: tuple[str, ...] = (
    "Make",
    "Model",
    "Software",
    "DateTime",
    "Orientation",
    "ImageDescription",
    "DateTimeOriginal",
    "CreateDate",
    "ExifVersion",
    "ColorSpace",
    "GPSLatitude",
    "GPSLongitude",
)

IFD0_TAG_NAMES: dict[int, str] = {
    0x010E: "ImageDescription",
    0x010F: "Make",
    0x0110: "Model",
    0x0112: "Orientation",
    0x0131: "Software",
    0x0132: "DateTime",
}

EXIF_IFD_TAG_NAMES: dict[int, str] = {
    0x9000: "ExifVersion",
    0x9003: "DateTimeOriginal",
    0x9004: "CreateDate",
    0xA001: "ColorSpace",
}

GPS_IFD_TAG_NAMES: dict[int, str] = {
    0x0001: "GPSLatitudeRef",
    0x0002: "GPSLatitude",
    0x0003: "GPSLongitudeRef",
    0x0004: "GPSLongitude",
}

TIFF_TYPE_SIZES: dict[int, int] = {
    1: 1,   # BYTE
    2: 1,   # ASCII
    3: 2,   # SHORT
    4: 4,   # LONG
    5: 8,   # RATIONAL
    7: 1,   # UNDEFINED
    9: 4,   # SLONG
    10: 8,  # SRATIONAL
}

JPEG_MARKER_NAMES: dict[int, str] = {
    0xC0: "SOF0",
    0xC1: "SOF1",
    0xC2: "SOF2",
    0xC4: "DHT",
    0xDA: "SOS",
    0xDB: "DQT",
    0xDD: "DRI",
    0xE0: "APP0",
    0xE1: "APP1",
    0xE2: "APP2",
    0xED: "APP13",
    0xEE: "APP14",
    0xFE: "COM",
}

PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"


def compute_sha256(path: Path) -> str:
    """Compute SHA-256 digest of a file opened strictly in read-only binary mode."""
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _format_rational_dms(values: list[float], ref: str | None = None) -> str:
    """Format GPS RATIONAL triplets (deg, min, sec) into a readable DMS string."""
    if len(values) == 3:
        deg, mins, secs = values
        base = f"{deg:.0f}°{mins:.0f}'{secs:.2f}\""
        return f"{base}{ref}" if ref else base
    return ", ".join(f"{v:.4f}" for v in values)


def _decode_tiff_value(
    tiff_data: bytes,
    endian: str,
    field_type: int,
    count: int,
    raw_val_or_offset: bytes,
) -> Any:
    """Safely decode a single TIFF IFD entry value without crashing on malformed bytes."""
    unit_size = TIFF_TYPE_SIZES.get(field_type)
    if unit_size is None or count <= 0:
        return None

    total_size = unit_size * count
    if total_size <= 4:
        raw = raw_val_or_offset[:total_size]
    else:
        offset = struct.unpack(endian + "I", raw_val_or_offset)[0]
        if offset + total_size > len(tiff_data):
            return None
        raw = tiff_data[offset : offset + total_size]

    if field_type == 2:  # ASCII
        text = raw.split(b"\x00", 1)[0].decode("utf-8", errors="replace").strip()
        return text if text else None

    if field_type == 7:  # UNDEFINED (e.g., ExifVersion)
        decoded = raw.decode("ascii", errors="replace").strip("\x00 ").strip()
        return decoded if decoded else raw.hex()

    if field_type == 3:  # SHORT
        vals = list(struct.unpack(endian + f"{count}H", raw))
        return vals[0] if count == 1 else vals

    if field_type == 4:  # LONG
        vals = list(struct.unpack(endian + f"{count}I", raw))
        return vals[0] if count == 1 else vals

    if field_type == 9:  # SLONG
        vals = list(struct.unpack(endian + f"{count}i", raw))
        return vals[0] if count == 1 else vals

    if field_type == 1:  # BYTE
        vals = list(raw)
        return vals[0] if count == 1 else vals

    if field_type == 5:  # RATIONAL (unsigned numerator/denominator)
        out: list[float] = []
        for idx in range(count):
            num, den = struct.unpack(endian + "II", raw[idx * 8 : (idx + 1) * 8])
            out.append(num / den if den != 0 else 0.0)
        return out[0] if count == 1 else out

    if field_type == 10:  # SRATIONAL
        out_s: list[float] = []
        for idx in range(count):
            num, den = struct.unpack(endian + "ii", raw[idx * 8 : (idx + 1) * 8])
            out_s.append(num / den if den != 0 else 0.0)
        return out_s[0] if count == 1 else out_s

    return None


def _read_ifd(
    tiff_data: bytes,
    endian: str,
    ifd_offset: int,
) -> tuple[list[tuple[int, int, int, bytes]], int]:
    """Read raw IFD entries and next-IFD pointer safely."""
    if ifd_offset <= 0 or ifd_offset + 2 > len(tiff_data):
        return [], 0

    num_entries = struct.unpack(endian + "H", tiff_data[ifd_offset : ifd_offset + 2])[0]
    entries: list[tuple[int, int, int, bytes]] = []
    cursor = ifd_offset + 2

    for _ in range(num_entries):
        if cursor + 12 > len(tiff_data):
            break
        tag_id, field_type, count = struct.unpack(
            endian + "HHI", tiff_data[cursor : cursor + 8]
        )
        raw_val_or_offset = tiff_data[cursor + 8 : cursor + 12]
        entries.append((tag_id, field_type, count, raw_val_or_offset))
        cursor += 12

    next_ifd = 0
    if cursor + 4 <= len(tiff_data):
        next_ifd = struct.unpack(endian + "I", tiff_data[cursor : cursor + 4])[0]
    return entries, next_ifd


def parse_exif_tiff(tiff_data: bytes) -> dict[str, Any]:
    """Parse TIFF-formatted EXIF payload (II/MM) and extract key forensic tags."""
    if len(tiff_data) < 8:
        return {"error": "Truncated TIFF header", "key_exif_tags": {}}

    byte_order = tiff_data[:2]
    if byte_order == b"II":
        endian = "<"
    elif byte_order == b"MM":
        endian = ">"
    else:
        return {"error": "Invalid TIFF byte order", "key_exif_tags": {}}

    magic, ifd0_offset = struct.unpack(endian + "HI", tiff_data[2:8])
    if magic != 42:
        return {"error": f"Unexpected TIFF magic {magic}", "key_exif_tags": {}}

    extracted: dict[str, Any] = {}
    exif_ifd_offset = 0
    gps_ifd_offset = 0

    ifd0_entries, _ = _read_ifd(tiff_data, endian, ifd0_offset)
    for tag_id, field_type, count, raw_val in ifd0_entries:
        if tag_id == 0x8769:
            val = _decode_tiff_value(tiff_data, endian, field_type, count, raw_val)
            if isinstance(val, int):
                exif_ifd_offset = val
        elif tag_id == 0x8825:
            val = _decode_tiff_value(tiff_data, endian, field_type, count, raw_val)
            if isinstance(val, int):
                gps_ifd_offset = val
        elif tag_id in IFD0_TAG_NAMES:
            val = _decode_tiff_value(tiff_data, endian, field_type, count, raw_val)
            if val is not None:
                extracted[IFD0_TAG_NAMES[tag_id]] = val

    if exif_ifd_offset:
        exif_entries, _ = _read_ifd(tiff_data, endian, exif_ifd_offset)
        for tag_id, field_type, count, raw_val in exif_entries:
            if tag_id in EXIF_IFD_TAG_NAMES:
                val = _decode_tiff_value(tiff_data, endian, field_type, count, raw_val)
                if val is not None:
                    extracted[EXIF_IFD_TAG_NAMES[tag_id]] = val

    gps_raw: dict[str, Any] = {}
    if gps_ifd_offset:
        gps_entries, _ = _read_ifd(tiff_data, endian, gps_ifd_offset)
        for tag_id, field_type, count, raw_val in gps_entries:
            if tag_id in GPS_IFD_TAG_NAMES:
                val = _decode_tiff_value(tiff_data, endian, field_type, count, raw_val)
                if val is not None:
                    gps_raw[GPS_IFD_TAG_NAMES[tag_id]] = val

    if "GPSLatitude" in gps_raw:
        lat_val = gps_raw["GPSLatitude"]
        lat_ref = gps_raw.get("GPSLatitudeRef")
        if isinstance(lat_val, list):
            extracted["GPSLatitude"] = _format_rational_dms(lat_val, lat_ref)
        else:
            extracted["GPSLatitude"] = f"{lat_val}{lat_ref or ''}"

    if "GPSLongitude" in gps_raw:
        lon_val = gps_raw["GPSLongitude"]
        lon_ref = gps_raw.get("GPSLongitudeRef")
        if isinstance(lon_val, list):
            extracted["GPSLongitude"] = _format_rational_dms(lon_val, lon_ref)
        else:
            extracted["GPSLongitude"] = f"{lon_val}{lon_ref or ''}"

    normalized = {k: extracted[k] for k in KEY_EXIF_TAGS if k in extracted}
    return {
        "byte_order": "little-endian (II)" if endian == "<" else "big-endian (MM)",
        "key_exif_tags": normalized,
        "all_parsed_tags": extracted,
    }


def parse_jpeg(data: bytes) -> dict[str, Any]:
    """Walk JPEG binary markers, extract SOF dimensions, DQT fingerprint, and APP1 EXIF."""
    if len(data) < 4 or data[:2] != b"\xff\xd8":
        raise ValueError("Not a valid JPEG SOI stream.")

    markers_present: list[str] = ["SOI"]
    dqt_chunks: list[bytes] = []
    width: int | None = None
    height: int | None = None
    exif_info: dict[str, Any] = {"key_exif_tags": {}}
    has_app1_exif = False
    has_app0_jfif = False

    pos = 2
    n = len(data)
    while pos < n:
        if data[pos] != 0xFF:
            pos += 1
            continue
        while pos < n and data[pos] == 0xFF:
            pos += 1
        if pos >= n:
            break

        marker = data[pos]
        pos += 1

        if marker == 0x00 or (0xD0 <= marker <= 0xD7):
            continue
        if marker == 0xD9:
            markers_present.append("EOI")
            break

        base_name = JPEG_MARKER_NAMES.get(marker, f"M_{marker:02X}")
        if pos + 2 > n:
            break
        seg_len = struct.unpack(">H", data[pos : pos + 2])[0]
        if seg_len < 2 or pos + seg_len > n:
            break

        payload = data[pos + 2 : pos + seg_len]

        if marker == 0xE0 and payload.startswith(b"JFIF\x00"):
            has_app0_jfif = True
            markers_present.append("APP0_JFIF")
        elif marker == 0xE1 and payload.startswith(b"Exif\x00\x00"):
            has_app1_exif = True
            markers_present.append("APP1_EXIF")
            exif_info = parse_exif_tiff(payload[6:])
        elif marker == 0xE1 and b"http://ns.adobe.com/xap/1.0/" in payload[:40]:
            markers_present.append("APP1_XMP")
        else:
            markers_present.append(base_name)

        if marker == 0xDB:  # DQT
            dqt_chunks.append(payload)
        elif marker in (0xC0, 0xC1, 0xC2) and len(payload) >= 5:  # SOF
            _, sof_h, sof_w = struct.unpack(">BHH", payload[:5])
            height = sof_h
            width = sof_w

        pos += seg_len
        if marker == 0xDA:  # Start of Scan (entropy-coded data follows)
            break

    dqt_fingerprint = (
        hashlib.sha256(b"".join(dqt_chunks)).hexdigest()[:12] if dqt_chunks else None
    )

    # Preserve order while deduplicating marker list for clean reporting
    unique_markers = list(dict.fromkeys(markers_present))

    return {
        "format": "JPEG",
        "width": width,
        "height": height,
        "markers": unique_markers,
        "has_app0_jfif": has_app0_jfif,
        "has_app1_exif": has_app1_exif,
        "dqt_fingerprint": dqt_fingerprint,
        "key_exif_tags": exif_info.get("key_exif_tags", {}),
        "exif_byte_order": exif_info.get("byte_order"),
    }


def parse_png(data: bytes) -> dict[str, Any]:
    """Parse PNG chunks (IHDR, eXIf, tIME, tEXt/zTXt/iTXt) in read-only memory."""
    if not data.startswith(PNG_SIGNATURE):
        raise ValueError("Not a valid PNG signature.")

    chunks_present: list[str] = []
    width: int | None = None
    height: int | None = None
    png_text_metadata: dict[str, str] = {}
    exif_info: dict[str, Any] = {"key_exif_tags": {}}
    has_exif_chunk = False

    pos = 8
    n = len(data)
    while pos + 8 <= n:
        length, chunk_type_bytes = struct.unpack(">I4s", data[pos : pos + 8])
        chunk_type = chunk_type_bytes.decode("ascii", errors="replace")
        pos += 8
        if pos + length + 4 > n:
            break
        payload = data[pos : pos + length]
        pos += length + 4  # skip payload + CRC

        chunks_present.append(chunk_type)
        if chunk_type == "IHDR" and len(payload) >= 8:
            width, height = struct.unpack(">II", payload[:8])
        elif chunk_type == "eXIf":
            has_exif_chunk = True
            exif_info = parse_exif_tiff(payload)
        elif chunk_type == "tEXt" and b"\x00" in payload:
            key_b, val_b = payload.split(b"\x00", 1)
            key = key_b.decode("latin-1", errors="replace").strip()
            val = val_b.decode("latin-1", errors="replace").strip()
            if key:
                png_text_metadata[key] = val
        elif chunk_type == "zTXt" and b"\x00" in payload:
            key_b, rest = payload.split(b"\x00", 1)
            if len(rest) >= 2 and rest[0] == 0:
                try:
                    val = zlib.decompress(rest[1:]).decode("latin-1", errors="replace").strip()
                    key = key_b.decode("latin-1", errors="replace").strip()
                    if key:
                        png_text_metadata[key] = val
                except zlib.error:
                    pass
        elif chunk_type == "iTXt" and b"\x00" in payload:
            parts = payload.split(b"\x00", 5)
            if len(parts) == 6:
                key = parts[0].decode("utf-8", errors="replace").strip()
                comp_flag = parts[1][:1]
                text_bytes = parts[5]
                if comp_flag == b"\x01":
                    try:
                        text_bytes = zlib.decompress(text_bytes)
                    except zlib.error:
                        text_bytes = b""
                val = text_bytes.decode("utf-8", errors="replace").strip()
                if key:
                    png_text_metadata[key] = val

        if chunk_type == "IEND":
            break

    unique_chunks = list(dict.fromkeys(chunks_present))
    return {
        "format": "PNG",
        "width": width,
        "height": height,
        "markers": unique_chunks,
        "has_app0_jfif": False,
        "has_app1_exif": has_exif_chunk,
        "dqt_fingerprint": None,
        "key_exif_tags": exif_info.get("key_exif_tags", {}),
        "png_text_metadata": png_text_metadata,
    }


def analyze_image_file(path: Path) -> dict[str, Any]:
    """Inspect a single image strictly read-only and verify hash invariance."""
    resolved = path.resolve()
    sha256_before = compute_sha256(resolved)
    raw = resolved.read_bytes()
    file_size = len(raw)

    if raw.startswith(b"\xff\xd8"):
        parsed = parse_jpeg(raw)
    elif raw.startswith(PNG_SIGNATURE):
        parsed = parse_png(raw)
    else:
        raise ValueError(f"Unsupported image format (expected JPEG or PNG): {resolved.name}")

    sha256_after = compute_sha256(resolved)

    return {
        "filename": resolved.name,
        "stem": resolved.stem,
        "path": str(resolved),
        "file_size_bytes": file_size,
        "sha256": sha256_before,
        "sha256_after": sha256_after,
        "read_only_verified": sha256_before == sha256_after,
        **parsed,
    }
