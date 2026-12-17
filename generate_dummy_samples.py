"""Generate valid synthetic (0% PII) JPEG & PNG dummy samples for MetaTriage.

Creates viewable 160x120 Baseline DCT JPEGs with full synthetic EXIF/GPS APP1
segments and a PNG screenshot dummy in evidence/baseline/.
With --simulate-demo, also writes clearly labeled synthetic test scenarios to
evidence/demo_simulated/ for end-to-end PoC verification.
"""

from __future__ import annotations

import argparse
import math
import shutil
import struct
import zlib
from pathlib import Path

# Standard ITU-T T.81 Annex K quantization tables (zigzag order)
STD_LUM_DQT = [
    16, 11, 12, 14, 12, 10, 16, 14,
    13, 14, 18, 17, 16, 19, 24, 40,
    26, 24, 22, 22, 24, 49, 35, 37,
    29, 40, 58, 51, 61, 60, 57, 51,
    56, 55, 64, 72, 92, 78, 64, 68,
    87, 69, 55, 56, 80, 109, 81, 87,
    95, 98, 103, 104, 103, 62, 77, 113,
    121, 112, 100, 120, 92, 101, 103, 99,
]

STD_CHR_DQT = [
    17, 18, 18, 24, 21, 24, 47, 26,
    26, 47, 99, 66, 56, 66, 99, 99,
    99, 99, 99, 99, 99, 99, 99, 99,
    99, 99, 99, 99, 99, 99, 99, 99,
    99, 99, 99, 99, 99, 99, 99, 99,
    99, 99, 99, 99, 99, 99, 99, 99,
    99, 99, 99, 99, 99, 99, 99, 99,
    99, 99, 99, 99, 99, 99, 99, 99,
]

# Annex K Huffman tables
DC_LUM_BITS = [0, 1, 5, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0]
DC_LUM_VALS = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]

DC_CHR_BITS = [0, 3, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0]
DC_CHR_VALS = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]

AC_LUM_BITS = [0, 2, 1, 3, 3, 2, 4, 3, 5, 5, 4, 4, 0, 0, 1, 125]
AC_LUM_VALS = [
    0x01, 0x02, 0x03, 0x00, 0x04, 0x11, 0x05, 0x12,
    0x21, 0x31, 0x41, 0x06, 0x13, 0x51, 0x61, 0x07,
    0x22, 0x71, 0x14, 0x32, 0x81, 0x91, 0xA1, 0x08,
    0x23, 0x42, 0xB1, 0xC1, 0x15, 0x52, 0xD1, 0xF0,
    0x24, 0x33, 0x62, 0x72, 0x82, 0x09, 0x0A, 0x16,
    0x17, 0x18, 0x19, 0x1A, 0x25, 0x26, 0x27, 0x28,
    0x29, 0x2A, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39,
    0x3A, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49,
    0x4A, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59,
    0x5A, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69,
    0x6A, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79,
    0x7A, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89,
    0x8A, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98,
    0x99, 0x9A, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7,
    0xA8, 0xA9, 0xAA, 0xB2, 0xB3, 0xB4, 0xB5, 0xB6,
    0xB7, 0xB8, 0xB9, 0xBA, 0xC2, 0xC3, 0xC4, 0xC5,
    0xC6, 0xC7, 0xC8, 0xC9, 0xCA, 0xD2, 0xD3, 0xD4,
    0xD5, 0xD6, 0xD7, 0xD8, 0xD9, 0xDA, 0xE1, 0xE2,
    0xE3, 0xE4, 0xE5, 0xE6, 0xE7, 0xE8, 0xE9, 0xEA,
    0xF1, 0xF2, 0xF3, 0xF4, 0xF5, 0xF6, 0xF7, 0xF8,
    0xF9, 0xFA,
]

AC_CHR_BITS = [0, 2, 1, 2, 4, 4, 3, 4, 7, 5, 4, 4, 0, 1, 2, 119]
AC_CHR_VALS = [
    0x00, 0x01, 0x02, 0x03, 0x11, 0x04, 0x05, 0x21,
    0x31, 0x06, 0x12, 0x41, 0x51, 0x07, 0x61, 0x71,
    0x13, 0x22, 0x32, 0x81, 0x08, 0x14, 0x42, 0x91,
    0xA1, 0xB1, 0xC1, 0x09, 0x23, 0x33, 0x52, 0xF0,
    0x15, 0x62, 0x72, 0xD1, 0x0A, 0x16, 0x24, 0x34,
    0xE1, 0x25, 0xF1, 0x17, 0x18, 0x19, 0x1A, 0x26,
    0x27, 0x28, 0x29, 0x2A, 0x35, 0x36, 0x37, 0x38,
    0x39, 0x3A, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48,
    0x49, 0x4A, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58,
    0x59, 0x5A, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68,
    0x69, 0x6A, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78,
    0x79, 0x7A, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87,
    0x88, 0x89, 0x8A, 0x92, 0x93, 0x94, 0x95, 0x96,
    0x97, 0x98, 0x99, 0x9A, 0xA2, 0xA3, 0xA4, 0xA5,
    0xA6, 0xA7, 0xA8, 0xA9, 0xAA, 0xB2, 0xB3, 0xB4,
    0xB5, 0xB6, 0xB7, 0xB8, 0xB9, 0xBA, 0xC2, 0xC3,
    0xC4, 0xC5, 0xC6, 0xC7, 0xC8, 0xC9, 0xCA, 0xD2,
    0xD3, 0xD4, 0xD5, 0xD6, 0xD7, 0xD8, 0xD9, 0xDA,
    0xE2, 0xE3, 0xE4, 0xE5, 0xE6, 0xE7, 0xE8, 0xE9,
    0xEA, 0xF2, 0xF3, 0xF4, 0xF5, 0xF6, 0xF7, 0xF8,
    0xF9, 0xFA,
]


def _build_huffman_lut(bits: list[int], vals: list[int]) -> dict[int, tuple[int, int]]:
    """Derive canonical JPEG Huffman (code, bit_length) pairs from DHT bits/vals."""
    lut: dict[int, tuple[int, int]] = {}
    code = 0
    idx = 0
    for length_minus_one, count in enumerate(bits):
        bit_len = length_minus_one + 1
        for _ in range(count):
            lut[vals[idx]] = (code, bit_len)
            code += 1
            idx += 1
        code <<= 1
    return lut


class _JpegBitWriter:
    """Bit-stream writer with JPEG 0xFF -> 0xFF 0x00 byte stuffing."""

    def __init__(self) -> None:
        self.buf = bytearray()
        self.acc = 0
        self.bits = 0

    def write_bits(self, value: int, length: int) -> None:
        for shift in range(length - 1, -1, -1):
            self.acc = (self.acc << 1) | ((value >> shift) & 1)
            self.bits += 1
            if self.bits == 8:
                self.buf.append(self.acc)
                if self.acc == 0xFF:
                    self.buf.append(0x00)
                self.acc = 0
                self.bits = 0

    def flush(self) -> bytes:
        if self.bits > 0:
            pad = 8 - self.bits
            self.write_bits((1 << pad) - 1, pad)
        return bytes(self.buf)


def _encode_signed_value(val: int) -> tuple[int, int]:
    if val == 0:
        return 0, 0
    mag = abs(val)
    cat = mag.bit_length()
    bits = val if val > 0 else val + (1 << cat) - 1
    return cat, bits


def _build_tiff_exif_payload(
    ifd0_tags: dict[int, tuple[int, bytes]],
    exif_tags: dict[int, tuple[int, bytes]] | None = None,
    gps_tags: dict[int, tuple[int, bytes]] | None = None,
) -> bytes:
    """Assemble a standards-compliant little-endian (II) TIFF/EXIF APP1 payload."""
    # Start building IFDs sequentially; offsets are relative to TIFF header start (byte 0).
    tiff_header_size = 8
    has_exif = bool(exif_tags)
    has_gps = bool(gps_tags)

    # Reserve slots in IFD0 for ExifIFD (0x8769) and GPSInfo (0x8825) pointers if needed
    ifd0_entries = dict(ifd0_tags)
    if has_exif:
        ifd0_entries[0x8769] = (4, b"\x00\x00\x00\x00")
    if has_gps:
        ifd0_entries[0x8825] = (4, b"\x00\x00\x00\x00")

    def _ifd_byte_size(n_entries: int) -> int:
        return 2 + n_entries * 12 + 4

    ifd0_offset = tiff_header_size
    ifd0_size = _ifd_byte_size(len(ifd0_entries))
    cursor = ifd0_offset + ifd0_size

    exif_offset = cursor if has_exif else 0
    if has_exif:
        cursor += _ifd_byte_size(len(exif_tags or {}))

    gps_offset = cursor if has_gps else 0
    if has_gps:
        cursor += _ifd_byte_size(len(gps_tags or {}))

    if has_exif:
        ifd0_entries[0x8769] = (4, struct.pack("<I", exif_offset))
    if has_gps:
        ifd0_entries[0x8825] = (4, struct.pack("<I", gps_offset))

    data_area = bytearray()

    def _pack_ifd(tag_map: dict[int, tuple[int, bytes]]) -> bytes:
        sorted_items = sorted(tag_map.items(), key=lambda kv: kv[0])
        out = bytearray(struct.pack("<H", len(sorted_items)))
        for tag_id, (ftype, payload_bytes) in sorted_items:
            if ftype == 2:
                count = len(payload_bytes)
            elif ftype == 3:
                count = len(payload_bytes) // 2
            elif ftype == 4:
                count = len(payload_bytes) // 4
            elif ftype == 5:
                count = len(payload_bytes) // 8
            else:
                count = len(payload_bytes)

            if len(payload_bytes) <= 4:
                val_field = payload_bytes.ljust(4, b"\x00")
            else:
                val_offset = cursor + len(data_area)
                data_area.extend(payload_bytes)
                if len(data_area) % 2 == 1:
                    data_area.append(0)
                val_field = struct.pack("<I", val_offset)

            out.extend(struct.pack("<HHI", tag_id, ftype, count))
            out.extend(val_field)
        out.extend(struct.pack("<I", 0))  # next IFD = 0
        return bytes(out)

    ifd0_bytes = _pack_ifd(ifd0_entries)
    exif_bytes = _pack_ifd(exif_tags) if has_exif and exif_tags else b""
    gps_bytes = _pack_ifd(gps_tags) if has_gps and gps_tags else b""

    tiff_stream = (
        b"II"
        + struct.pack("<HI", 42, ifd0_offset)
        + ifd0_bytes
        + exif_bytes
        + gps_bytes
        + bytes(data_area)
    )
    return b"Exif\x00\x00" + tiff_stream


def _seg(marker: int, payload: bytes) -> bytes:
    return b"\xff" + bytes([marker]) + struct.pack(">H", len(payload) + 2) + payload


def build_synthetic_jpeg(
    width: int = 160,
    height: int = 120,
    lum_dqt: list[int] | None = None,
    chr_dqt: list[int] | None = None,
    app1_exif_payload: bytes | None = None,
    include_jfif: bool = False,
    seed_shift: int = 0,
) -> bytes:
    """Create a valid Baseline DCT JPEG (4:4:4 blocks) with optional APP1 EXIF."""
    q_lum = lum_dqt or STD_LUM_DQT
    q_chr = chr_dqt or STD_CHR_DQT

    dc_lum_lut = _build_huffman_lut(DC_LUM_BITS, DC_LUM_VALS)
    dc_chr_lut = _build_huffman_lut(DC_CHR_BITS, DC_CHR_VALS)
    ac_lum_lut = _build_huffman_lut(AC_LUM_BITS, AC_LUM_VALS)
    ac_chr_lut = _build_huffman_lut(AC_CHR_BITS, AC_CHR_VALS)

    parts: list[bytes] = [b"\xff\xd8"]  # SOI

    if include_jfif:
        jfif_payload = b"JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00"
        parts.append(_seg(0xE0, jfif_payload))

    if app1_exif_payload is not None:
        parts.append(_seg(0xE1, app1_exif_payload))

    # DQT tables 0 (Lum) and 1 (Chr)
    parts.append(_seg(0xDB, bytes([0]) + bytes(q_lum)))
    parts.append(_seg(0xDB, bytes([1]) + bytes(q_chr)))

    # SOF0: 8-bit precision, height, width, 3 components (1x1 sampling each -> 4:4:4)
    sof0_payload = struct.pack(">BHHB", 8, height, width, 3) + bytes(
        [1, 0x11, 0, 2, 0x11, 1, 3, 0x11, 1]
    )
    parts.append(_seg(0xC0, sof0_payload))

    # DHT markers
    parts.append(_seg(0xC4, bytes([0x00]) + bytes(DC_LUM_BITS) + bytes(DC_LUM_VALS)))
    parts.append(_seg(0xC4, bytes([0x10]) + bytes(AC_LUM_BITS) + bytes(AC_LUM_VALS)))
    parts.append(_seg(0xC4, bytes([0x01]) + bytes(DC_CHR_BITS) + bytes(DC_CHR_VALS)))
    parts.append(_seg(0xC4, bytes([0x11]) + bytes(AC_CHR_BITS) + bytes(AC_CHR_VALS)))

    # SOS header
    sos_payload = bytes([3, 1, 0x00, 2, 0x11, 3, 0x11, 0x00, 0x3F, 0x00])
    parts.append(_seg(0xDA, sos_payload))

    # Encode 8x8 MCUs (simple smooth geometric pattern using quantized DC values)
    bw = _JpegBitWriter()
    cols = math.ceil(width / 8)
    rows = math.ceil(height / 8)
    prev_dc = [0, 0, 0]

    for by in range(rows):
        for bx in range(cols):
            # Compute gentle, deterministic Y/Cb/Cr DC levels (quantized by DC[0])
            y_target = int(40 * math.sin((bx + seed_shift) * 0.35) + 20 * math.cos(by * 0.35))
            cb_target = ((bx * 3 + seed_shift * 5) % 40) - 20
            cr_target = ((by * 4 + seed_shift * 3) % 40) - 20
            targets = [y_target, cb_target, cr_target]

            for comp_idx in range(3):
                dc_val = targets[comp_idx]
                diff = dc_val - prev_dc[comp_idx]
                prev_dc[comp_idx] = dc_val

                dc_lut = dc_lum_lut if comp_idx == 0 else dc_chr_lut
                ac_lut = ac_lum_lut if comp_idx == 0 else ac_chr_lut

                cat, val_bits = _encode_signed_value(diff)
                code, code_len = dc_lut[cat]
                bw.write_bits(code, code_len)
                if cat > 0:
                    bw.write_bits(val_bits, cat)

                # EOB (0x00) for all remaining 63 AC coefficients
                eob_code, eob_len = ac_lut[0x00]
                bw.write_bits(eob_code, eob_len)

    parts.append(bw.flush())
    parts.append(b"\xff\xd9")  # EOI
    return b"".join(parts)


def build_synthetic_png(width: int = 160, height: int = 120) -> bytes:
    """Create a valid RGB PNG screenshot dummy with tEXt metadata and zero EXIF."""

    def _chunk(ctype: bytes, payload: bytes) -> bytes:
        crc = zlib.crc32(ctype + payload) & 0xFFFFFFFF
        return struct.pack(">I", len(payload)) + ctype + payload + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    raw_rows = bytearray()
    for y in range(height):
        raw_rows.append(0)  # filter type 0
        for x in range(width):
            r = (x * 2) % 255
            g = (y * 2) % 255
            b = 180 if (20 <= x <= 140 and 20 <= y <= 100) else 60
            raw_rows.extend((r, g, b))

    idat = zlib.compress(bytes(raw_rows), level=6)
    text1 = b"Software\x00DummyScreenshotTool 1.0"
    text2 = b"Description\x00Synthetic non-PII screenshot sample for FORESTY MetaTriage"

    return (
        b"\x89PNG\r\n\x1a\n"
        + _chunk(b"IHDR", ihdr)
        + _chunk(b"tEXt", text1)
        + _chunk(b"tEXt", text2)
        + _chunk(b"IDAT", idat)
        + _chunk(b"IEND", b"")
    )


def _ascii(s: str) -> tuple[int, bytes]:
    return 2, s.encode("ascii") + b"\x00"


def _short(v: int) -> tuple[int, bytes]:
    return 3, struct.pack("<H", v)


def _gps_dms(deg: int, mins: int, secs_x100: int) -> tuple[int, bytes]:
    return 5, struct.pack("<IIIIII", deg, 1, mins, 1, secs_x100, 100)


def generate_baseline_and_demo(root: Path, simulate_demo: bool) -> None:
    baseline_dir = root / "evidence" / "baseline"
    baseline_dir.mkdir(parents=True, exist_ok=True)

    # Sample 1: Camera photo dummy with full 12 synthetic non-PII EXIF+GPS tags
    full_ifd0 = {
        0x010E: _ascii("Synthetic public campus landmark dummy photo (0% PII)"),
        0x010F: _ascii("FORESTY-LabCam"),
        0x0110: _ascii("DummyPhone-X1"),
        0x0112: _short(1),
        0x0131: _ascii("DummyCamOS 14.0"),
        0x0132: _ascii("2026:12:14 10:00:00"),
    }
    full_exif = {
        0x9000: (7, b"0232"),
        0x9003: _ascii("2026:12:14 10:00:00"),
        0x9004: _ascii("2026:12:14 10:00:00"),
        0xA001: _short(1),
    }
    # Synthetic public coordinates around Bandung area (no home/personal location)
    full_gps = {
        0x0001: _ascii("S"),
        0x0002: _gps_dms(6, 58, 2300),
        0x0003: _ascii("E"),
        0x0004: _gps_dms(107, 37, 5400),
    }
    sample01_bytes = build_synthetic_jpeg(
        app1_exif_payload=_build_tiff_exif_payload(full_ifd0, full_exif, full_gps),
        seed_shift=1,
    )
    (baseline_dir / "sample01_camera_dummy.jpg").write_bytes(sample01_bytes)

    # Sample 2: Lightly edited dummy photo (10 EXIF tags, no GPS)
    edited_ifd0 = {
        0x010E: _ascii("Synthetic lightly edited dummy image (0% PII)"),
        0x010F: _ascii("FORESTY-LabCam"),
        0x0110: _ascii("DummyPhone-X1"),
        0x0112: _short(1),
        0x0131: _ascii("DummyEditor 2.0"),
        0x0132: _ascii("2026:12:14 10:15:00"),
    }
    edited_exif = {
        0x9000: (7, b"0232"),
        0x9003: _ascii("2026:12:14 10:00:00"),
        0x9004: _ascii("2026:12:14 10:15:00"),
        0xA001: _short(1),
    }
    sample02_bytes = build_synthetic_jpeg(
        app1_exif_payload=_build_tiff_exif_payload(edited_ifd0, edited_exif, None),
        seed_shift=4,
    )
    (baseline_dir / "sample02_edited_dummy.jpg").write_bytes(sample02_bytes)

    # Sample 3: PNG screenshot dummy (no EXIF, tEXt metadata only)
    sample03_bytes = build_synthetic_png()
    (baseline_dir / "sample03_screenshot_dummy.png").write_bytes(sample03_bytes)

    # Ensure real-experiment folders exist
    for mode in (
        "wa_standard",
        "wa_hd",
        "wa_document",
        "telegram_photo",
        "telegram_file",
        "gmail_attachment",
    ):
        (root / "evidence" / "transmitted" / mode).mkdir(parents=True, exist_ok=True)

    print(f"[OK] Generated 3 synthetic baseline dummy images in {baseline_dir}")

    if simulate_demo:
        demo_root = root / "evidence" / "demo_simulated"
        sim_doc = demo_root / "sim_document_mode"
        sim_chat = demo_root / "sim_chat_compressed"
        sim_partial = demo_root / "sim_partial_strip"
        for d in (sim_doc, sim_chat, sim_partial):
            d.mkdir(parents=True, exist_ok=True)

        # 1) sim_document_mode: byte-identical copies
        for fname in (
            "sample01_camera_dummy.jpg",
            "sample02_edited_dummy.jpg",
            "sample03_screenshot_dummy.png",
        ):
            shutil.copy2(baseline_dir / fname, sim_doc / fname)

        # 2) sim_chat_compressed: re-encoded JPEG (higher DQT compression, stripped APP1, JFIF added)
        reencoded_lum = [min(255, q * 2) for q in STD_LUM_DQT]
        reencoded_chr = [min(255, q * 2) for q in STD_CHR_DQT]
        (sim_chat / "sample01_camera_dummy.jpg").write_bytes(
            build_synthetic_jpeg(
                width=128,
                height=96,
                lum_dqt=reencoded_lum,
                chr_dqt=reencoded_chr,
                app1_exif_payload=None,
                include_jfif=True,
                seed_shift=1,
            )
        )
        (sim_chat / "sample02_edited_dummy.jpg").write_bytes(
            build_synthetic_jpeg(
                width=128,
                height=96,
                lum_dqt=reencoded_lum,
                chr_dqt=reencoded_chr,
                app1_exif_payload=None,
                include_jfif=True,
                seed_shift=4,
            )
        )
        # Re-encoded JPEG conversion of screenshot (typical chat behavior)
        (sim_chat / "sample03_screenshot_dummy.jpg").write_bytes(
            build_synthetic_jpeg(
                width=128,
                height=96,
                lum_dqt=reencoded_lum,
                chr_dqt=reencoded_chr,
                app1_exif_payload=None,
                include_jfif=True,
                seed_shift=7,
            )
        )

        # 3) sim_partial_strip: retains 4/12 basic orientation/colorspace/exifversion tags (33.3% MRR)
        partial_ifd0 = {
            0x0112: _short(1),
            0x0131: _ascii("PlatformSanitizer"),
        }
        partial_exif = {
            0x9000: (7, b"0232"),
            0xA001: _short(1),
        }
        (sim_partial / "sample01_camera_dummy.jpg").write_bytes(
            build_synthetic_jpeg(
                app1_exif_payload=_build_tiff_exif_payload(partial_ifd0, partial_exif, None),
                include_jfif=True,
                seed_shift=1,
            )
        )
        print(f"[OK] Generated clearly labeled synthetic demo corpus in {demo_root}")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Generate 0% PII synthetic dummy images for MetaTriage."
    )
    parser.add_argument(
        "--root",
        default=".",
        help="Project root directory (default: current directory).",
    )
    parser.add_argument(
        "--simulate-demo",
        action="store_true",
        help="Also populate evidence/demo_simulated/ for offline PoC self-testing.",
    )
    args = parser.parse_args()
    generate_baseline_and_demo(Path(args.root).resolve(), args.simulate_demo)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
