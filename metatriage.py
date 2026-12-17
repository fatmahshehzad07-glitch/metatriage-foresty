"""MetaTriage CLI: Dual-Layer Digital Forensics & Passive OSINT Triage Tool.

Usage:
    python metatriage.py init-baseline --dir evidence/baseline --out results/baseline_manifest.json
    python metatriage.py analyze --baseline results/baseline_manifest.json --transmitted evidence/transmitted --out-dir results
    python metatriage.py inspect evidence/baseline/sample01_camera_dummy.jpg
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from src.forensic_parser import analyze_image_file
from src.triage_engine import (
    analyze_transmitted_corpus,
    build_baseline_manifest,
    format_ascii_table,
)


def cmd_init_baseline(args: argparse.Namespace) -> int:
    manifest = build_baseline_manifest(Path(args.dir), Path(args.out))
    ro_label = "YA (file asli tidak berubah)" if manifest["all_read_only_verified"] else "TIDAK"
    print(f"[OK] Manifest baseline tersimpan: {args.out}")
    print(f"     Jumlah sampel terindeks  : {manifest['sample_count']}")
    print(f"     Verifikasi read-only     : {ro_label}")
    for s in manifest["samples"]:
        exif_count = len(s.get("key_exif_tags", {}))
        print(
            f"     - {s['filename']} ({s['format']}, {s['width']}x{s['height']}, "
            f"{s['file_size_bytes']} B, tag EXIF={exif_count}, sha256={s['sha256'][:12]}...)"
        )
    return 0


def cmd_analyze(args: argparse.Namespace) -> int:
    result = analyze_transmitted_corpus(
        Path(args.baseline), Path(args.transmitted), Path(args.out_dir)
    )
    ro_label = "YA (aman, tidak mengubah file)" if result["all_read_only_verified"] else "TIDAK"
    print("=== MetaTriage: Hasil Analisis Forensik & Triase OSINT ===")
    print(format_ascii_table(result["rows"]))
    print("")
    print(f"[OK] Verifikasi read-only (Chain of Custody) : {ro_label}")
    print(f"[OK] Laporan CSV        : {result['csv_path']}")
    print(f"[OK] Ringkasan Markdown : {result['md_path']}")
    print(f"[OK] Log Audit          : {result['audit_path']}")
    if result["unmatched_files"]:
        print(
            "[PERINGATAN] File berikut belum cocok namanya dengan baseline: "
            + ", ".join(result["unmatched_files"])
        )
    return 0


def cmd_inspect(args: argparse.Namespace) -> int:
    info = analyze_image_file(Path(args.image))
    exif_tags = info.get("key_exif_tags", {})
    png_text = info.get("png_text_metadata", {})
    ro_label = "YA" if info["read_only_verified"] else "TIDAK"

    print(f"Nama File               : {info['filename']}")
    print(f"Format & Resolusi       : {info['format']} ({info['width']}x{info['height']})")
    print(f"Ukuran File (byte)      : {info['file_size_bytes']}")
    print(f"Hash SHA-256            : {info['sha256']}")
    print(f"Verifikasi Read-Only    : {ro_label}")
    print(f"Segmen/Chunk Biner      : {', '.join(info['markers'])}")
    if info["format"] == "JPEG":
        app1_label = "ADA" if info["has_app1_exif"] else "TIDAK ADA"
        print(f"Segmen EXIF (APP1)      : {app1_label}")
        print(f"Sidik Jari Kompresi DQT : {info['dqt_fingerprint']}")
    print(f"Tag EXIF Kunci Terbaca ({len(exif_tags)}/12):")
    if exif_tags:
        for k, v in exif_tags.items():
            print(f"  - {k}: {v}")
    else:
        print("  (tidak ada)")
    if png_text:
        print("Metadata Teks PNG:")
        for k, v in png_text.items():
            print(f"  - {k}: {v}")

    if len(exif_tags) >= 8:
        rec = "CUKUP FORENSIK"
    elif len(exif_tags) > 0:
        rec = "KOROBORASI PARSIAL"
    else:
        rec = "WAJIB FALLBACK OSINT"
    print(f"Rekomendasi Jalur Triase: {rec}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="metatriage",
        description="FORESTY Mini Riset: Dual-Layer Digital Image Forensic & Passive OSINT Triage CLI",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser(
        "init-baseline", help="Index baseline dummy images read-only into a manifest."
    )
    p_init.add_argument(
        "--dir",
        default="evidence/baseline",
        help="Directory containing original dummy baseline images.",
    )
    p_init.add_argument(
        "--out",
        default="results/baseline_manifest.json",
        help="Output JSON manifest path.",
    )
    p_init.set_defaults(func=cmd_init_baseline)

    p_ana = sub.add_parser(
        "analyze", help="Compare transmitted platform folders against baseline manifest."
    )
    p_ana.add_argument(
        "--baseline",
        default="results/baseline_manifest.json",
        help="Path to baseline_manifest.json.",
    )
    p_ana.add_argument(
        "--transmitted",
        default="evidence/transmitted",
        help="Root directory containing per-platform transmitted subfolders.",
    )
    p_ana.add_argument(
        "--out-dir",
        default="results",
        help="Directory to write triage_report.csv, triage_summary.md, and audit_log.json.",
    )
    p_ana.set_defaults(func=cmd_analyze)

    p_insp = sub.add_parser(
        "inspect", help="Inspect a single image file read-only (hash, markers, EXIF)."
    )
    p_insp.add_argument("image", help="Path to JPEG or PNG image.")
    p_insp.set_defaults(func=cmd_inspect)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except Exception as exc:  # noqa: BLE001
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
