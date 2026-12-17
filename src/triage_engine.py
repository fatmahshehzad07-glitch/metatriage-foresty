"""Comparative metric engine and Dual-Layer Triage decision logic.

Implements:
- Baseline manifest generation (read-only chain of custody)
- Cross-platform comparison (HIP, MRR, Size/Resolution Delta, APP1/DQT status)
- Dual-Layer Triage Decision Engine (Digital Forensics -> Passive OSINT Fallback)
- CSV, Markdown, and JSON audit log exports
"""

from __future__ import annotations

import csv
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .forensic_parser import KEY_EXIF_TAGS, analyze_image_file

SUPPORTED_EXTENSIONS = {".jpg", ".jpeg", ".png"}


def _is_supported_image(path: Path) -> bool:
    return path.is_file() and path.suffix.lower() in SUPPORTED_EXTENSIONS


def build_baseline_manifest(baseline_dir: Path, out_path: Path) -> dict[str, Any]:
    """Scan baseline directory read-only and write baseline_manifest.json."""
    if not baseline_dir.exists() or not baseline_dir.is_dir():
        raise FileNotFoundError(f"Baseline directory not found: {baseline_dir}")

    images = sorted(
        (p for p in baseline_dir.iterdir() if _is_supported_image(p)),
        key=lambda p: p.name.lower(),
    )
    if not images:
        raise ValueError(f"No JPEG/PNG files found in {baseline_dir}")

    samples: list[dict[str, Any]] = []
    for img_path in images:
        samples.append(analyze_image_file(img_path))

    manifest = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "baseline_dir": str(baseline_dir.resolve()),
        "key_exif_tag_schema": list(KEY_EXIF_TAGS),
        "sample_count": len(samples),
        "all_read_only_verified": all(s["read_only_verified"] for s in samples),
        "samples": samples,
    }

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return manifest


def _match_baseline_sample(
    transmitted_stem: str, baseline_samples: list[dict[str, Any]]
) -> dict[str, Any] | None:
    """Match transmitted filename stem to its baseline sample using longest prefix."""
    tx_lower = transmitted_stem.lower()
    # Exact stem match first
    for sample in baseline_samples:
        if sample["stem"].lower() == tx_lower:
            return sample

    # Longest stem prefix match (handles e.g. sample01_camera_dummy_wa_std.jpg)
    candidates = [
        sample
        for sample in baseline_samples
        if tx_lower.startswith(sample["stem"].lower())
    ]
    if candidates:
        return max(candidates, key=lambda s: len(s["stem"]))
    return None


def _compute_mrr(
    base_tags: dict[str, Any], tx_tags: dict[str, Any]
) -> tuple[int, int, float | None, list[str], list[str]]:
    """Calculate Metadata Retention Rate (MRR%) against baseline key EXIF tags."""
    base_keys = [k for k in KEY_EXIF_TAGS if k in base_tags]
    if not base_keys:
        return 0, 0, None, [], []

    retained = [k for k in base_keys if k in tx_tags and tx_tags[k] == base_tags[k]]
    # Also count keys present even if platform normalized formatting (e.g. Software/Orientation)
    retained_keys = [k for k in base_keys if k in tx_tags]
    stripped_keys = [k for k in base_keys if k not in tx_tags]
    mrr = round((len(retained_keys) / len(base_keys)) * 100.0, 1)
    # Keep exact match count noted if needed; MRR measures tag presence retention
    _ = retained
    return len(base_keys), len(retained_keys), mrr, retained_keys, stripped_keys


def _decide_triage_layer(
    hip_status: str, mrr_percent: float | None
) -> tuple[str, str]:
    """Terapkan aturan keputusan Dual-Layer Triage."""
    if hip_status == "UTUH" or (mrr_percent is not None and mrr_percent >= 70.0):
        return (
            "CUKUP FORENSIK",
            "Hash/metadata EXIF utuh; cukup diverifikasi secara Digital Forensics lokal, Passive OSINT opsional.",
        )
    if mrr_percent is not None and 0.0 < mrr_percent < 70.0:
        return (
            "KOROBORASI PARSIAL",
            "Sebagian metadata EXIF tersisa; cocokkan sisa metadata dengan verifikasi Passive OSINT.",
        )
    return (
        "WAJIB FALLBACK OSINT",
        "Metadata EXIF hilang total (MRR 0%) atau tanpa EXIF; lanjutkan ke checklist Passive OSINT.",
    )


def analyze_transmitted_corpus(
    manifest_path: Path, transmitted_root: Path, out_dir: Path
) -> dict[str, Any]:
    """Compare all transmitted platform samples against baseline and export reports."""
    if not manifest_path.exists():
        raise FileNotFoundError(f"Baseline manifest not found: {manifest_path}")
    if not transmitted_root.exists() or not transmitted_root.is_dir():
        raise FileNotFoundError(f"Transmitted root directory not found: {transmitted_root}")

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    baseline_samples: list[dict[str, Any]] = manifest.get("samples", [])
    if not baseline_samples:
        raise ValueError("Baseline manifest contains no samples.")

    mode_dirs = sorted(
        (d for d in transmitted_root.iterdir() if d.is_dir()),
        key=lambda d: d.name.lower(),
    )
    if not mode_dirs:
        raise ValueError(f"No platform mode subfolders found inside {transmitted_root}")

    rows: list[dict[str, Any]] = []
    audit_entries: list[dict[str, Any]] = []
    unmatched_files: list[str] = []

    for sample in baseline_samples:
        audit_entries.append(
            {
                "role": "baseline",
                "platform_mode": "baseline",
                "filename": sample["filename"],
                "sha256_before": sample["sha256"],
                "sha256_after": sample["sha256_after"],
                "read_only_verified": sample["read_only_verified"],
            }
        )

    for mode_dir in mode_dirs:
        mode_name = mode_dir.name
        mode_images = sorted(
            (p for p in mode_dir.iterdir() if _is_supported_image(p)),
            key=lambda p: p.name.lower(),
        )
        for img_path in mode_images:
            tx_info = analyze_image_file(img_path)
            audit_entries.append(
                {
                    "role": "transmitted",
                    "platform_mode": mode_name,
                    "filename": tx_info["filename"],
                    "sha256_before": tx_info["sha256"],
                    "sha256_after": tx_info["sha256_after"],
                    "read_only_verified": tx_info["read_only_verified"],
                }
            )

            base = _match_baseline_sample(tx_info["stem"], baseline_samples)
            if base is None:
                unmatched_files.append(f"{mode_name}/{tx_info['filename']}")
                continue

            hip_status = "UTUH" if tx_info["sha256"] == base["sha256"] else "BERUBAH"
            base_count, tx_count, mrr_percent, retained_tags, stripped_tags = _compute_mrr(
                base.get("key_exif_tags", {}), tx_info.get("key_exif_tags", {})
            )

            base_size = base["file_size_bytes"]
            tx_size = tx_info["file_size_bytes"]
            size_delta_pct = (
                round(((tx_size - base_size) / base_size) * 100.0, 1)
                if base_size > 0
                else 0.0
            )

            base_res = f"{base.get('width')}x{base.get('height')}"
            tx_res = f"{tx_info.get('width')}x{tx_info.get('height')}"
            resolution_changed = base_res != tx_res

            if base["format"] == "JPEG" and tx_info["format"] == "JPEG":
                if base["has_app1_exif"]:
                    app1_status = "UTUH" if tx_info["has_app1_exif"] else "TERHAPUS"
                else:
                    app1_status = "TIDAK BERLAKU"

                if base.get("dqt_fingerprint") and tx_info.get("dqt_fingerprint"):
                    dqt_status = (
                        "IDENTIK"
                        if base["dqt_fingerprint"] == tx_info["dqt_fingerprint"]
                        else "KOMPRESI ULANG"
                    )
                else:
                    dqt_status = "TIDAK BERLAKU"
            else:
                app1_status = "TIDAK BERLAKU"
                dqt_status = "TIDAK BERLAKU"

            triage_decision, triage_rationale = _decide_triage_layer(
                hip_status, mrr_percent
            )

            rows.append(
                {
                    "platform_mode": mode_name,
                    "baseline_file": base["filename"],
                    "transmitted_file": tx_info["filename"],
                    "format": f"{base['format']}->{tx_info['format']}",
                    "hip_status": hip_status,
                    "base_size_bytes": base_size,
                    "tx_size_bytes": tx_size,
                    "size_delta_percent": size_delta_pct,
                    "base_resolution": base_res,
                    "tx_resolution": tx_res,
                    "resolution_changed": resolution_changed,
                    "base_exif_tags": base_count,
                    "tx_exif_tags": tx_count,
                    "mrr_percent": mrr_percent,
                    "app1_exif_status": app1_status,
                    "dqt_status": dqt_status,
                    "triage_decision": triage_decision,
                    "triage_rationale": triage_rationale,
                    "retained_tags": retained_tags,
                    "stripped_tags": stripped_tags,
                    "base_sha256_short": base["sha256"][:12],
                    "tx_sha256_short": tx_info["sha256"][:12],
                }
            )

    out_dir.mkdir(parents=True, exist_ok=True)
    csv_path = out_dir / "triage_report.csv"
    md_path = out_dir / "triage_summary.md"
    audit_path = out_dir / "audit_log.json"

    _write_csv_report(rows, csv_path)
    _write_markdown_summary(rows, unmatched_files, manifest, transmitted_root, md_path)

    all_ro = all(entry["read_only_verified"] for entry in audit_entries)
    audit_payload = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "baseline_manifest": str(manifest_path.resolve()),
        "transmitted_root": str(transmitted_root.resolve()),
        "total_files_audited": len(audit_entries),
        "all_read_only_verified": all_ro,
        "unmatched_files": unmatched_files,
        "entries": audit_entries,
    }
    audit_path.write_text(json.dumps(audit_payload, indent=2), encoding="utf-8")

    return {
        "rows": rows,
        "unmatched_files": unmatched_files,
        "all_read_only_verified": all_ro,
        "csv_path": csv_path,
        "md_path": md_path,
        "audit_path": audit_path,
    }


def _write_csv_report(rows: list[dict[str, Any]], csv_path: Path) -> None:
    fieldnames = [
        "platform_mode",
        "baseline_file",
        "transmitted_file",
        "format",
        "hip_status",
        "base_size_bytes",
        "tx_size_bytes",
        "size_delta_percent",
        "base_resolution",
        "tx_resolution",
        "resolution_changed",
        "base_exif_tags",
        "tx_exif_tags",
        "mrr_percent",
        "app1_exif_status",
        "dqt_status",
        "triage_decision",
        "retained_tags",
        "stripped_tags",
        "base_sha256_short",
        "tx_sha256_short",
    ]
    with csv_path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        for row in rows:
            serializable = dict(row)
            serializable["mrr_percent"] = (
                "N/A" if row["mrr_percent"] is None else row["mrr_percent"]
            )
            serializable["retained_tags"] = ";".join(row["retained_tags"])
            serializable["stripped_tags"] = ";".join(row["stripped_tags"])
            writer.writerow({k: serializable[k] for k in fieldnames})


def _write_markdown_summary(
    rows: list[dict[str, Any]],
    unmatched_files: list[str],
    manifest: dict[str, Any],
    transmitted_root: Path,
    md_path: Path,
) -> None:
    lines: list[str] = [
        "# Ringkasan Analisis Triase Forensik & Passive OSINT (MetaTriage)",
        "",
        f"- **Waktu Analisis (UTC):** `{datetime.now(timezone.utc).isoformat()}`",
        f"- **Jumlah Sampel Asli (Baseline):** {manifest.get('sample_count', 0)}",
        f"- **Folder Data Terkirim:** `{transmitted_root.resolve()}`",
        f"- **Total Perbandingan Cocok:** {len(rows)}",
        "",
        "## 1. Perbandingan Forensik Lintas Platform per Berkas",
        "",
        "| Mode Kirim | Nama File | Hash (SHA-256) | Perubahan Ukuran | Resolusi | MRR (%) | EXIF APP1 | Kompresi DQT | Keputusan Triase |",
        "|---|---|---|---:|---|---:|---|---|---|",
    ]

    for r in rows:
        mrr_str = "N/A" if r["mrr_percent"] is None else f"{r['mrr_percent']:.1f}%"
        lines.append(
            f"| `{r['platform_mode']}` | `{r['transmitted_file']}` | **{r['hip_status']}** "
            f"| {r['size_delta_percent']:+.1f}% | {r['tx_resolution']} | {mrr_str} "
            f"| {r['app1_exif_status']} | {r['dqt_status']} | `{r['triage_decision']}` |"
        )

    # Ringkasan per mode pengiriman
    by_mode: dict[str, list[dict[str, Any]]] = {}
    for r in rows:
        by_mode.setdefault(r["platform_mode"], []).append(r)

    lines.extend(
        [
            "",
            "## 2. Ringkasan Rata-Rata per Mode Pengiriman",
            "",
            "| Mode Kirim | Jumlah Sampel | Hash Utuh | Rata-Rata MRR (%) | Rata-Rata Perubahan Ukuran | Keputusan Dominan |",
            "|---|---:|---:|---:|---:|---|",
        ]
    )
    for mode, items in by_mode.items():
        intact_count = sum(1 for i in items if i["hip_status"] == "UTUH")
        mrr_vals = [i["mrr_percent"] for i in items if i["mrr_percent"] is not None]
        avg_mrr = f"{sum(mrr_vals)/len(mrr_vals):.1f}%" if mrr_vals else "N/A"
        avg_delta = sum(i["size_delta_percent"] for i in items) / len(items)
        decisions = [i["triage_decision"] for i in items]
        dominant = max(set(decisions), key=decisions.count)
        lines.append(
            f"| `{mode}` | {len(items)} | {intact_count}/{len(items)} | {avg_mrr} | {avg_delta:+.1f}% | `{dominant}` |"
        )

    fallback_items = [r for r in rows if r["triage_decision"] != "CUKUP FORENSIK"]
    lines.extend(["", "## 3. Daftar Periksa (Checklist) Verifikasi Passive OSINT", ""])
    if not fallback_items:
        lines.append(
            "Seluruh berkas mempertahankan integritas forensik yang memadai (`CUKUP FORENSIK`)."
        )
    else:
        lines.append(
            "Berkas berikut kehilangan metadata forensik (`MRR < 70%` atau screenshot tanpa EXIF) "
            "sehingga wajib diverifikasi secara **Passive OSINT** tanpa berinteraksi dengan target pihak ketiga:"
        )
        lines.append("")
        for item in fallback_items:
            mrr_str = "N/A" if item["mrr_percent"] is None else f"{item['mrr_percent']:.1f}%"
            lines.extend(
                [
                    f"### `{item['platform_mode']}/{item['transmitted_file']}` "
                    f"(`{item['triage_decision']}`, MRR={mrr_str}, DQT={item['dqt_status']})",
                    f"- **Kunci Integritas SHA-256:** Catat awalan hash `{item['tx_sha256_short']}...` sebelum melakukan pengecekan eksternal.",
                    "- **Langkah 1 (Reverse Image Search):** Cek gambar di mesin pencari publik (Google Lens / TinEye / Yandex) untuk memastikan apakah gambar benar-benar baru atau unggahan ulang dari internet.",
                    "- **Langkah 2 (Verifikasi Petunjuk Visual & Lokasi Publik):** Amati petunjuk publik yang terlihat (papan nama, bentuk bangunan, kondisi sekitar) lalu cocokkan dengan peta terbuka (Google Maps / Street View) tanpa menargetkan data pribadi.",
                    "- **Langkah 3 (Pencocokan Konteks Sumber Terbuka):** Bandingkan klaim waktu atau peristiwa pada gambar dengan pengumuman resmi atau arsip berita terbuka.",
                    "",
                ]
            )

    if unmatched_files:
        lines.extend(["## 4. Berkas Tidak Cocok dengan Baseline", ""])
        for u in unmatched_files:
            lines.append(f"- `{u}`")

    md_path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def format_ascii_table(rows: list[dict[str, Any]]) -> str:
    """Format tabel ringkas berbahasa Indonesia untuk tampilan terminal dan demo video."""
    if not rows:
        return "(Belum ada file pembanding di folder transmitted. Masukkan hasil unduhan dari WA/Telegram/Gmail terlebih dahulu.)"

    headers = [
        "Mode Kirim",
        "Nama File",
        "Hash",
        "Ukuran",
        "MRR",
        "EXIF APP1",
        "Kompresi DQT",
        "Keputusan Triase",
    ]
    table_rows: list[list[str]] = []
    for r in rows:
        mrr_str = "N/A" if r["mrr_percent"] is None else f"{r['mrr_percent']:.1f}%"
        table_rows.append(
            [
                r["platform_mode"],
                r["transmitted_file"],
                r["hip_status"],
                f"{r['size_delta_percent']:+.1f}%",
                mrr_str,
                r["app1_exif_status"],
                r["dqt_status"],
                r["triage_decision"],
            ]
        )

    widths = [
        max(len(h), *(len(row[i]) for row in table_rows))
        for i, h in enumerate(headers)
    ]

    def _fmt(cols: list[str]) -> str:
        return " | ".join(col.ljust(widths[i]) for i, col in enumerate(cols))

    sep = "-+-".join("-" * w for w in widths)
    out = [_fmt(headers), sep]
    out.extend(_fmt(r) for r in table_rows)
    return "\n".join(out)
