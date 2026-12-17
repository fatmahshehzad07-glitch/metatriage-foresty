# MetaTriage: Analisis Hilangnya Metadata EXIF Gambar untuk Triase Forensik

Proof-of-Concept (PoC) untuk tahap **Mini Riset Open Recruitment Study Group FORESTY 2026/2027 (Level 2: Continuation Track - Digital Forensics)**.

## Tujuan & Ruang Lingkup

Proyek ini mengevaluasi ketahanan integritas hash SHA-256, struktur biner JPEG (APP1/EXIF, APP0/JFIF, DQT), dan metadata EXIF lintas mode pengiriman gambar di aplikasi pesan instan, lalu menghubungkannya ke alur triase dua lapis:

1. **Lapis 1: Digital Forensics (Otomatis, Read-Only, Lokal):** Memeriksa integritas SHA-256 secara read-only, membaca marker biner JPEG dan tag TIFF/EXIF/GPS (serta chunk PNG) secara mandiri memakai Python 3.12 standard library, lalu menghitung:  
   \- **HIP (Hash Integrity Preservation):** UTUH atau BERUBAH  
   \- **MRR (Metadata Retention Rate):** Persentase tag EXIF kunci yang bertahan dari 12 tag utama  
   \- **Perubahan Ukuran & Resolusi:** Selisih ukuran file dan dimensi piksel  
   \- **Status APP1 & DQT:** Deteksi penghapusan segmen EXIF dan kompresi ulang tabel kuantisasi DQT
2. **Lapis 2: Panduan Passive OSINT Fallback:** Ketika MRR di bawah 70% atau gambar tidak membawa EXIF (status WAJIB FALLBACK OSINT), alat secara otomatis menghasilkan daftar periksa verifikasi Passive OSINT (reverse image search, pencocokan petunjuk visual publik, dan verifikasi konteks terbuka) tanpa melakukan scraping atau scanning aktif.

## Struktur Proyek

| Berkas / Folder | Fungsi |
|---|---|
| **metatriage.py** | Program CLI utama (init-baseline, analyze, inspect) |
| **generate_dummy_samples.py** | Generator 3 sampel gambar dummy bebas data pribadi (0% PII) |
| **src/forensic_parser.py** | Parser biner native SHA-256, JPEG (SOF0/DQT/APP1), TIFF/EXIF/GPS, dan PNG |
| **src/triage_engine.py** | Kalkulator metrik HIP/MRR, mesin keputusan triase, dan ekspor CSV/MD/JSON |
| **evidence/baseline/** | 3 sampel gambar dummy asli (0% PII) |
| **evidence/transmitted/** | 12 file hasil kirim nyata (wa_document, wa_standard, telegram_file, telegram_photo) |
| **results/** | Hasil manifest, triage_report.csv, triage_summary.md, dan audit_log.json |

## Cara Menjalankan (Python 3.12 Murni, Tanpa Install Library Luar)

1. **Inisialisasi baseline dari gambar asli:**  
   python metatriage.py init-baseline --dir evidence/baseline --out results/baseline_manifest.json
2. **Analisis perbandingan gambar hasil kirim lintas mode:**  
   python metatriage.py analyze --baseline results/baseline_manifest.json --transmitted evidence/transmitted --out-dir results
3. **Inspeksi detail satu berkas gambar (EXIF & sidik jari DQT):**  
   python metatriage.py inspect evidence/baseline/sample01_camera_dummy.jpg
4. Buka file **results/triage_summary.md**, **results/triage_report.csv**, dan **results/audit_log.json** untuk melihat ringkasan lengkap dan checklist Passive OSINT.

## Kepatuhan Security Guidelines & Etika

\- **100% Lokal & Read-Only:** Analisis tidak mengubah file bukti (sha256_before == sha256_after tercatat otomatis di results/audit_log.json).  
\- **0% Data Pribadi (PII):** Seluruh pengujian hanya menggunakan 3 gambar dummy sintetis dengan koordinat lokasi umum buatan.  
\- **Strictly Passive OSINT:** Tidak ada active scanning, scraping otomatis, maupun pengujian terhadap sistem kampus atau publik.
