# MetaTriage — Dual-Layer Digital Image Forensic & Passive OSINT Triage

Proof-of-Concept (PoC) untuk tahap **Mini Riset Open Recruitment Study Group FORESTY 2026/2027 (Level 2: Continuation / Independent Track)**.

## Tujuan & Ruang Lingkup
Proyek ini mengevaluasi ketahanan integritas hash (`SHA-256`), struktur biner JPEG (`APP1/EXIF`, `APP0/JFIF`, `DQT`), dan metadata EXIF lintas mode pengiriman gambar digital, lalu menghubungkannya ke alur **Dual-Layer Triage**:
1. **Lapis 1 — Digital Forensics (Otomatis, Read-Only, Lokal):** Memeriksa integritas SHA-256 (*chain of custody* read-only), mem-parsing marker biner JPEG dan tag TIFF/EXIF/GPS (serta chunk PNG) secara mandiri menggunakan Python 3.12 *standard library*, lalu menghitung:
   - **HIP (*Hash Integrity Preservation*):** `INTACT` vs `MODIFIED`
   - **MRR (*Metadata Retention Rate*):** `%` tag EXIF kunci yang bertahan (dari 12 tag forensik)
   - **Size & Resolution Delta:** Perubahan ukuran file dan dimensi piksel
   - **APP1 & DQT Status:** Deteksi penghapusan segmen EXIF dan *re-encoding* tabel kuantisasi `DQT`
2. **Lapis 2 — Guided Passive OSINT Fallback:** Ketika `MRR < 70%` atau bukti tidak membawa EXIF (`OSINT-FALLBACK-REQUIRED`), alat secara otomatis menghasilkan daftar periksa verifikasi **Passive OSINT** yang etis (*reverse image search*, pencocokan petunjuk visual publik, dan verifikasi konteks terbuka) tanpa melakukan *scraping* atau *scanning* aktif.

---

## Struktur Proyek
```text
foresty-mini-riset/
├── metatriage.py                 # CLI utama (init-baseline, analyze, inspect)
├── generate_dummy_samples.py     # Generator sampel uji 0% PII (+ opsi --simulate-demo)
├── src/
│   ├── __init__.py
│   ├── forensic_parser.py        # Parser biner SHA-256, JPEG (SOF/DQT/APP1), TIFF/EXIF/GPS, PNG
│   └── triage_engine.py          # Kalkulator metrik, Dual-Layer Decision Engine, ekspor CSV/MD/JSON
├── evidence/
│   ├── baseline/                 # Sampel gambar asli buatan sendiri (0% PII)
│   └── transmitted/              # Folder hasil unduhan per mode platform
│       ├── wa_standard/
│       ├── wa_hd/
│       ├── wa_document/
│       ├── telegram_photo/
│       ├── telegram_file/
│       └── gmail_attachment/
└── results/                      # Output manifest, triage_report.csv, triage_summary.md, audit_log.json
```

---

## Cara Menjalankan (Python 3.12 murni, tanpa `pip install`)

### A. Demo Self-Test Offline (Simulasi Terlabel)
```powershell
python generate_dummy_samples.py --simulate-demo
python metatriage.py init-baseline --dir evidence/baseline --out results/demo_baseline_manifest.json
python metatriage.py analyze --baseline results/demo_baseline_manifest.json --transmitted evidence/demo_simulated --out-dir results/demo_run
python metatriage.py inspect evidence/baseline/sample01_camera_dummy.jpg
```

### B. Eksperimen Nyata 15 Menit (Data untuk Bagian 4 & 5 Dokumen Mini Riset)
1. **Siapkan sampel dummy (0% PII):** Pakai 3 sampel dari `evidence/baseline/` (atau foto objek publik/kampus milik sendiri tanpa wajah/alamat rumah).
2. **Rekam baseline:**
   ```powershell
   python metatriage.py init-baseline --dir evidence/baseline --out results/baseline_manifest.json
   ```
3. **Kirim ke akun sendiri & unduh ulang** ke folder masing-masing di `evidence/transmitted/` (gunakan nama file awalan yang sama dengan baseline, misalnya `sample01_camera_dummy.jpg`):
   - `wa_standard/` (WhatsApp foto biasa)
   - `wa_hd/` (WhatsApp foto HD)
   - `wa_document/` (WhatsApp kirim sebagai Document)
   - `telegram_photo/` (Telegram kirim sebagai Photo terkompresi)
   - `telegram_file/` (Telegram kirim sebagai File tanpa kompresi)
   - `gmail_attachment/` (Gmail lampiran)
4. **Jalankan analisis komparatif:**
   ```powershell
   python metatriage.py analyze --baseline results/baseline_manifest.json --transmitted evidence/transmitted --out-dir results
   ```
5. Buka `results/triage_summary.md`, `results/triage_report.csv`, dan `results/audit_log.json` untuk dimasukkan ke dokumen Mini Riset.

---

## Kepatuhan Security Guidelines & Etika
- **100% Lokal & Read-Only:** Analisis tidak memodifikasi file bukti (`sha256_before == sha256_after` tercatat di `audit_log.json`).
- **0% Data Pribadi (PII):** Hanya menggunakan gambar *dummy* sintetis atau objek publik milik sendiri.
- **Strictly Passive OSINT:** Tidak ada *active scanning*, *scraping*, eksploitasi, maupun interaksi dengan sistem pihak ketiga atau infrastruktur kampus.
