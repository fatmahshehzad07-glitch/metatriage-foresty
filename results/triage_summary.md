# Ringkasan Analisis Triase Forensik & Passive OSINT (MetaTriage)

- **Waktu Analisis (UTC):** `2026-12-16T05:21:06.501613+00:00`
- **Jumlah Sampel Asli (Baseline):** 3
- **Folder Data Terkirim:** `D:\mini riset foresty 2026\evidence\transmitted`
- **Total Perbandingan Cocok:** 12

## 1. Perbandingan Forensik Lintas Platform per Berkas

| Mode Kirim | Nama File | Hash (SHA-256) | Perubahan Ukuran | Resolusi | MRR (%) | EXIF APP1 | Kompresi DQT | Keputusan Triase |
|---|---|---|---:|---|---:|---|---|---|
| `telegram_file` | `sample01_camera_dummy.jpg` | **UTUH** | +0.0% | 160x120 | 100.0% | UTUH | IDENTIK | `CUKUP FORENSIK` |
| `telegram_file` | `sample02_edited_dummy.jpg` | **UTUH** | +0.0% | 160x120 | 100.0% | UTUH | IDENTIK | `CUKUP FORENSIK` |
| `telegram_file` | `sample03_screenshot_dummy.png` | **UTUH** | +0.0% | 160x120 | N/A | TIDAK BERLAKU | TIDAK BERLAKU | `CUKUP FORENSIK` |
| `telegram_photo` | `sample01_camera_dummy.jpg.jpg` | **BERUBAH** | -46.5% | 160x120 | 0.0% | TERHAPUS | KOMPRESI ULANG | `WAJIB FALLBACK OSINT` |
| `telegram_photo` | `sample02_edited_dummy.jpg.jpg` | **BERUBAH** | -36.7% | 160x120 | 0.0% | TERHAPUS | KOMPRESI ULANG | `WAJIB FALLBACK OSINT` |
| `telegram_photo` | `sample03_screenshot_dummy.jpg.jpg` | **BERUBAH** | -95.3% | 160x120 | N/A | TIDAK BERLAKU | TIDAK BERLAKU | `WAJIB FALLBACK OSINT` |
| `wa_document` | `sample01_camera_dummy.jpg.jpeg` | **UTUH** | +0.0% | 160x120 | 100.0% | UTUH | IDENTIK | `CUKUP FORENSIK` |
| `wa_document` | `sample02_edited_dummy.jpg.jpeg` | **UTUH** | +0.0% | 160x120 | 100.0% | UTUH | IDENTIK | `CUKUP FORENSIK` |
| `wa_document` | `sample03_screenshot_dummy.png` | **UTUH** | +0.0% | 160x120 | N/A | TIDAK BERLAKU | TIDAK BERLAKU | `CUKUP FORENSIK` |
| `wa_standard` | `sample01_camera_dummy.jpeg.jpeg` | **BERUBAH** | -22.7% | 160x120 | 0.0% | TERHAPUS | IDENTIK | `WAJIB FALLBACK OSINT` |
| `wa_standard` | `sample02_edited_dummy.jpeg.jpeg` | **BERUBAH** | -17.4% | 160x120 | 0.0% | TERHAPUS | IDENTIK | `WAJIB FALLBACK OSINT` |
| `wa_standard` | `sample03_screenshot_dummy.jpeg.jpeg` | **BERUBAH** | -93.4% | 160x120 | N/A | TIDAK BERLAKU | TIDAK BERLAKU | `WAJIB FALLBACK OSINT` |

## 2. Ringkasan Rata-Rata per Mode Pengiriman

| Mode Kirim | Jumlah Sampel | Hash Utuh | Rata-Rata MRR (%) | Rata-Rata Perubahan Ukuran | Keputusan Dominan |
|---|---:|---:|---:|---:|---|
| `telegram_file` | 3 | 3/3 | 100.0% | +0.0% | `CUKUP FORENSIK` |
| `telegram_photo` | 3 | 0/3 | 0.0% | -59.5% | `WAJIB FALLBACK OSINT` |
| `wa_document` | 3 | 3/3 | 100.0% | +0.0% | `CUKUP FORENSIK` |
| `wa_standard` | 3 | 0/3 | 0.0% | -44.5% | `WAJIB FALLBACK OSINT` |

## 3. Daftar Periksa (Checklist) Verifikasi Passive OSINT

Berkas berikut kehilangan metadata forensik (`MRR < 70%` atau screenshot tanpa EXIF) sehingga wajib diverifikasi secara **Passive OSINT** tanpa berinteraksi dengan target pihak ketiga:

### `telegram_photo/sample01_camera_dummy.jpg.jpg` (`WAJIB FALLBACK OSINT`, MRR=0.0%, DQT=KOMPRESI ULANG)
- **Kunci Integritas SHA-256:** Catat awalan hash `f5fe7747679c...` sebelum melakukan pengecekan eksternal.
- **Langkah 1 (Reverse Image Search):** Cek gambar di mesin pencari publik (Google Lens / TinEye / Yandex) untuk memastikan apakah gambar benar-benar baru atau unggahan ulang dari internet.
- **Langkah 2 (Verifikasi Petunjuk Visual & Lokasi Publik):** Amati petunjuk publik yang terlihat (papan nama, bentuk bangunan, kondisi sekitar) lalu cocokkan dengan peta terbuka (Google Maps / Street View) tanpa menargetkan data pribadi.
- **Langkah 3 (Pencocokan Konteks Sumber Terbuka):** Bandingkan klaim waktu atau peristiwa pada gambar dengan pengumuman resmi atau arsip berita terbuka.

### `telegram_photo/sample02_edited_dummy.jpg.jpg` (`WAJIB FALLBACK OSINT`, MRR=0.0%, DQT=KOMPRESI ULANG)
- **Kunci Integritas SHA-256:** Catat awalan hash `c276492652bf...` sebelum melakukan pengecekan eksternal.
- **Langkah 1 (Reverse Image Search):** Cek gambar di mesin pencari publik (Google Lens / TinEye / Yandex) untuk memastikan apakah gambar benar-benar baru atau unggahan ulang dari internet.
- **Langkah 2 (Verifikasi Petunjuk Visual & Lokasi Publik):** Amati petunjuk publik yang terlihat (papan nama, bentuk bangunan, kondisi sekitar) lalu cocokkan dengan peta terbuka (Google Maps / Street View) tanpa menargetkan data pribadi.
- **Langkah 3 (Pencocokan Konteks Sumber Terbuka):** Bandingkan klaim waktu atau peristiwa pada gambar dengan pengumuman resmi atau arsip berita terbuka.

### `telegram_photo/sample03_screenshot_dummy.jpg.jpg` (`WAJIB FALLBACK OSINT`, MRR=N/A, DQT=TIDAK BERLAKU)
- **Kunci Integritas SHA-256:** Catat awalan hash `6337937d4b42...` sebelum melakukan pengecekan eksternal.
- **Langkah 1 (Reverse Image Search):** Cek gambar di mesin pencari publik (Google Lens / TinEye / Yandex) untuk memastikan apakah gambar benar-benar baru atau unggahan ulang dari internet.
- **Langkah 2 (Verifikasi Petunjuk Visual & Lokasi Publik):** Amati petunjuk publik yang terlihat (papan nama, bentuk bangunan, kondisi sekitar) lalu cocokkan dengan peta terbuka (Google Maps / Street View) tanpa menargetkan data pribadi.
- **Langkah 3 (Pencocokan Konteks Sumber Terbuka):** Bandingkan klaim waktu atau peristiwa pada gambar dengan pengumuman resmi atau arsip berita terbuka.

### `wa_standard/sample01_camera_dummy.jpeg.jpeg` (`WAJIB FALLBACK OSINT`, MRR=0.0%, DQT=IDENTIK)
- **Kunci Integritas SHA-256:** Catat awalan hash `040620380ce9...` sebelum melakukan pengecekan eksternal.
- **Langkah 1 (Reverse Image Search):** Cek gambar di mesin pencari publik (Google Lens / TinEye / Yandex) untuk memastikan apakah gambar benar-benar baru atau unggahan ulang dari internet.
- **Langkah 2 (Verifikasi Petunjuk Visual & Lokasi Publik):** Amati petunjuk publik yang terlihat (papan nama, bentuk bangunan, kondisi sekitar) lalu cocokkan dengan peta terbuka (Google Maps / Street View) tanpa menargetkan data pribadi.
- **Langkah 3 (Pencocokan Konteks Sumber Terbuka):** Bandingkan klaim waktu atau peristiwa pada gambar dengan pengumuman resmi atau arsip berita terbuka.

### `wa_standard/sample02_edited_dummy.jpeg.jpeg` (`WAJIB FALLBACK OSINT`, MRR=0.0%, DQT=IDENTIK)
- **Kunci Integritas SHA-256:** Catat awalan hash `11882a0cde01...` sebelum melakukan pengecekan eksternal.
- **Langkah 1 (Reverse Image Search):** Cek gambar di mesin pencari publik (Google Lens / TinEye / Yandex) untuk memastikan apakah gambar benar-benar baru atau unggahan ulang dari internet.
- **Langkah 2 (Verifikasi Petunjuk Visual & Lokasi Publik):** Amati petunjuk publik yang terlihat (papan nama, bentuk bangunan, kondisi sekitar) lalu cocokkan dengan peta terbuka (Google Maps / Street View) tanpa menargetkan data pribadi.
- **Langkah 3 (Pencocokan Konteks Sumber Terbuka):** Bandingkan klaim waktu atau peristiwa pada gambar dengan pengumuman resmi atau arsip berita terbuka.

### `wa_standard/sample03_screenshot_dummy.jpeg.jpeg` (`WAJIB FALLBACK OSINT`, MRR=N/A, DQT=TIDAK BERLAKU)
- **Kunci Integritas SHA-256:** Catat awalan hash `ee2111e280b0...` sebelum melakukan pengecekan eksternal.
- **Langkah 1 (Reverse Image Search):** Cek gambar di mesin pencari publik (Google Lens / TinEye / Yandex) untuk memastikan apakah gambar benar-benar baru atau unggahan ulang dari internet.
- **Langkah 2 (Verifikasi Petunjuk Visual & Lokasi Publik):** Amati petunjuk publik yang terlihat (papan nama, bentuk bangunan, kondisi sekitar) lalu cocokkan dengan peta terbuka (Google Maps / Street View) tanpa menargetkan data pribadi.
- **Langkah 3 (Pencocokan Konteks Sumber Terbuka):** Bandingkan klaim waktu atau peristiwa pada gambar dengan pengumuman resmi atau arsip berita terbuka.

