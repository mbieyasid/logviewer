# 🪵 LogVault — Professional Log Viewer

<div align="center">

![HTML](https://img.shields.io/badge/HTML5-E34F26?style=for-the-badge&logo=html5&logoColor=white)
![JavaScript](https://img.shields.io/badge/JavaScript-F7DF1E?style=for-the-badge&logo=javascript&logoColor=black)
![No Dependencies](https://img.shields.io/badge/No%20Dependencies-zero-51cf66?style=for-the-badge)
![License](https://img.shields.io/badge/License-MIT-cc5de8?style=for-the-badge)

**Aplikasi log viewer berbasis browser — ringan, cepat, tanpa instalasi.**  
Buka langsung `index.html` di browser. Tidak butuh server, tidak butuh internet.

[Fitur](#-fitur) · [Cara Pakai](#-cara-pakai) · [AI Ask](#-ai-ask) · [Shortcut](#%EF%B8%8F-keyboard-shortcuts) · [Format File](#-format-yang-didukung)

</div>

---

## ✨ Fitur

### 📄 Log Viewer
- **Virtual scrolling** — mulus hingga **2 juta+ baris** tanpa lag
- **Multi-tab** — buka banyak file sekaligus, navigasi dengan `⌘[` / `⌘]`
- **Deteksi level otomatis** — `FATAL` `ERROR` `WARN` `INFO` `DEBUG` `TRACE` `SIP`
- **Color-coded** per level untuk keterbacaan cepat
- **Nomor baris** sticky, highlight baris saat diklik

### 🔍 Search & Filter
- Search real-time dengan debounce — **regex** dan **case-sensitive** didukung
- Filter per log level dengan badge count
- Navigasi hasil dengan `▲` `▼` atau `Shift+Enter` / `Enter`
- Sidebar hasil pencarian dengan konteks baris

### 📦 Format File
| Format | Keterangan |
|--------|-----------|
| `.log` `.txt` `.out` | File teks biasa |
| `.gz` | CUCM calllogs — dekompresi langsung di browser |
| `.zip` | Ekstrak otomatis, semua file di dalamnya dibuka sekaligus |
| **Folder** | Drag & drop seluruh folder, semua file diproses |

### 📡 SIP Protocol Support
- Deteksi otomatis pesan SIP: `INVITE` `ACK` `BYE` `CANCEL` `REGISTER` dll.
- **SIP Flow Analyzer** — diagram sequence call lengkap (seperti Wireshark)
- Filter per SIP method dan response code (1xx–6xx)
- SIP Detail Panel dengan statistik method & kode

### 🤖 AI Ask
- Klik kanan baris log → **Tanya AI tentang baris ini**
- Mendukung 5 provider: DeepSeek, Groq, OpenAI, OpenRouter, Custom
- Test koneksi dengan satu klik
- Tampilkan reasoning process (model R1)
- [Lihat detail →](#-ai-ask)

### 💾 Cache Persistent
- File log tersimpan otomatis di **IndexedDB** browser (max 120 MB/file)
- API key & settings tersimpan di **localStorage**
- Banner restore otomatis saat dibuka ulang

---

## 🚀 Cara Pakai

### 1. Buka Aplikasi

```bash
# Clone repo
git clone https://github.com/USERNAME/logviewer.git
cd logviewer

# Opsi A — buka langsung di browser
open index.html

# Opsi B — launch sebagai app Chrome (macOS, tampilan mirip native app)
chmod +x launch.sh && ./launch.sh
```

### 2. Buka File Log

| Cara | Keterangan |
|------|-----------|
| Drag & drop | Seret file / folder / ZIP ke area utama |
| Tombol **Open ▾** | Pilih File, Folder, ZIP, atau GZ |
| `⌘O` | Keyboard shortcut |

### 3. Filter & Cari

1. Klik tombol level (`ERROR`, `WARN`, dll.) untuk filter
2. Tekan `⌘F` dan ketik keyword
3. Gunakan `.*` untuk regex, `Aa` untuk case-sensitive
4. `Enter` / `Shift+Enter` untuk navigasi antar hasil

---

## 🤖 AI Ask

Fitur untuk memahami baris log yang membingungkan langsung dari aplikasi.

### Cara Menggunakan

1. **Klik kanan** pada baris log → **Tanya AI tentang baris ini**  
   _atau_ klik baris (highlight) → tekan **🤖 Ask AI** di titlebar

2. Panel AI muncul dari kanan

3. Ketik pertanyaan (opsional), atau langsung tekan **✨ Tanya AI**

4. Jawaban muncul langsung di panel

### Provider yang Didukung

| Provider | CORS Browser | Model Unggulan | Gratis? |
|----------|:-----------:|----------------|:-------:|
| 🔷 **DeepSeek** | ❓ | V3 Chat, R1 Reasoner | ✅ (terbatas) |
| ⚡ **Groq** | ✅ | Llama 3.3 70B, Mixtral | ✅ |
| 🟢 **OpenAI** | ❌ | GPT-4o, GPT-4o Mini | ❌ |
| 🌐 **OpenRouter** | ✅ | DeepSeek V3 Free, Gemini 2.0 Flash Free | ✅ |
| ⚙ **Custom** | Tergantung | Ollama, LM Studio, dll. | ✅ |

> **Rekomendasi:** Gunakan **Groq** (gratis, CORS native, sangat cepat) atau **OpenRouter** (banyak model gratis termasuk DeepSeek & Gemini).

### Konfigurasi Provider

Klik **⚙** di panel AI → modal konfigurasi terbuka:

1. Pilih **provider** di sidebar kiri
2. Isi **API key**
3. Pilih **model**
4. Klik **🔌 Test Koneksi** — verifikasi langsung
5. Klik **💾 Simpan & Aktifkan**

### Setup Cepat — Groq (Gratis)

```
1. Daftar di https://console.groq.com
2. API Keys → Create API Key
3. Di LogVault: ⚙ → pilih Groq → paste key → Test → Simpan
```

### Setup Cepat — OpenRouter (Banyak model gratis)

```
1. Daftar di https://openrouter.ai
2. Keys → Create Key
3. Di LogVault: ⚙ → pilih OpenRouter → paste key → pilih model Free → Simpan
```

---

## ⌨️ Keyboard Shortcuts

| Shortcut | Aksi |
|----------|------|
| `⌘O` | Buka file |
| `⌘F` | Fokus search |
| `⌘W` | Tutup tab aktif |
| `⌘B` | Toggle sidebar |
| `⌘[` | Tab sebelumnya |
| `⌘]` | Tab berikutnya |
| `Enter` | Hasil search berikutnya |
| `Shift+Enter` | Hasil search sebelumnya |
| `Escape` | Hapus search |

---

## 📁 Format yang Didukung

### File Teks
`.log` `.txt` `.out` `.trace` `.err` `.debug` `.csv` `.json` `.xml` `.yaml` `.conf` `.cfg` `.ini`

### File Terkompresi
- **`.gz`** — dekompresi via `DecompressionStream` API (Chrome 80+, Safari 16+)
- **`.zip`** — parsing pure JavaScript, tanpa library eksternal

### Folder
Drag & drop folder → semua file teks di dalamnya dibuka sebagai tab terpisah. Mendukung nested folder.

### CUCM SDI Logs
Format log Cisco Unified Communications Manager dengan pola `|SIPT|` terdeteksi otomatis sebagai SIP.

---

## 🏗 Struktur Project

```
logviewer/
├── index.html      # UI + CSS + HTML komponen
├── app.js          # Core: parsing, virtual scroll, search, AI plugin, IDB cache
├── sipflow.js      # SIP Flow Analyzer (sequence diagram)
└── launch.sh       # macOS launcher (Chrome App Mode)
```

### Teknologi
- **Pure HTML/CSS/JavaScript** — zero dependencies, zero build step
- **Virtual DOM scrolling** — render hanya baris yang terlihat di viewport
- **IndexedDB** — persistent cache untuk file log
- **DecompressionStream API** — dekompresi GZ/ZIP native browser
- **Web File API** — baca file & folder tanpa upload ke server

---

## 🔒 Privacy

**100% local processing** — tidak ada data yang dikirim ke server manapun, kecuali saat menggunakan fitur AI Ask (hanya baris log yang dipilih + pertanyaan dikirim ke API provider pilihan Anda).

---

## 📝 Changelog

### v2.0 — 2026-05-16
- ✅ **AI Ask** plugin dengan 5 provider (DeepSeek, Groq, OpenAI, OpenRouter, Custom)
- ✅ Test koneksi AI dengan satu klik
- ✅ **Cache persistent** via IndexedDB — file log & settings tidak hilang saat refresh
- ✅ Support DeepSeek R1 reasoning content
- ✅ Banner restore cache otomatis

### v1.0
- ✅ Virtual scrolling untuk 2M+ baris
- ✅ Multi-tab file viewer
- ✅ Search dengan regex & case-sensitive
- ✅ SIP Flow Analyzer (sequence diagram)
- ✅ GZ/ZIP dekompresi native browser
- ✅ Drag & drop folder support

---

## 📄 License

MIT — bebas digunakan, dimodifikasi, dan didistribusikan.

---

<div align="center">
  Dibuat untuk engineer yang sering berurusan dengan log<br>
  <sub>LogVault — karena <code>grep</code> saja tidak cukup</sub>
</div>
