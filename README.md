# 🪵 LogVault — Professional Log Viewer

<div align="center">

![HTML](https://img.shields.io/badge/HTML5-E34F26?style=for-the-badge&logo=html5&logoColor=white)
![JavaScript](https://img.shields.io/badge/JavaScript-F7DF1E?style=for-the-badge&logo=javascript&logoColor=black)
![No Dependencies](https://img.shields.io/badge/No%20Dependencies-zero-51cf66?style=for-the-badge)
![License](https://img.shields.io/badge/License-MIT-cc5de8?style=for-the-badge)

**A browser-based log viewer — lightweight, fast, and zero installation required.**  
Just open `index.html` in your browser. No server, no internet connection needed.

[Features](#-features) · [Getting Started](#-getting-started) · [AI Ask](#-ai-ask) · [Shortcuts](#%EF%B8%8F-keyboard-shortcuts) · [Supported Formats](#-supported-formats)

</div>

---

## ✨ Features

### 📄 Log Viewer
- **Virtual scrolling** — smooth rendering of **2 million+ lines** without lag
- **Multi-tab** — open multiple files simultaneously, navigate with `⌘[` / `⌘]`
- **Auto level detection** — `FATAL` `ERROR` `WARN` `INFO` `DEBUG` `TRACE` `SIP`
- **Color-coded** per log level for instant readability
- **Sticky line numbers**, click any line to highlight it

### 🔍 Search & Filter
- Real-time search with debounce — supports **regex** and **case-sensitive** modes
- Filter by log level with live count badges
- Navigate results with `▲` `▼` or `Shift+Enter` / `Enter`
- Sidebar search results panel with line context

### 📦 File Formats
| Format | Description |
|--------|-------------|
| `.log` `.txt` `.out` | Plain text files |
| `.gz` | CUCM calllogs — decompressed directly in the browser |
| `.zip` | Auto-extracted, all files opened as separate tabs |
| **Folder** | Drag & drop an entire folder, all files processed at once |

### 📡 SIP Protocol Support
- Auto-detection of SIP messages: `INVITE` `ACK` `BYE` `CANCEL` `REGISTER` etc.
- **SIP Flow Analyzer** — full call sequence diagram (Wireshark-style)
- Filter by SIP method and response code class (1xx–6xx)
- SIP Detail Panel with method & response code statistics

### 🤖 AI Ask
- Right-click any log line → **Ask AI about this line**
- Supports 5 AI providers with one-click connection testing
- Shows reasoning process for R1-style models
- [See details →](#-ai-ask)

### 💾 Persistent Cache
- Log files auto-saved to browser **IndexedDB** (up to 120 MB per file)
- API keys & settings persisted in **localStorage**
- Auto restore banner on next visit

---

## 🚀 Getting Started

### 1. Open the App

```bash
# Clone the repo
git clone https://github.com/mbieyasid/logviewer.git
cd logviewer

# Option A — open directly in browser
open index.html

# Option B — launch as a Chrome app (macOS, native app feel)
chmod +x launch.sh && ./launch.sh
```

### 2. Open a Log File

| Method | Description |
|--------|-------------|
| Drag & drop | Drop a file, folder, ZIP, or GZ onto the main area |
| **Open ▾** button | Choose File, Folder, ZIP, or GZ from the titlebar |
| `⌘O` | Keyboard shortcut |

### 3. Filter & Search

1. Click a level button (`ERROR`, `WARN`, etc.) to filter by log level
2. Press `⌘F` and type a keyword to search
3. Toggle `.*` for regex or `Aa` for case-sensitive matching
4. Use `Enter` / `Shift+Enter` to jump between results

---

## 🤖 AI Ask

Understand confusing log lines instantly without leaving the app.

### How to Use

1. **Right-click** any log line → **Ask AI about this line**  
   _or_ click a line to highlight it → press **🤖 Ask AI** in the titlebar

2. The AI panel slides in from the right

3. Type a question (optional), then press **✨ Ask AI**

4. The answer appears directly in the panel

### Supported Providers

| Provider | Browser CORS | Top Models | Free? |
|----------|:-----------:|------------|:-----:|
| 🔷 **DeepSeek** | ❓ | V3 Chat, R1 Reasoner | ✅ (limited) |
| ⚡ **Groq** | ✅ | Llama 3.3 70B, Mixtral | ✅ |
| 🟢 **OpenAI** | ❌ | GPT-4o, GPT-4o Mini | ❌ |
| 🌐 **OpenRouter** | ✅ | DeepSeek V3 Free, Gemini 2.0 Flash Free | ✅ |
| ⚙ **Custom** | Depends | Ollama, LM Studio, etc. | ✅ |

> **Recommendation:** Use **Groq** (free, native CORS, very fast) or **OpenRouter** (access to many free models including DeepSeek & Gemini).

### Configure a Provider

Click **⚙** in the AI panel → configuration modal opens:

1. Select a **provider** from the left sidebar
2. Enter your **API key**
3. Choose a **model**
4. Click **🔌 Test Connection** to verify
5. Click **💾 Save & Activate**

### Quick Setup — Groq (Free)

```
1. Sign up at https://console.groq.com
2. Go to API Keys → Create API Key
3. In LogVault: ⚙ → select Groq → paste key → Test → Save
```

### Quick Setup — OpenRouter (Many free models)

```
1. Sign up at https://openrouter.ai
2. Go to Keys → Create Key
3. In LogVault: ⚙ → select OpenRouter → paste key → choose a Free model → Save
```

---

## ⌨️ Keyboard Shortcuts

| Shortcut | Action |
|----------|--------|
| `⌘O` | Open file |
| `⌘F` | Focus search |
| `⌘W` | Close active tab |
| `⌘B` | Toggle sidebar |
| `⌘[` | Previous tab |
| `⌘]` | Next tab |
| `Enter` | Next search result |
| `Shift+Enter` | Previous search result |
| `Escape` | Clear search |

---

## 📁 Supported Formats

### Text Files
`.log` `.txt` `.out` `.trace` `.err` `.debug` `.csv` `.json` `.xml` `.yaml` `.conf` `.cfg` `.ini`

### Compressed Files
- **`.gz`** — decompressed via `DecompressionStream` API (Chrome 80+, Safari 16+)
- **`.zip`** — parsed with pure JavaScript, no external libraries required

### Folders
Drag & drop a folder → every text file inside is opened as a separate tab. Nested folders are fully supported.

### CUCM SDI Logs
Cisco Unified Communications Manager log format with `|SIPT|` pattern is automatically detected as SIP.

---

## 🏗 Project Structure

```
logviewer/
├── index.html      # UI, CSS, and HTML components
├── app.js          # Core: parsing, virtual scroll, search, AI plugin, IDB cache
├── sipflow.js      # SIP Flow Analyzer (sequence diagram)
└── launch.sh       # macOS launcher (Chrome App Mode)
```

### Tech Stack
- **Pure HTML/CSS/JavaScript** — zero dependencies, zero build step
- **Virtual DOM scrolling** — renders only visible rows in the viewport
- **IndexedDB** — persistent cache for log files
- **DecompressionStream API** — native GZ/ZIP decompression in browser
- **Web File API** — read files & folders without uploading to a server

---

## 🔒 Privacy

**100% local processing** — no data is sent to any server, except when using the AI Ask feature (only the selected log line and your question are sent to your chosen AI provider).

---

## 📝 Changelog

### v2.1 — 2026-12-17
- ✅ **Multi-keyword search** — comma-separated keywords with an OR/AND toggle (OR = any keyword, AND = all keywords), each keyword highlighted
- ✅ **Unified SIP ladder** — single time-ordered diagram across calls with persistent participant columns
- ✅ **Combine related calls** — correlate related Call-IDs into merged legs
- ✅ Shared arrow-cell renderer, cached unified stream, and zoom/scroll fixes in the ladder view

### v2.0 — 2026-05-16
- ✅ **AI Ask** plugin with 5 providers (DeepSeek, Groq, OpenAI, OpenRouter, Custom)
- ✅ One-click connection test for AI providers
- ✅ **Persistent cache** via IndexedDB — log files & settings survive page refresh
- ✅ DeepSeek R1 reasoning content support
- ✅ Auto restore banner on revisit

### v1.0
- ✅ Virtual scrolling for 2M+ lines
- ✅ Multi-tab file viewer
- ✅ Search with regex & case-sensitive support
- ✅ SIP Flow Analyzer (sequence diagram)
- ✅ Native GZ/ZIP decompression in browser
- ✅ Drag & drop folder support

---

## 📄 License

MIT — free to use, modify, and distribute.

---

<div align="center">
  Built for engineers who deal with logs every day<br>
  <sub>LogVault — because <code>grep</code> alone is never enough</sub>
</div>
