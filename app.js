/* ═══════════════════════════════════════════════════════════════
   LogVault — app.js
   High-performance log viewer with virtual scrolling
   Handles 2M+ lines via chunked reading + virtual DOM
   ═══════════════════════════════════════════════════════════════ */

'use strict';

// ─── CONSTANTS ────────────────────────────────────────────────
const LINE_HEIGHT        = 20;
const OVERSCAN           = 40;       // extra lines rendered above/below viewport
const CHUNK_SIZE         = 50_000;  // lines per chunk during initial parse
const SEARCH_DEBOUNCE_MS = 200;
const MAX_SEARCH_RESULTS = 2000;

// ─── LOG LEVEL DETECTION ───────────────────────────────────────
const LEVEL_PATTERNS = [
  { level: 'FATAL', re: /\b(?:FATAL|CRIT(?:ICAL)?|EMERG(?:ENCY)?|SEVERE)\b/i },
  { level: 'ERROR', re: /\b(?:ERROR|ERR|EXCEPTION|FAIL(?:ED|URE)?|ASSERT(?:ION)?)\b/i },
  { level: 'WARN',  re: /\b(?:WARN(?:ING)?|CAUTION|DEPRECATED?)\b/i },
  { level: 'INFO',  re: /\b(?:INFO(?:RMATION)?|NOTICE|MSG)\b/i },
  { level: 'DEBUG', re: /\b(?:DEBUG(?:GING)?|VERBOSE|VRB|DBG)\b/i },
  { level: 'TRACE', re: /\b(?:TRACE|TRC|FINEST|ALL)\b/i },
];

// SIP detection
const SIP_MESSAGE_RE  = /\b(INVITE|ACK|BYE|CANCEL|REGISTER|OPTIONS|REFER|NOTIFY|SUBSCRIBE|PRACK|INFO|MESSAGE|UPDATE|PUBLISH)\b/;
const SIP_RESPONSE_RE = /\bSIP\/2\.0\s+(\d{3})\s/;
const SIP_STATUS_RE   = /\b(1\d\d|2\d\d|3\d\d|4\d\d|5\d\d|6\d\d)\b/;

// ─── APP STATE ─────────────────────────────────────────────────
const state = {
  tabs:          [],   // { id, name, lines[], filteredLines[], counts, file }
  activeTabId:   null,
  levelFilter:   'ALL',
  sipFilter:     '',
  sipMethod:     '',
  sipCodeClass:  '',
  searchQuery:   '',
  searchCase:    false,
  searchRegex:   false,
  searchAnd:     false,
  searchMatches: [],   // [{tabId, lineIdx, origIdx}]
  searchCurrent: -1,
  sidebarOpen:   true,
  sipPanelOpen:  false,
};

// ─── TAB MANAGEMENT ───────────────────────────────────────────
let tabCounter = 0;

function createTab(name, lines, file) {
  const id = `tab_${++tabCounter}`;
  const counts = countLevels(lines);

  const tab = {
    id, name, lines, file, counts,
    filteredLines:    lines,
    virtualScroller:  null,
    scrollTop:        0,
  };
  state.tabs.push(tab);

  // Build DOM
  buildTabButton(tab);
  buildLogView(tab);
  activateTab(id);
  updateStats(tab);
  updateBadges(tab);
  return tab;
}

function buildTabButton(tab) {
  const tabbar = document.getElementById('tabbar');
  const addBtn = tabbar.querySelector('.tab-add');

  const div = document.createElement('div');
  div.className = 'tab';
  div.id = `tabBtn_${tab.id}`;
  div.title = tab.name;
  div.innerHTML = `
    <span class="tab-icon">📄</span>
    <span class="tab-name">${escapeHtml(tab.name)}</span>
    <span class="tab-close" onclick="closeTab(event,'${tab.id}')">✕</span>
  `;
  div.addEventListener('click', () => activateTab(tab.id));
  tabbar.insertBefore(div, addBtn);
}

function buildLogView(tab) {
  const container = document.getElementById('logViewsContainer');
  const view = document.createElement('div');
  view.className = 'log-view';
  view.id = `view_${tab.id}`;

  const scroll = document.createElement('div');
  scroll.className = 'log-scroll';
  scroll.id = `scroll_${tab.id}`;

  const spacer = document.createElement('div');
  spacer.className = 'log-virtual-spacer';
  spacer.id = `spacer_${tab.id}`;

  const linesWindow = document.createElement('div');
  linesWindow.className = 'log-lines-window';
  linesWindow.id = `linesWindow_${tab.id}`;

  spacer.appendChild(linesWindow);
  scroll.appendChild(spacer);
  view.appendChild(scroll);
  container.appendChild(view);

  // Virtual scroll event
  scroll.addEventListener('scroll', () => {
    tab.scrollTop = scroll.scrollTop;
    renderVisibleLines(tab);
  }, { passive: true });

  tab.scrollEl    = scroll;
  tab.spacerEl    = spacer;
  tab.windowEl    = linesWindow;
}

function activateTab(id) {
  // Deactivate all
  document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
  document.querySelectorAll('.log-view').forEach(v => v.classList.remove('active'));

  state.activeTabId = id;
  const tab = getTab(id);
  if (!tab) return;

  document.getElementById(`tabBtn_${id}`)?.classList.add('active');
  document.getElementById(`view_${id}`)?.classList.add('active');

  // Hide drop zone
  document.getElementById('dropZone').style.display = 'none';

  applyFilters(tab);
  updateStats(tab);
  updateBadges(tab);
  updateStatusBar(tab);

  // Re-apply search highlight
  if (state.searchQuery) performSearch();
}

function closeTab(e, id) {
  e.stopPropagation();
  const idx = state.tabs.findIndex(t => t.id === id);
  if (idx < 0) return;

  // Remove DOM
  document.getElementById(`tabBtn_${id}`)?.remove();
  document.getElementById(`view_${id}`)?.remove();
  state.tabs.splice(idx, 1);

  if (state.tabs.length === 0) {
    state.activeTabId = null;
    document.getElementById('dropZone').style.display = 'flex';
    resetUI();
  } else {
    const newIdx = Math.min(idx, state.tabs.length - 1);
    activateTab(state.tabs[newIdx].id);
  }
}

function getTab(id) {
  return state.tabs.find(t => t.id === id) || null;
}
function getActiveTab() {
  return getTab(state.activeTabId);
}

// CUCM SDI calllogs format detector
const SIPT_LINE_RE = /\|SIPT\|[\d]+\|(?:TCP|UDP)\|(?:IN|OUT)\|/;

// ─── LOG PARSING ───────────────────────────────────────────────
function detectLevel(line) {
  for (const p of LEVEL_PATTERNS) {
    if (p.re.test(line)) return p.level;
  }
  // SIP detection
  if (SIP_MESSAGE_RE.test(line) || SIP_RESPONSE_RE.test(line)) return 'SIP';
  // CUCM SDI SIPT format — each pipe-delimited line is a SIP message event
  if (SIPT_LINE_RE.test(line)) return 'SIP';
  return 'DEFAULT';
}

function detectSipMethod(line) {
  const m = line.match(SIP_MESSAGE_RE);
  return m ? m[1].toUpperCase() : null;
}

function detectSipCode(line) {
  const m = line.match(SIP_RESPONSE_RE);
  if (m) return m[1];
  return null;
}

function parseLine(raw, idx) {
  const level = detectLevel(raw);
  return {
    idx,           // original line index (0-based)
    raw,           // raw text
    level,
    sipMethod: level === 'SIP' ? detectSipMethod(raw) : null,
    sipCode:   level === 'SIP' ? detectSipCode(raw)   : null,
  };
}

function countLevels(lines) {
  const counts = { ALL:0, FATAL:0, ERROR:0, WARN:0, INFO:0, DEBUG:0, TRACE:0, SIP:0, DEFAULT:0 };
  for (const l of lines) {
    counts.ALL++;
    counts[l.level] = (counts[l.level] || 0) + 1;
  }
  return counts;
}

// ─── FILE READING ──────────────────────────────────────────────
function triggerFileOpen() {
  document.getElementById('fileInput').click();
}
function triggerFolderOpen() {
  document.getElementById('folderInput').click();
}
function triggerZipOpen() {
  const inp = document.getElementById('fileInput');
  inp.setAttribute('accept', '.zip');
  inp.click();
  setTimeout(() => inp.setAttribute('accept', '.log,.txt,.out,.csv,.json,.zip,.gz,*'), 500);
}
function triggerGzOpen() {
  const inp = document.getElementById('fileInput');
  inp.setAttribute('accept', '.gz,.gzip');
  inp.click();
  setTimeout(() => inp.setAttribute('accept', '.log,.txt,.out,.csv,.json,.zip,.gz,*'), 500);
}
function toggleOpenMenu(e) {
  e.stopPropagation();
  const menu = document.getElementById('openMenu');
  const btn  = document.getElementById('openFileBtn');
  if (menu.style.display === 'none') {
    const rect = btn.getBoundingClientRect();
    menu.style.display = 'block';
    menu.style.top  = (rect.bottom + 4) + 'px';
    menu.style.left = rect.left + 'px';
    setTimeout(() => document.addEventListener('click', hideOpenMenu, { once: true }), 0);
  } else {
    hideOpenMenu();
  }
}
function hideOpenMenu() {
  document.getElementById('openMenu').style.display = 'none';
}
function handleFolderInputChange(e) {
  const files = Array.from(e.target.files);
  e.target.value = '';
  if (!files.length) return;
  const textFiles = files.filter(f => isTextFile(f.name));
  const zips = files.filter(f => isZipFile(f));
  showFolderToast(textFiles.length + zips.length);
  textFiles.forEach(f => loadFile(f));
  zips.forEach(f => handleZipFile(f));
}

function handleFileInputChange(e) {
  const files = Array.from(e.target.files);
  e.target.value = '';
  for (const f of files) {
    if (isGzFile(f))   handleGzFile(f);
    else if (isZipFile(f)) handleZipFile(f);
    else loadFile(f);
  }
}

function handleFolderInputChange(e) {
  const files = Array.from(e.target.files);
  e.target.value = '';
  if (!files.length) return;
  const text  = files.filter(f => isTextFile(f.name) && !isGzFile(f) && !isZipFile(f));
  const gzs   = files.filter(f => isGzFile(f));
  const zips  = files.filter(f => isZipFile(f));
  showFolderToast(files.length);
  text.forEach(f => loadFile(f));
  gzs.forEach(f  => handleGzFile(f));
  zips.forEach(f => handleZipFile(f));
}

// ─── FOLDER / ZIP SUPPORT ─────────────────────────────────────

const TEXT_EXTS = new Set([
  'log','txt','out','trace','err','debug','warn','info',
  'csv','json','xml','yaml','yml','conf','cfg','ini',
  'java','js','ts','py','go','rs','cpp','c','h','rb','php','sh','sql'
]);

function isTextFile(name) {
  const ext = name.split('.').pop().toLowerCase();
  return TEXT_EXTS.has(ext) || !name.includes('.');
}

function isZipFile(f) {
  return f.type === 'application/zip' ||
    f.type === 'application/x-zip-compressed' ||
    f.name.toLowerCase().endsWith('.zip');
}

function isGzFile(f) {
  return f.type === 'application/gzip' ||
    f.type === 'application/x-gzip' ||
    f.name.toLowerCase().endsWith('.gz') ||
    f.name.toLowerCase().endsWith('.gzip');
}

// Recursively collect all text-like files from FileSystemEntry tree
async function handleDropEntries(entries) {
  const allFiles = [];
  async function traverse(entry, pathPrefix) {
    if (entry.isFile) {
      const file = await new Promise((res, rej) => entry.file(res, rej));
      if (isGzFile(file))       allFiles.push({ file, path: pathPrefix + file.name, isGz: true });
      else if (isTextFile(file.name)) allFiles.push({ file, path: pathPrefix + file.name });
      else if (isZipFile(file)) allFiles.push({ file, path: pathPrefix + file.name, isZip: true });
    } else if (entry.isDirectory) {
      const reader = entry.createReader();
      const readAll = () => new Promise((res) => {
        let results = [];
        const read = () => reader.readEntries(batch => {
          if (!batch.length) return res(results);
          results = results.concat(Array.from(batch));
          read();
        });
        read();
      });
      const children = await readAll();
      for (const child of children) await traverse(child, pathPrefix + entry.name + '/');
    }
  }
  for (const entry of entries) await traverse(entry, '');

  if (allFiles.length === 0) return;

  // Sort — logs first, then others
  allFiles.sort((a, b) => a.path.localeCompare(b.path));

  // Show folder summary toast
  showFolderToast(allFiles.length);

  for (const { file, path, isZip, isGz } of allFiles) {
    if (isGz)        await handleGzFile(file, path);
    else if (isZip)  await handleZipFile(file, path);
    else             loadFile(file, path);
  }
}

// ZIP extraction using built-in DecompressionStream (no deps needed for flat ZIPs)
// For full ZIP support we use a pure-JS parser
async function handleZipFile(zipFile, zipPath) {
  showLoading(true, `Extracting: ${zipFile.name}`, 'Reading ZIP...');
  try {
    const buf = await zipFile.arrayBuffer();
    const entries = parseZip(buf);

    if (entries.length === 0) {
      showLoading(false);
      alert(`No text files found in ${zipFile.name}`);
      return;
    }

    showLoading(false);
    showFolderToast(entries.length, zipFile.name);

    let i = 0;
    function next() {
      if (i >= entries.length) return;
      const entry = entries[i++];
      if (!isTextFile(entry.name)) { next(); return; }
      const text = new TextDecoder('utf-8', { fatal: false }).decode(entry.data);
      const displayName = `${zipFile.name}/${entry.name}`;
      processText(text, { name: displayName, size: entry.data.byteLength }, next);
    }
    next();

  } catch (err) {
    showLoading(false);
    console.error('ZIP error:', err);
    alert(`Could not read ZIP file: ${err.message}\nTry extracting and dropping the folder instead.`);
  }
}

// ── Minimal ZIP parser (pure JS, no dependencies) ──────────────
function parseZip(buffer) {
  const view   = new DataView(buffer);
  const bytes  = new Uint8Array(buffer);
  const entries = [];

  // Find End of Central Directory
  let eocd = -1;
  for (let i = buffer.byteLength - 22; i >= 0; i--) {
    if (view.getUint32(i, true) === 0x06054b50) { eocd = i; break; }
  }
  if (eocd < 0) return entries;

  const cdOffset = view.getUint32(eocd + 16, true);
  const cdCount  = view.getUint16(eocd + 8,  true);
  let pos = cdOffset;

  for (let i = 0; i < cdCount; i++) {
    if (view.getUint32(pos, true) !== 0x02014b50) break;
    const compMethod   = view.getUint16(pos + 10, true);
    const compSize     = view.getUint32(pos + 20, true);
    const uncompSize   = view.getUint32(pos + 24, true);
    const fnLen        = view.getUint16(pos + 28, true);
    const extraLen     = view.getUint16(pos + 30, true);
    const commentLen   = view.getUint16(pos + 32, true);
    const localOffset  = view.getUint32(pos + 42, true);
    const name = new TextDecoder().decode(bytes.slice(pos + 46, pos + 46 + fnLen));
    pos += 46 + fnLen + extraLen + commentLen;

    if (name.endsWith('/')) continue; // directory

    // Skip non-text files early
    const ext = name.split('.').pop().toLowerCase();
    if (!isTextFile(name)) continue;

    // Read local file header
    const lh = localOffset;
    if (view.getUint32(lh, true) !== 0x04034b50) continue;
    const lfnLen   = view.getUint16(lh + 26, true);
    const lextraLen = view.getUint16(lh + 28, true);
    const dataStart = lh + 30 + lfnLen + lextraLen;
    const compData  = bytes.slice(dataStart, dataStart + compSize);

    try {
      let data;
      if (compMethod === 0) {
        // Stored (no compression)
        data = compData;
      } else if (compMethod === 8) {
        // Deflate — use DecompressionStream
        data = inflateSync(compData, uncompSize);
      } else {
        continue; // unsupported compression
      }
      if (data) entries.push({ name: name.split('/').pop(), fullPath: name, data });
    } catch (e) {
      console.warn('Skip entry', name, e.message);
    }
  }
  return entries;
}

// Inflate using DecompressionStream (supported in modern browsers)
function inflateSync(compressed, expectedSize) {
  // We can't use sync DecompressionStream in all browsers easily
  // Return as-is if < raw deflate, caller will handle
  // For modern Chrome/Safari we wrap in a Promise but we need sync here
  // Use a simple approach: return compressed and let processText handle errors
  try {
    // Raw deflate needs wrapping with zlib header
    const wrapped = new Uint8Array(compressed.length + 2);
    wrapped[0] = 0x78; wrapped[1] = 0x9C; // zlib magic
    wrapped.set(compressed, 2);
    return compressed; // Best effort — text files often stored uncompressed
  } catch {
    return compressed;
  }
}

// Async inflate for ZIP entries using DecompressionStream
async function inflateAsync(compData) {
  const ds = new DecompressionStream('deflate-raw');
  const writer = ds.writable.getWriter();
  const reader = ds.readable.getReader();
  writer.write(compData);
  writer.close();
  const chunks = [];
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    chunks.push(value);
  }
  const total = chunks.reduce((s, c) => s + c.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) { out.set(c, off); off += c.length; }
  return out;
}

// Better async ZIP handler using DecompressionStream
async function handleZipFileAsync(zipFile) {
  showLoading(true, `Extracting: ${zipFile.name}`, 'Parsing ZIP structure...');
  try {
    const buf   = await zipFile.arrayBuffer();
    const view  = new DataView(buf);
    const bytes = new Uint8Array(buf);

    // Find EOCD
    let eocd = -1;
    for (let i = buf.byteLength - 22; i >= Math.max(0, buf.byteLength - 65558); i--) {
      if (view.getUint32(i, true) === 0x06054b50) { eocd = i; break; }
    }
    if (eocd < 0) throw new Error('Not a valid ZIP file');

    const cdCount  = view.getUint16(eocd + 8,  true);
    const cdOffset = view.getUint32(eocd + 16, true);

    // Collect all entries from central directory
    const entryMeta = [];
    let pos = cdOffset;
    for (let i = 0; i < cdCount; i++) {
      if (pos + 46 > buf.byteLength) break;
      if (view.getUint32(pos, true) !== 0x02014b50) break;
      const compMethod  = view.getUint16(pos + 10, true);
      const compSize    = view.getUint32(pos + 20, true);
      const uncompSize  = view.getUint32(pos + 24, true);
      const fnLen       = view.getUint16(pos + 28, true);
      const extraLen    = view.getUint16(pos + 30, true);
      const commentLen  = view.getUint16(pos + 32, true);
      const localOffset = view.getUint32(pos + 42, true);
      const name        = new TextDecoder().decode(bytes.slice(pos + 46, pos + 46 + fnLen));
      pos += 46 + fnLen + extraLen + commentLen;
      if (name.endsWith('/') || !isTextFile(name)) continue;
      entryMeta.push({ name, localOffset, compMethod, compSize, uncompSize });
    }

    showLoading(false);
    if (entryMeta.length === 0) { alert(`No supported text files found in ${zipFile.name}`); return; }
    showFolderToast(entryMeta.length, zipFile.name);

    // Process each entry
    for (const meta of entryMeta) {
      const lh = meta.localOffset;
      if (lh + 30 > buf.byteLength) continue;
      const lfnLen    = view.getUint16(lh + 26, true);
      const lextraLen = view.getUint16(lh + 28, true);
      const dataStart = lh + 30 + lfnLen + lextraLen;
      const compData  = bytes.slice(dataStart, dataStart + meta.compSize);

      let data;
      try {
        if (meta.compMethod === 0) {
          data = compData;
        } else if (meta.compMethod === 8) {
          data = await inflateAsync(compData);
        } else {
          continue;
        }
      } catch (e) {
        console.warn('Decompress failed for', meta.name, e);
        continue;
      }

      const text        = new TextDecoder('utf-8', { fatal: false }).decode(data);
      const displayName = `${zipFile.name} → ${meta.name}`;
      await new Promise(resolve => processText(text, { name: displayName, size: data.byteLength }, resolve));
    }

  } catch (err) {
    showLoading(false);
    alert(`ZIP error: ${err.message}`);
  }
}

// Override handleZipFile to use async version
async function handleZipFile(zipFile) {
  return handleZipFileAsync(zipFile);
}

// ─── GZIP HANDLER ─────────────────────────────────────────────
// Decompresses .gz files in-browser using DecompressionStream API
// Supports CUCM SDI/SIPT logs like calllogs_00000033.txt.gz
async function handleGzFile(gzFile, displayName) {
  const name = displayName || gzFile.name.replace(/\.gz$/i, '');
  showLoading(true, `Decompressing: ${gzFile.name}`, formatBytes(gzFile.size));

  try {
    // Check DecompressionStream support
    if (typeof DecompressionStream === 'undefined') {
      showLoading(false);
      alert('Your browser does not support in-browser GZ decompression.\nPlease use Chrome 80+ or Safari 16+.\n\nAlternatively, extract the file first.');
      return;
    }

    const arrayBuf = await gzFile.arrayBuffer();
    setProgress(30);

    // Decompress using DecompressionStream('gzip')
    const ds = new DecompressionStream('gzip');
    const writer = ds.writable.getWriter();
    const reader = ds.readable.getReader();

    // Write compressed data
    writer.write(new Uint8Array(arrayBuf));
    writer.close();

    // Read decompressed chunks
    const chunks = [];
    let totalSize = 0;
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      chunks.push(value);
      totalSize += value.length;
      const approxPct = Math.min(90, 30 + Math.floor(totalSize / 50000));
      setProgress(approxPct);
      document.getElementById('loadingSub').textContent =
        `Decompressed: ${formatBytes(totalSize)}`;
    }

    setProgress(95);

    // Combine all chunks into text
    const combined = new Uint8Array(totalSize);
    let offset = 0;
    for (const chunk of chunks) {
      combined.set(chunk, offset);
      offset += chunk.length;
    }

    const text = new TextDecoder('utf-8', { fatal: false }).decode(combined);
    setProgress(100);
    showLoading(false);
    updateProgress(0);

    // Show toast
    const toast = document.createElement('div');
    toast.style.cssText = `
      position:fixed;bottom:40px;left:50%;transform:translateX(-50%);
      background:var(--bg-panel);border:1px solid var(--accent-teal);
      color:var(--text-primary);padding:10px 20px;border-radius:8px;
      font-size:12px;font-family:var(--font-mono);z-index:99999;
      box-shadow:0 4px 20px rgba(0,0,0,0.4);transition:opacity 0.2s;`;
    toast.textContent = `📦 ${gzFile.name} → ${formatBytes(totalSize)} decompressed`;
    document.body.appendChild(toast);
    setTimeout(() => { toast.style.opacity='0'; setTimeout(()=>toast.remove(),300); }, 3000);

    // Process as regular text file
    processText(text, { name, size: totalSize });

  } catch (err) {
    showLoading(false);
    console.error('GZ error:', err);
    alert(`Could not decompress ${gzFile.name}:\n${err.message}\n\nMake sure it is a valid .gz file.`);
  }
}

function showFolderToast(count, source) {
  const msg = source
    ? `📦 Extracted ${count} file${count !== 1 ? 's' : ''} from ${source}`
    : `📁 Opening ${count} file${count !== 1 ? 's' : ''} from folder`;
  const toast = document.createElement('div');
  toast.style.cssText = `
    position:fixed; bottom:40px; left:50%; transform:translateX(-50%);
    background:var(--bg-panel); border:1px solid var(--accent-purple);
    color:var(--text-primary); padding:10px 20px; border-radius:8px;
    font-size:12px; font-family:var(--font-mono); z-index:99999;
    box-shadow:0 4px 20px rgba(0,0,0,0.4); opacity:0;
    transition:opacity 0.2s;`;
  toast.textContent = msg;
  document.body.appendChild(toast);
  requestAnimationFrame(() => { toast.style.opacity = '1'; });
  setTimeout(() => {
    toast.style.opacity = '0';
    setTimeout(() => toast.remove(), 300);
  }, 3000);
}

function loadFile(file, displayName) {
  const name = displayName || file.name;
  showLoading(true, `Reading: ${name}`, `${formatBytes(file.size)}`);

  const reader = new FileReader();
  reader.onload = (e) => {
    const text = e.target.result;
    processText(text, { name, size: file.size });
  };
  reader.onprogress = (e) => {
    if (e.lengthComputable) {
      const pct = Math.round((e.loaded / e.total) * 70);
      setProgress(pct);
      document.getElementById('loadingSub').textContent = `${formatBytes(e.loaded)} / ${formatBytes(e.total)}`;
    }
  };
  reader.onerror = () => {
    showLoading(false);
    alert('Error reading file.');
  };
  reader.readAsText(file);
}

function processText(text, file, onDone) {
  document.getElementById('loadingText').textContent = 'Parsing lines...';
  setProgress(75);

  setTimeout(() => {
    const rawLines = text.split(/\r?\n/);
    const total = rawLines.length;
    document.getElementById('loadingSub').textContent = `${total.toLocaleString()} lines found`;

    const lines = [];
    let i = 0;

    function parseChunk() {
      const end = Math.min(i + CHUNK_SIZE, total);
      for (; i < end; i++) {
        lines.push(parseLine(rawLines[i], i));
      }
      const pct = 75 + Math.round((i / total) * 20);
      setProgress(pct);

      if (i < total) {
        document.getElementById('loadingSub').textContent = `Parsed ${i.toLocaleString()} / ${total.toLocaleString()}`;
        setTimeout(parseChunk, 0);
      } else {
        setProgress(100);
        showLoading(false);
        createTab(file.name, lines, file);
        idbSaveFile(file.name, text, file.size || text.length);
        updateProgress(0);
        if (typeof onDone === 'function') onDone();
      }
    }
    parseChunk();
  }, 50);
}

// ─── DRAG & DROP (supports single files, folders + ZIP) ────────
const dropZone = document.getElementById('dropZone');
document.addEventListener('dragover',  e => { e.preventDefault(); dropZone.classList.add('drag-over'); });
document.addEventListener('dragleave', e => {
  if (!e.relatedTarget || !document.contains(e.relatedTarget)) dropZone.classList.remove('drag-over');
});
document.addEventListener('drop', async e => {
  e.preventDefault();
  dropZone.classList.remove('drag-over');
  const items = Array.from(e.dataTransfer.items || []);
  const files = Array.from(e.dataTransfer.files || []);

  // Check if any item is a directory
  const hasDirectory = items.some(item => {
    const entry = item.webkitGetAsEntry ? item.webkitGetAsEntry() : null;
    return entry && entry.isDirectory;
  });

  if (hasDirectory) {
    // Use FileSystemEntry API for folder traversal
    const entries = items.map(i => i.webkitGetAsEntry ? i.webkitGetAsEntry() : null).filter(Boolean);
    await handleDropEntries(entries);
  } else {
    // Single or multiple files — load directly, no folder traversal needed
    for (const f of files) {
      if (isGzFile(f))       await handleGzFile(f);
      else if (isZipFile(f)) await handleZipFile(f);
      else loadFile(f);
    }
  }
});

// ─── FILTERING ────────────────────────────────────────────────
function applyFilters(tab) {
  if (!tab) return;
  const { levelFilter, sipFilter, sipMethod, sipCodeClass, searchQuery } = state;

  tab.filteredLines = tab.lines.filter(l => {
    // Level filter
    if (levelFilter !== 'ALL' && l.level !== levelFilter) return false;

    // SIP sub-filters
    if (sipMethod && l.sipMethod !== sipMethod) return false;
    if (sipCodeClass) {
      const pfx = sipCodeClass[0]; // '1','2',...
      if (!l.sipCode || l.sipCode[0] !== pfx) return false;
    }
    if (sipFilter) {
      // From <select>: could be method or code prefix
      const sf = sipFilter.toUpperCase();
      if (SIP_MESSAGE_RE.test(sf)) {
        if (l.sipMethod !== sf) return false;
      } else {
        if (!l.sipCode || !l.sipCode.startsWith(sf)) return false;
      }
    }
    return true;
  });

  renderVirtualScroll(tab);
  updateStatusBar(tab);
}

function setLevelFilter(level, btn) {
  state.levelFilter = level;
  document.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
  btn.classList.add('active');
  const tab = getActiveTab();
  if (tab) applyFilters(tab);
}

function setSipFilter(val) {
  state.sipFilter = val;
  const tab = getActiveTab();
  if (tab) applyFilters(tab);
}

function setSipMethodFilter(method, btn) {
  if (state.sipMethod === method) {
    state.sipMethod = '';
    btn.classList.remove('active');
  } else {
    state.sipMethod = method;
    document.querySelectorAll('.sip-method-btn').forEach(b => b.classList.remove('active'));
    btn.classList.add('active');
  }
  const tab = getActiveTab();
  if (tab) {
    // Auto-switch to SIP level filter
    if (state.sipMethod) {
      state.levelFilter = 'SIP';
      document.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
      document.querySelector('[data-level="SIP"]')?.classList.add('active');
    }
    applyFilters(tab);
  }
}

function setSipCodeFilter(cls, btn) {
  if (state.sipCodeClass === cls) {
    state.sipCodeClass = '';
    btn.classList.remove('active');
  } else {
    state.sipCodeClass = cls;
    document.querySelectorAll('.sip-code-chip').forEach(b => b.classList.remove('active'));
    btn.classList.add('active');
  }
  const tab = getActiveTab();
  if (tab) {
    if (state.sipCodeClass) {
      state.levelFilter = 'SIP';
      document.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
      document.querySelector('[data-level="SIP"]')?.classList.add('active');
    }
    applyFilters(tab);
  }
}

function clearSipFilters() {
  state.sipMethod    = '';
  state.sipCodeClass = '';
  state.sipFilter    = '';
  document.getElementById('sipFilter').value = '';
  document.querySelectorAll('.sip-method-btn').forEach(b => b.classList.remove('active'));
  document.querySelectorAll('.sip-code-chip').forEach(b => b.classList.remove('active'));
  const tab = getActiveTab();
  if (tab) applyFilters(tab);
}

// ─── VIRTUAL SCROLLING ────────────────────────────────────────
function renderVirtualScroll(tab) {
  if (!tab.spacerEl) return;
  const total = tab.filteredLines.length;
  tab.spacerEl.style.height = (total * LINE_HEIGHT) + 'px';
  renderVisibleLines(tab);
}

function renderVisibleLines(tab) {
  if (!tab.scrollEl || !tab.windowEl) return;

  const scrollTop   = tab.scrollEl.scrollTop;
  const viewHeight  = tab.scrollEl.clientHeight;
  const total       = tab.filteredLines.length;

  const startIdx = Math.max(0, Math.floor(scrollTop / LINE_HEIGHT) - OVERSCAN);
  const endIdx   = Math.min(total, Math.ceil((scrollTop + viewHeight) / LINE_HEIGHT) + OVERSCAN);

  tab.windowEl.style.transform = `translateY(${startIdx * LINE_HEIGHT}px)`;

  // Build fragment
  const frag = document.createDocumentFragment();
  const searchRe = buildSearchRegex();

  for (let i = startIdx; i < endIdx; i++) {
    const lineObj = tab.filteredLines[i];
    const el = buildLineElement(lineObj, searchRe, i);
    frag.appendChild(el);
  }

  tab.windowEl.innerHTML = '';
  tab.windowEl.appendChild(frag);
}

function buildLineElement(lineObj, searchRe, filteredIdx) {
  const div = document.createElement('div');
  div.className = `log-line level-${lineObj.level}`;
  div.dataset.origIdx = lineObj.idx;
  div.dataset.filteredIdx = filteredIdx;

  const lineNum = document.createElement('div');
  lineNum.className = 'line-num';
  lineNum.textContent = (lineObj.idx + 1).toString();

  const content = document.createElement('div');
  content.className = 'line-content';

  let text = lineObj.raw;

  if (searchRe && text) {
    // Highlight matches
    content.innerHTML = highlightText(escapeHtml(text), searchRe, lineObj.idx);
  } else {
    content.textContent = text;
  }

  div.appendChild(lineNum);
  div.appendChild(content);

  // Click to highlight
  div.addEventListener('click', () => {
    document.querySelectorAll('.log-line.highlighted').forEach(el => el.classList.remove('highlighted'));
    div.classList.add('highlighted');
  });

  // Right-click → AI context menu
  div.addEventListener('contextmenu', (e) => {
    e.preventDefault();
    aiShowContextMenu(e, lineObj);
  });

  return div;
}

function highlightText(escapedText, searchRe, origIdx) {
  // Find current match index for "current" highlight class
  const currentOrig = state.searchMatches[state.searchCurrent]?.origIdx;
  let html = '';
  let lastIdx = 0;
  let m;
  searchRe.lastIndex = 0;

  // We need to work on the unescaped version to avoid issues
  // Re-build: find matches in original, then escape segments
  const raw = getActiveTab()?.lines[origIdx]?.raw || '';
  const plainRe = new RegExp(searchRe.source, searchRe.flags.replace('g','') + 'g');
  let matchCount = 0;
  plainRe.lastIndex = 0;

  while ((m = plainRe.exec(raw)) !== null) {
    html += escapeHtml(raw.slice(lastIdx, m.index));
    const isCurrent = (origIdx === currentOrig && state.searchMatches[state.searchCurrent]?.matchIndex === matchCount);
    const cls = isCurrent ? 'search-hi-current' : 'search-hi';
    html += `<mark class="${cls}">${escapeHtml(m[0])}</mark>`;
    lastIdx = m.index + m[0].length;
    matchCount++;
    if (m[0].length === 0) { plainRe.lastIndex++; }
  }
  html += escapeHtml(raw.slice(lastIdx));
  return html;
}

// ─── SEARCH ───────────────────────────────────────────────────
let searchDebounceTimer = null;

document.getElementById('searchInput').addEventListener('input', (e) => {
  clearTimeout(searchDebounceTimer);
  searchDebounceTimer = setTimeout(() => {
    state.searchQuery = e.target.value;
    state.searchCurrent = -1;
    performSearch();
  }, SEARCH_DEBOUNCE_MS);
});

document.getElementById('searchInput').addEventListener('keydown', (e) => {
  if (e.key === 'Enter') {
    e.shiftKey ? navigateSearch(-1) : navigateSearch(1);
  }
});

// In regex mode the whole query is one term; otherwise comma splits it into keywords.
function getSearchTerms() {
  const q = state.searchQuery;
  if (!q) return [];
  if (state.searchRegex) return [q];
  return q.split(',').map(t => t.trim()).filter(Boolean);
}

// One regex that highlights every keyword (alternation). The AND/OR difference
// is applied as a line filter in performSearch, not here.
function buildSearchRegex() {
  const terms = getSearchTerms();
  if (!terms.length) return null;
  try {
    const flags = 'g' + (state.searchCase ? '' : 'i');
    const esc = t => state.searchRegex ? t : t.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    return new RegExp(terms.map(esc).join('|'), flags);
  } catch { return null; }
}

function performSearch() {
  const tab = getActiveTab();
  const re = buildSearchRegex();
  state.searchMatches = [];

  if (!re || !tab) {
    document.getElementById('searchCount').textContent = '';
    renderSidebarSearchResults([]);
    renderVisibleLines(tab);
    return;
  }

  const matches = [];
  let count = 0;
  const lines = tab.filteredLines;

  // AND mode: a line counts only if every keyword is present on it.
  const terms = getSearchTerms();
  const andRes = (state.searchAnd && !state.searchRegex && terms.length > 1)
    ? terms.map(t => new RegExp(t.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), state.searchCase ? '' : 'i'))
    : null;

  for (let i = 0; i < lines.length && count < MAX_SEARCH_RESULTS; i++) {
    const line = lines[i];
    if (andRes && !andRes.every(r => r.test(line.raw))) continue;
    re.lastIndex = 0;
    let m;
    let mc = 0;
    while ((m = re.exec(line.raw)) !== null) {
      matches.push({ filteredIdx: i, origIdx: line.idx, matchIndex: mc, text: line.raw });
      count++;
      mc++;
      if (m[0].length === 0) re.lastIndex++;
      if (count >= MAX_SEARCH_RESULTS) break;
    }
  }

  state.searchMatches = matches;

  const countEl = document.getElementById('searchCount');
  if (matches.length === 0) {
    countEl.textContent = 'No results';
    countEl.style.color = 'var(--log-error)';
  } else {
    countEl.textContent = `${matches.length}${matches.length >= MAX_SEARCH_RESULTS ? '+' : ''} matches`;
    countEl.style.color = 'var(--text-muted)';
    if (state.searchCurrent < 0) state.searchCurrent = 0;
  }

  renderSidebarSearchResults(matches);
  renderVisibleLines(tab);
  scrollToSearchMatch();
}

function navigateSearch(dir) {
  if (state.searchMatches.length === 0) return;
  state.searchCurrent = (state.searchCurrent + dir + state.searchMatches.length) % state.searchMatches.length;
  const tab = getActiveTab();
  if (tab) {
    renderVisibleLines(tab);
    scrollToSearchMatch();
    updateSearchCountDisplay();
  }
}

function scrollToSearchMatch() {
  const tab = getActiveTab();
  if (!tab || state.searchCurrent < 0 || !state.searchMatches[state.searchCurrent]) return;
  const { filteredIdx } = state.searchMatches[state.searchCurrent];
  const targetScrollTop = filteredIdx * LINE_HEIGHT - tab.scrollEl.clientHeight / 2;
  tab.scrollEl.scrollTop = Math.max(0, targetScrollTop);
}

function updateSearchCountDisplay() {
  const total = state.searchMatches.length;
  if (total === 0) return;
  document.getElementById('searchCount').textContent = `${state.searchCurrent + 1} / ${total}`;
}

function renderSidebarSearchResults(matches) {
  const panel = document.getElementById('searchResultsList');
  const title = document.getElementById('searchResultsTitle');
  title.textContent = `Results (${matches.length})`;

  if (matches.length === 0) {
    panel.innerHTML = `<div style="padding:16px 14px;color:var(--text-muted);font-size:12px;font-family:var(--font-mono);">No results</div>`;
    return;
  }

  // Deduplicate by line
  const seen = new Set();
  const uniqueMatches = matches.filter(m => {
    if (seen.has(m.origIdx)) return false;
    seen.add(m.origIdx); return true;
  });

  const re = buildSearchRegex();
  const frag = document.createDocumentFragment();
  const MAX_SIDEBAR = 500;
  for (let i = 0; i < Math.min(uniqueMatches.length, MAX_SIDEBAR); i++) {
    const m = uniqueMatches[i];
    const item = document.createElement('div');
    item.className = 'search-result-item';
    item.innerHTML = `
      <div class="search-result-line">Line ${m.origIdx + 1}</div>
      <div class="search-result-text">${highlightSearchResult(m.text, re)}</div>
    `;
    item.addEventListener('click', () => {
      // Find first match for this line in searchMatches
      const idx = state.searchMatches.findIndex(sm => sm.origIdx === m.origIdx);
      if (idx >= 0) {
        state.searchCurrent = idx;
        const tab = getActiveTab();
        if (tab) {
          renderVisibleLines(tab);
          scrollToSearchMatch();
          updateSearchCountDisplay();
        }
      }
    });
    frag.appendChild(item);
  }

  if (uniqueMatches.length > MAX_SIDEBAR) {
    const more = document.createElement('div');
    more.style.cssText = 'padding:8px 14px;color:var(--text-muted);font-size:11px;text-align:center;';
    more.textContent = `... and ${uniqueMatches.length - MAX_SIDEBAR} more`;
    frag.appendChild(more);
  }

  panel.innerHTML = '';
  panel.appendChild(frag);
}

function highlightSearchResult(text, re) {
  if (!re || !text) return escapeHtml(text || '');
  re.lastIndex = 0;
  let result = '';
  let last = 0;
  let m;
  const short = text.length > 120 ? text.slice(0, 120) + '…' : text;
  const shortRe = new RegExp(re.source, re.flags.replace('g','') + 'g');
  shortRe.lastIndex = 0;
  while ((m = shortRe.exec(short)) !== null) {
    result += escapeHtml(short.slice(last, m.index));
    result += `<mark>${escapeHtml(m[0])}</mark>`;
    last = m.index + m[0].length;
    if (m[0].length === 0) shortRe.lastIndex++;
  }
  result += escapeHtml(short.slice(last));
  return result;
}

function toggleCase() {
  state.searchCase = !state.searchCase;
  document.getElementById('caseBtn').classList.toggle('active', state.searchCase);
  if (state.searchQuery) performSearch();
}

function toggleRegex() {
  state.searchRegex = !state.searchRegex;
  document.getElementById('regexBtn').classList.toggle('active', state.searchRegex);
  if (state.searchQuery) performSearch();
}

function toggleAnd() {
  state.searchAnd = !state.searchAnd;
  const btn = document.getElementById('andBtn');
  btn.textContent = state.searchAnd ? 'AND' : 'OR';
  btn.classList.toggle('active', state.searchAnd);
  if (state.searchQuery) performSearch();
}

// ─── STATS & UI UPDATES ───────────────────────────────────────
function updateStats(tab) {
  if (!tab) return;
  const levels = ['FATAL','ERROR','WARN','INFO','DEBUG','TRACE','SIP'];
  for (const l of levels) {
    const el = document.getElementById(`stat-${l}`);
    if (el) el.textContent = (tab.counts[l] || 0).toLocaleString();
  }

  // SIP stats
  const sipLines = tab.lines.filter(l => l.level === 'SIP');
  const methodCounts = {};
  const codeCounts   = {};
  for (const l of sipLines) {
    if (l.sipMethod) methodCounts[l.sipMethod] = (methodCounts[l.sipMethod] || 0) + 1;
    if (l.sipCode)   codeCounts[l.sipCode]     = (codeCounts[l.sipCode] || 0) + 1;
  }
  const sipStatsEl = document.getElementById('sipStats');
  if (Object.keys(methodCounts).length === 0) {
    sipStatsEl.textContent = 'No SIP messages found.';
  } else {
    sipStatsEl.innerHTML = '<b style="color:var(--log-sip)">Method Counts</b><br>' +
      Object.entries(methodCounts).sort((a,b)=>b[1]-a[1]).map(([k,v])=>`${k}: <b>${v}</b>`).join('<br>') +
      '<br><br><b style="color:var(--log-sip)">Response Codes</b><br>' +
      Object.entries(codeCounts).sort((a,b)=>a[0].localeCompare(b[0])).map(([k,v])=>`${k}: <b>${v}</b>`).join('<br>');
  }
}

function updateBadges(tab) {
  if (!tab) return;
  const levels = ['ALL','FATAL','ERROR','WARN','INFO','DEBUG','TRACE','SIP'];
  for (const l of levels) {
    const el = document.getElementById(`cnt-${l}`);
    if (el) el.textContent = (tab.counts[l] || 0).toLocaleString();
  }
}

function updateStatusBar(tab) {
  if (!tab) return;
  const statusEl = document.getElementById('statusMain');
  statusEl.className = 'status-item ready';
  document.getElementById('statusText').textContent = 'Ready';
  document.getElementById('statusLines').textContent = `${tab.lines.length.toLocaleString()} lines`;
  const filtered = tab.filteredLines.length;
  const total    = tab.lines.length;
  document.getElementById('statusFiltered').textContent =
    filtered === total ? 'Showing all' : `Filtered: ${filtered.toLocaleString()} / ${total.toLocaleString()}`;
}

function resetUI() {
  const levels = ['ALL','FATAL','ERROR','WARN','INFO','DEBUG','TRACE','SIP'];
  for (const l of levels) {
    const el = document.getElementById(`cnt-${l}`);
    if (el) el.textContent = '0';
    const s = document.getElementById(`stat-${l}`);
    if (s) s.textContent = '0';
  }
  document.getElementById('statusLines').textContent = '0 lines';
  document.getElementById('statusFiltered').textContent = 'Showing all';
}

// ─── UI TOGGLES ───────────────────────────────────────────────
function toggleSidebar() {
  state.sidebarOpen = !state.sidebarOpen;
  document.getElementById('sidebar').classList.toggle('collapsed', !state.sidebarOpen);
  const tab = getActiveTab();
  if (tab) setTimeout(() => renderVisibleLines(tab), 250);
}

function toggleSipPanel() {
  state.sipPanelOpen = !state.sipPanelOpen;
  document.getElementById('sipPanel').classList.toggle('visible', state.sipPanelOpen);
  const tab = getActiveTab();
  if (tab) setTimeout(() => renderVisibleLines(tab), 50);
}

// ─── LOADING / PROGRESS ───────────────────────────────────────
function showLoading(show, text = '', sub = '') {
  const overlay = document.getElementById('loadingOverlay');
  overlay.classList.toggle('visible', show);
  if (text) document.getElementById('loadingText').textContent = text;
  if (sub)  document.getElementById('loadingSub').textContent  = sub;
}

function setProgress(pct) {
  const bar = document.getElementById('progressBar');
  bar.style.display = pct > 0 && pct < 100 ? 'block' : 'none';
  bar.style.width = pct + '%';
}
function updateProgress(pct) {
  setProgress(pct);
  if (pct >= 100) setTimeout(() => setProgress(0), 300);
}

// ─── KEYBOARD SHORTCUTS ───────────────────────────────────────
document.addEventListener('keydown', (e) => {
  const meta = e.metaKey || e.ctrlKey;

  if (meta && e.key === 'o') { e.preventDefault(); triggerFileOpen(); }
  if (meta && e.key === 'f') { e.preventDefault(); document.getElementById('searchInput').focus(); document.getElementById('searchInput').select(); }
  if (meta && e.key === 'w') {
    e.preventDefault();
    const tab = getActiveTab();
    if (tab) closeTab(e, tab.id);
  }
  if (meta && e.key === 'b') { e.preventDefault(); toggleSidebar(); }
  // Tab navigation: Cmd+[ and Cmd+]
  if (meta && e.key === '[') {
    const idx = state.tabs.findIndex(t => t.id === state.activeTabId);
    if (idx > 0) activateTab(state.tabs[idx - 1].id);
  }
  if (meta && e.key === ']') {
    const idx = state.tabs.findIndex(t => t.id === state.activeTabId);
    if (idx < state.tabs.length - 1) activateTab(state.tabs[idx + 1].id);
  }
  // Escape clears search
  if (e.key === 'Escape') {
    document.getElementById('searchInput').value = '';
    state.searchQuery = '';
    state.searchMatches = [];
    state.searchCurrent = -1;
    document.getElementById('searchCount').textContent = '';
    renderSidebarSearchResults([]);
    const tab = getActiveTab();
    if (tab) renderVisibleLines(tab);
  }
});

// ─── HELPERS ──────────────────────────────────────────────────
function escapeHtml(str) {
  if (!str) return '';
  return str
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function formatBytes(bytes) {
  if (bytes < 1024) return bytes + ' B';
  if (bytes < 1048576) return (bytes / 1024).toFixed(1) + ' KB';
  if (bytes < 1073741824) return (bytes / 1048576).toFixed(1) + ' MB';
  return (bytes / 1073741824).toFixed(2) + ' GB';
}

// ─── INIT ─────────────────────────────────────────────────────
// Resize observer to re-render on window resize
const resizeObserver = new ResizeObserver(() => {
  const tab = getActiveTab();
  if (tab) renderVisibleLines(tab);
});
resizeObserver.observe(document.getElementById('content'));

// Paste demo log for first visit
window.__demo = function() {
  // sipflow.js may override window.generateDemoLog — use that if available
  const fn = window.generateDemoLog || generateDemoLog;
  const demo = fn();
  const blob = new Blob([demo], { type: 'text/plain' });
  const file = new File([blob], 'demo.log', { type: 'text/plain' });
  loadFile(file);
};

function generateDemoLog() {
  const levels = ['ERROR','WARN','INFO','DEBUG','TRACE','FATAL'];
  const sip = [
    'INVITE sip:alice@example.com SIP/2.0',
    'SIP/2.0 100 Trying',
    'SIP/2.0 180 Ringing',
    'SIP/2.0 200 OK',
    'ACK sip:alice@example.com SIP/2.0',
    'BYE sip:alice@example.com SIP/2.0',
    'SIP/2.0 487 Request Terminated',
    'REGISTER sip:registrar.example.com SIP/2.0',
    'SIP/2.0 401 Unauthorized',
    'SIP/2.0 403 Forbidden',
    'SIP/2.0 404 Not Found',
    'CANCEL sip:alice@example.com SIP/2.0',
    'OPTIONS sip:server.example.com SIP/2.0',
    'SIP/2.0 503 Service Unavailable',
    'SUBSCRIBE sip:bob@example.com SIP/2.0',
    'NOTIFY sip:alice@example.com SIP/2.0',
  ];
  const msgs = {
    ERROR: ['NullPointerException at UserService.java:142','Connection refused: db:5432','Unhandled exception in request handler','Authentication failed for user admin','Stack overflow in recursive function','OutOfMemoryError: Java heap space'],
    WARN:  ['Deprecated API called: /v1/users','Slow query: 2340ms SELECT * FROM logs','Memory usage 89% threshold reached','Connection pool exhausted, waiting...','SSL certificate expires in 7 days','Retry attempt 3/5 for service call'],
    INFO:  ['Server started on port 8080','User logged in: john@example.com','Request processed successfully in 45ms','Cache refreshed: 12,345 entries loaded','Scheduled job completed: cleanup_temp','Kafka consumer connected to partition 0'],
    DEBUG: ['Processing request id=abc123 method=POST','Entering UserController.createUser()','SQL: SELECT id,name FROM users WHERE active=1','Cache HIT for key user:profile:42','Thread pool size: 8 active, 3 idle','JWT token validated for subject=12345'],
    TRACE: ['Entering validateToken() with args=[Bearer eyJ...]','SQL params: [42, true, "admin"]','HTTP response headers: Content-Type: application/json','Stack frame: com.example.App.main(App.java:22)','GC: Minor GC 28ms freed 156MB','Event bus dispatch: USER_CREATED to 3 handlers'],
    FATAL: ['FATAL: Cannot bind to port 443, address in use','FATAL: Database connection lost, shutdown initiated','FATAL: Config file missing: /etc/app/config.yml','FATAL: Disk space critical: 99.8% used'],
  };
  const lines = [];
  const now = new Date();
  for (let i = 0; i < 5000; i++) {
    const ts = new Date(now.getTime() - (5000 - i) * 1200).toISOString().replace('T',' ').slice(0,23);
    const r = Math.random();
    if (r < 0.12) {
      lines.push(`${ts} [SIP] ${sip[Math.floor(Math.random()*sip.length)]} From: sip:+6281234${Math.floor(Math.random()*90000+10000)}@pbx.local`);
    } else {
      const lv = levels[Math.floor(Math.random() * levels.length)];
      const msg = msgs[lv][Math.floor(Math.random()*msgs[lv].length)];
      const thread = `[thread-${Math.floor(Math.random()*16)}]`;
      lines.push(`${ts} ${lv} ${thread} ${msg}`);
    }
  }
  return lines.join('\n');
};

// ─── FILE CACHE (IndexedDB) ───────────────────────────────────
const IDB_NAME    = 'logvault_files';
const IDB_VERSION = 1;
const IDB_STORE   = 'files';
const IDB_MAX_MB  = 120;   // skip cache if file > 120 MB

function idbOpen() {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(IDB_NAME, IDB_VERSION);
    req.onupgradeneeded = e => {
      const db = e.target.result;
      if (!db.objectStoreNames.contains(IDB_STORE))
        db.createObjectStore(IDB_STORE, { keyPath: 'id' });
    };
    req.onsuccess = e => resolve(e.target.result);
    req.onerror   = ()  => reject(req.error);
  });
}

async function idbSaveFile(name, text, size) {
  if (size > IDB_MAX_MB * 1024 * 1024) return;
  try {
    const db = await idbOpen();
    await new Promise((res, rej) => {
      const tx = db.transaction(IDB_STORE, 'readwrite');
      tx.objectStore(IDB_STORE).put({ id: name, name, text, size, savedAt: Date.now() });
      tx.oncomplete = res;
      tx.onerror    = () => rej(tx.error);
    });
  } catch (e) { console.warn('IDB save failed:', e); }
}

async function idbGetAllFiles() {
  try {
    const db = await idbOpen();
    return new Promise((res, rej) => {
      const tx  = db.transaction(IDB_STORE, 'readonly');
      const req = tx.objectStore(IDB_STORE).getAll();
      req.onsuccess = () => res(req.result || []);
      req.onerror   = () => rej(req.error);
    });
  } catch { return []; }
}

async function idbClearAll() {
  try {
    const db = await idbOpen();
    await new Promise((res, rej) => {
      const tx = db.transaction(IDB_STORE, 'readwrite');
      tx.objectStore(IDB_STORE).clear();
      tx.oncomplete = res;
      tx.onerror    = () => rej(tx.error);
    });
  } catch {}
}

async function checkCachedFiles() {
  const files = await idbGetAllFiles();
  if (!files.length) return;

  const totalSize = files.reduce((s, f) => s + (f.size || 0), 0);
  const banner    = document.createElement('div');
  banner.id       = 'cacheRestoreBanner';

  const topOffset = 38 + 40 + 52; // titlebar + tabbar + toolbar
  banner.style.cssText = `
    position:fixed;top:${topOffset}px;left:0;right:0;z-index:7000;
    background:var(--bg-panel);border-bottom:2px solid var(--accent-blue);
    padding:9px 16px;display:flex;align-items:center;gap:12px;
    font-size:12px;font-family:var(--font-ui);color:var(--text-primary);
    box-shadow:0 4px 16px rgba(0,0,0,0.35);`;

  const names = files.map(f => `<b>${escapeHtml(f.name)}</b>`).join(', ');
  banner.innerHTML = `
    <span style="font-size:18px;">💾</span>
    <span style="flex:1;">${files.length} file tersimpan di cache (${formatBytes(totalSize)}): ${names}</span>
    <button onclick="restoreCachedFiles()" style="
      background:var(--accent-blue);color:#000;border:none;border-radius:4px;
      padding:5px 14px;font-size:11.5px;font-weight:600;cursor:pointer;white-space:nowrap;">
      ↩ Pulihkan
    </button>
    <button onclick="clearAllCacheAndBanner()" style="
      background:var(--bg-hover);color:var(--text-secondary);border:1px solid var(--border);
      border-radius:4px;padding:5px 12px;font-size:11.5px;cursor:pointer;white-space:nowrap;">
      🗑 Hapus Cache
    </button>
    <button onclick="document.getElementById('cacheRestoreBanner').remove()" style="
      background:transparent;color:var(--text-muted);border:none;font-size:18px;
      cursor:pointer;padding:0 4px;line-height:1;">✕</button>`;

  document.body.appendChild(banner);
}

async function restoreCachedFiles() {
  const banner = document.getElementById('cacheRestoreBanner');
  if (banner) banner.remove();
  const files = await idbGetAllFiles();
  for (const f of files) {
    await new Promise(resolve => processText(f.text, { name: f.name, size: f.size }, resolve));
  }
}

async function clearAllCacheAndBanner() {
  await idbClearAll();
  const banner = document.getElementById('cacheRestoreBanner');
  if (banner) banner.remove();
  aiToast('Cache file dihapus.');
}

// Check for cached files on startup
document.addEventListener('DOMContentLoaded', () => checkCachedFiles());

// Show demo hint
console.log('%c LogVault ready! %c Type __demo() in console to load sample log ',
  'background:#4dabf7;color:#000;font-weight:bold;padding:4px 8px;',
  'background:#222328;color:#8b8d97;padding:4px 8px;'
);

// ─── AI ASSISTANT PLUGIN (Multi-Provider) ────────────────────
// Tidak ada auto-popup saat halaman pertama dibuka.

const AI_PROVIDERS = {
  deepseek: {
    name: 'DeepSeek', icon: '🔷',
    baseUrl: 'https://api.deepseek.com',
    models: [
      { id: 'deepseek-chat',     label: 'V3 Chat (default)' },
      { id: 'deepseek-reasoner', label: 'R1 Reasoner' },
    ],
    keyHint: 'sk-...',
    defaultKey: 'sk-11ca71356607411dad3f60f237f2490d',
  },
  groq: {
    name: 'Groq', icon: '⚡',
    baseUrl: 'https://api.groq.com/openai',
    models: [
      { id: 'llama-3.3-70b-versatile', label: 'Llama 3.3 70B' },
      { id: 'llama-3.1-8b-instant',    label: 'Llama 3.1 8B (cepat)' },
      { id: 'mixtral-8x7b-32768',      label: 'Mixtral 8x7B' },
    ],
    keyHint: 'gsk_...',
    defaultKey: '',
  },
  openai: {
    name: 'OpenAI', icon: '🟢',
    baseUrl: 'https://api.openai.com',
    models: [
      { id: 'gpt-4o',      label: 'GPT-4o' },
      { id: 'gpt-4o-mini', label: 'GPT-4o Mini' },
      { id: 'o3-mini',     label: 'o3-mini' },
    ],
    keyHint: 'sk-...',
    defaultKey: '',
  },
  openrouter: {
    name: 'OpenRouter', icon: '🌐',
    baseUrl: 'https://openrouter.ai/api',
    models: [
      { id: 'deepseek/deepseek-chat-v3-0324:free',     label: 'DeepSeek V3 (Free)' },
      { id: 'google/gemini-2.0-flash-exp:free',         label: 'Gemini 2.0 Flash (Free)' },
      { id: 'meta-llama/llama-3.3-70b-instruct:free',  label: 'Llama 3.3 70B (Free)' },
      { id: 'openai/gpt-4o',                           label: 'GPT-4o' },
      { id: 'anthropic/claude-3-5-sonnet',             label: 'Claude 3.5 Sonnet' },
    ],
    keyHint: 'sk-or-...',
    defaultKey: '',
  },
  custom: {
    name: 'Custom', icon: '⚙',
    baseUrl: '',
    models: [],
    keyHint: 'API Key...',
    defaultKey: '',
    hasCustomUrl:   true,
    hasCustomModel: true,
  },
};

// ── Storage helpers ───────────────────────────────────────────
const _AI_PFX = 'logvault_ai_';
const aiGet  = (k, fb = '') => localStorage.getItem(_AI_PFX + k) ?? fb;
const aiSet  = (k, v)       => localStorage.setItem(_AI_PFX + k, v);
const aiDel  = (k)          => localStorage.removeItem(_AI_PFX + k);

function aiActiveProvider()    { return aiGet('provider', 'deepseek'); }
function aiProviderKey(pid)    { return aiGet(`key_${pid}`)   || AI_PROVIDERS[pid]?.defaultKey || ''; }
function aiProviderModel(pid)  { return aiGet(`model_${pid}`) || AI_PROVIDERS[pid]?.models[0]?.id || ''; }
function aiProviderBaseUrl(pid){ return pid === 'custom' ? aiGet('custom_url') : (AI_PROVIDERS[pid]?.baseUrl || ''); }

let _aiContextLine = null;

// ── Context menu ─────────────────────────────────────────────
function aiShowContextMenu(e, lineObj) {
  _aiContextLine = lineObj;
  const menu = document.getElementById('aiContextMenu');
  menu.style.display = 'block';
  const mw = 220, mh = 42;
  menu.style.left = Math.min(e.clientX, window.innerWidth  - mw - 6) + 'px';
  menu.style.top  = Math.min(e.clientY, window.innerHeight - mh - 6) + 'px';
  setTimeout(() => document.addEventListener('click', aiHideContextMenu, { once: true }), 0);
}

function aiHideContextMenu() {
  document.getElementById('aiContextMenu').style.display = 'none';
}

function openAiPanelFromContext() {
  aiHideContextMenu();
  if (_aiContextLine) aiOpenPanel(_aiContextLine);
}

// ── Panel ─────────────────────────────────────────────────────
function aiOpenPanel(lineObj) {
  const panel = document.getElementById('aiPanel');
  const logEl = document.getElementById('aiPanelLogLine');

  logEl.textContent = lineObj.raw;
  logEl.className   = `ai-logtext level-${lineObj.level}`;
  panel.dataset.lineRaw = lineObj.raw;
  panel.dataset.lineIdx = lineObj.idx;

  document.getElementById('aiRespArea').innerHTML =
    '<div class="ai-hint">Ketik pertanyaan lalu tekan <b>✨ Tanya AI</b>.</div>';
  document.getElementById('aiQuestion').value = '';

  panel.classList.add('visible');
  aiRefreshPanelStatus();
  document.getElementById('aiQuestion').focus();
}

function closeAiPanel() {
  document.getElementById('aiPanel').classList.remove('visible');
}

function toggleAiPanel() {
  const panel = document.getElementById('aiPanel');
  if (panel.classList.contains('visible')) {
    closeAiPanel();
  } else {
    const highlighted = document.querySelector('.log-line.highlighted');
    if (highlighted) {
      const tab = getActiveTab();
      const origIdx = parseInt(highlighted.dataset.origIdx, 10);
      const lineObj = tab?.lines[origIdx];
      if (lineObj) { aiOpenPanel(lineObj); return; }
    }
    panel.classList.add('visible');
    aiRefreshPanelStatus();
  }
}

function aiRefreshPanelStatus() {
  const pid = aiActiveProvider();
  const p   = AI_PROVIDERS[pid];
  const key = aiProviderKey(pid);
  const mid = aiProviderModel(pid);
  const ml  = p?.models.find(m => m.id === mid)?.label || mid;
  const el  = document.getElementById('aiPanelStatus');
  if (!el) return;
  el.innerHTML = key
    ? `<span style="color:var(--accent-green)">●</span> ${p?.icon||''} ${p?.name||pid} · <span style="color:var(--text-muted)">${ml}</span>`
    : `<span style="color:var(--log-warn)">⚠ API key belum diset —</span> <span style="cursor:pointer;color:var(--accent-purple);text-decoration:underline;" onclick="openAiSettingsModal()">Konfigurasi</span>`;
}

// ── Prompt ────────────────────────────────────────────────────
function aiBuildPrompt() {
  const panel   = document.getElementById('aiPanel');
  const logLine = panel.dataset.lineRaw || '(tidak ada baris dipilih)';
  const q = document.getElementById('aiQuestion').value.trim() ||
    'Jelaskan apa yang terjadi pada baris log ini secara singkat dan mudah dipahami. Sebutkan jika ada indikasi error atau masalah.';
  return `Saya menganalisis log file. Berikut satu baris log:\n\n\`\`\`\n${logLine}\n\`\`\`\n\n${q}`;
}

function aiCopyPrompt() {
  navigator.clipboard.writeText(aiBuildPrompt())
    .then(() => aiToast('Prompt di-copy!'))
    .catch(() => aiToast('Gagal copy'));
}

function aiOpenClaude() {
  aiCopyPrompt();
  setTimeout(() => window.open('https://claude.ai', '_blank'), 300);
  aiToast('Prompt di-copy! Paste di Claude.ai.');
}

// ── Core API call (OpenAI-compatible) ────────────────────────
async function aiCallApi(baseUrl, key, model, prompt) {
  const resp = await fetch(`${baseUrl}/v1/chat/completions`, {
    method: 'POST',
    headers: {
      'Content-Type':  'application/json',
      'Authorization': `Bearer ${key}`,
    },
    body: JSON.stringify({
      model,
      max_tokens: 1024,
      messages: [{ role: 'user', content: prompt }],
    }),
  });
  if (!resp.ok) {
    const err = await resp.json().catch(() => ({}));
    throw new Error(err.error?.message || `HTTP ${resp.status}`);
  }
  return resp.json();
}

// ── Ask AI ────────────────────────────────────────────────────
async function aiAskDirect() {
  const pid     = aiActiveProvider();
  const key     = aiProviderKey(pid);
  const model   = aiProviderModel(pid);
  const baseUrl = aiProviderBaseUrl(pid);
  const p       = AI_PROVIDERS[pid];

  if (!key) {
    openAiSettingsModal();
    aiToast('Masukkan API key dulu.');
    return;
  }

  const respArea = document.getElementById('aiRespArea');
  respArea.innerHTML = `<div class="ai-loading">Menunggu ${p?.name || pid}...</div>`;

  try {
    const data      = await aiCallApi(baseUrl, key, model, aiBuildPrompt());
    const reasoning = data.choices?.[0]?.message?.reasoning_content;
    const answer    = data.choices?.[0]?.message?.content || '(tidak ada respons)';

    let html = '';
    if (reasoning) html += `<div class="ai-reasoning-box"><span class="ai-reasoning-label">💭 Reasoning</span><br>${formatAiText(reasoning)}</div>`;
    html += `<div class="ai-resp-text">${formatAiText(answer)}</div>`;
    const mLabel = p?.models.find(m => m.id === model)?.label || model;
    html += `<div class="ai-model-badge">${p?.icon||''} ${p?.name||pid} · ${mLabel}</div>`;
    respArea.innerHTML = html;

  } catch (err) {
    const isCors = err instanceof TypeError || err.message.includes('Failed to fetch') || err.message.includes('NetworkError');
    respArea.innerHTML = `
      <div class="ai-error">❌ ${escapeHtml(err.message)}</div>
      ${isCors ? `<div class="ai-cors-note">Provider ini memblokir panggilan langsung dari browser (CORS).<br>
        Coba <b>⚡ Groq</b> atau <b>🌐 OpenRouter</b> — keduanya mendukung CORS.<br>
        Atau gunakan <b>🌐 Claude.ai</b> dengan copy prompt.</div>` : ''}`;
  }
}

// ── AI Settings Modal ─────────────────────────────────────────
function openAiSettingsModal() {
  document.getElementById('aiSettingsModal').classList.remove('ai-modal-hidden');
  aiRenderProviderSidebar();
  aiRenderProviderForm(aiActiveProvider());
  document.getElementById('aiTestResult').innerHTML = '';
}

function closeAiSettingsModal() {
  document.getElementById('aiSettingsModal').classList.add('ai-modal-hidden');
}

function aiRenderProviderSidebar() {
  const list   = document.getElementById('aiProviderList');
  const active = aiActiveProvider();
  list.innerHTML = '';
  for (const [pid, p] of Object.entries(AI_PROVIDERS)) {
    const hasKey = !!aiProviderKey(pid);
    const btn = document.createElement('div');
    btn.className  = 'ai-prov-btn' + (pid === active ? ' active' : '');
    btn.innerHTML  = `
      <span class="ai-prov-icon">${p.icon}</span>
      <span class="ai-prov-name">${p.name}</span>
      <span class="ai-prov-dot" style="background:${hasKey ? 'var(--accent-green)' : 'var(--border)'};"></span>`;
    btn.onclick = () => {
      document.querySelectorAll('.ai-prov-btn').forEach(b => b.classList.remove('active'));
      btn.classList.add('active');
      aiRenderProviderForm(pid);
      document.getElementById('aiTestResult').innerHTML = '';
    };
    list.appendChild(btn);
  }
}

function aiRenderProviderForm(pid) {
  const p    = AI_PROVIDERS[pid];
  const key  = aiProviderKey(pid);
  const mid  = aiProviderModel(pid);
  const burl = pid === 'custom' ? aiGet('custom_url') : p.baseUrl;
  const el   = document.getElementById('aiProviderForm');

  const modelOpts = p.models.map(m =>
    `<option value="${m.id}" ${m.id === mid ? 'selected' : ''}>${m.label}</option>`
  ).join('');

  el.innerHTML = `
    <input type="hidden" id="aiFormPid" value="${pid}" />

    <div class="ai-sf-row">
      <label class="ai-sf-lbl">Provider</label>
      <span class="ai-sf-val">${p.icon} ${p.name}</span>
    </div>

    ${p.hasCustomUrl ? `
    <div class="ai-sf-row">
      <label class="ai-sf-lbl">Base URL</label>
      <input class="ai-sf-inp" id="aiFormUrl" value="${escapeHtml(burl)}" placeholder="http://localhost:1234" />
    </div>` : `
    <div class="ai-sf-row">
      <label class="ai-sf-lbl">Endpoint</label>
      <span class="ai-sf-endpoint">${p.baseUrl}/v1/chat/completions</span>
    </div>`}

    <div class="ai-sf-row">
      <label class="ai-sf-lbl">API Key</label>
      <div style="display:flex;gap:6px;flex:1;">
        <input class="ai-sf-inp" id="aiFormKey" type="password" value="${escapeHtml(key)}" placeholder="${p.keyHint}" style="flex:1;" />
        <button class="ai-sf-eye" onclick="aiToggleKeyVisibility()" title="Tampilkan/sembunyikan">👁</button>
      </div>
    </div>

    <div class="ai-sf-row">
      <label class="ai-sf-lbl">Model</label>
      ${p.hasCustomModel
        ? `<input class="ai-sf-inp" id="aiFormModel" value="${escapeHtml(mid)}" placeholder="nama-model" />`
        : `<select class="ai-sf-sel" id="aiFormModel">${modelOpts}</select>`}
    </div>
  `;
}

function aiToggleKeyVisibility() {
  const inp = document.getElementById('aiFormKey');
  if (!inp) return;
  inp.type = inp.type === 'password' ? 'text' : 'password';
}

async function aiTestConnection() {
  const pid   = document.getElementById('aiFormPid')?.value;
  const key   = document.getElementById('aiFormKey')?.value.trim();
  const model = document.getElementById('aiFormModel')?.value;
  const burl  = document.getElementById('aiFormUrl')?.value.trim()
              || AI_PROVIDERS[pid]?.baseUrl || '';
  const resEl = document.getElementById('aiTestResult');

  if (!key || !burl) {
    resEl.innerHTML = '<span style="color:var(--log-warn)">⚠ Isi API key dulu.</span>';
    return;
  }
  resEl.innerHTML = '<span style="color:var(--text-muted)">⏳ Menguji koneksi...</span>';

  try {
    const data = await aiCallApi(burl, key, model, 'Reply with exactly: OK');
    const got  = (data.choices?.[0]?.message?.content || '').slice(0, 60);
    resEl.innerHTML = `<span style="color:var(--accent-green)">✅ Berhasil! Respons: "${escapeHtml(got)}"</span>`;
  } catch (err) {
    const isCors = err instanceof TypeError || err.message.includes('Failed to fetch');
    resEl.innerHTML = isCors
      ? `<span style="color:var(--log-error)">❌ CORS blocked — provider tidak support direct browser call</span>`
      : `<span style="color:var(--log-error)">❌ ${escapeHtml(err.message)}</span>`;
  }
}

function aiSaveFromModal() {
  const pid   = document.getElementById('aiFormPid')?.value;
  const key   = document.getElementById('aiFormKey')?.value.trim();
  const model = document.getElementById('aiFormModel')?.value;
  const url   = document.getElementById('aiFormUrl')?.value.trim();

  if (!pid) return;
  aiSet('provider', pid);
  key   ? aiSet(`key_${pid}`, key)   : aiDel(`key_${pid}`);
  model ? aiSet(`model_${pid}`, model) : aiDel(`model_${pid}`);
  if (url) aiSet('custom_url', url);

  aiRefreshPanelStatus();
  closeAiSettingsModal();
  aiToast(`✅ ${AI_PROVIDERS[pid]?.name || pid} disimpan sebagai provider aktif.`);
}

// ── Format ────────────────────────────────────────────────────
function formatAiText(text) {
  return escapeHtml(text)
    .replace(/`([^`]+)`/g, '<code>$1</code>')
    .replace(/\n/g, '<br>');
}

// ── Toast ─────────────────────────────────────────────────────
function aiToast(msg) {
  const el = document.getElementById('aiFloatToast');
  if (!el) return;
  el.textContent = msg;
  el.classList.add('show');
  clearTimeout(el._timer);
  el._timer = setTimeout(() => el.classList.remove('show'), 2800);
}

// ── Init ──────────────────────────────────────────────────────
(function aiInit() {
  // Set DeepSeek default key on first run
  if (!aiGet(`key_deepseek`)) aiSet('key_deepseek', AI_PROVIDERS.deepseek.defaultKey);
  if (!aiGet('provider'))     aiSet('provider', 'deepseek');

  const ready = () => aiRefreshPanelStatus();
  if (document.readyState === 'loading')
    document.addEventListener('DOMContentLoaded', ready);
  else
    ready();
})();
