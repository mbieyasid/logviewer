# M7 — SIP Flow Analyzer v7: Unified Ladder (TranslatorX-style)

> **Project:** LogVault (browser-based log viewer, pure HTML/CSS/JS, zero deps, no build step)
> **Primary file to edit:** `sipflow.js`
> **Minor edits:** `index.html` (one toolbar control + minor CSS), no changes to `app.js`
> **Constraint:** vanilla JS only — no new libraries, no bundler, no framework. Must keep running by just opening `index.html`.

---

## 0. Context — read before coding

`sipflow.js` already parses SIP into a **flat array of message objects** via four parsers
(`sfParseBlock`, `sfParseSIPT`, `sfParseSDL`, `sfParseInline`), selected by `sfDetectFormat(tab)`
in `sfBuild(tab)`. Each message has this schema (do NOT change it; you may *add* fields only):

```
{
  origIdx, raw, ts, callId,
  from, fromFull, to, toFull,
  via, cseqNum, cseqMethod, reason,
  isReq, isResp, method, rCode, rText,
  srcIp, dstIp, direction, peerIp,
  trunkName, ccbId            // (trunkName/ccbId only on SIPT)
}
```

The current pipeline is **per-call**:
`sfGroup(messages)` buckets by `callId` → each call gets `.actors` (built by `sfBuildActors`,
max 8 columns *scoped to one call*) → the user picks one Call-ID → `sfGenerate` → `sfRender()`
draws **one** call as an HTML table (sticky actor header + per-message rows with CSS arrows,
column mapping via `sfActorIdx(msg, actors)`).

**Problem:** every call is an isolated ladder. A B2BUA call (two dialogs / two Call-IDs,
e.g. CSeq leg `1/2/3` vs `101/102/103`) can only be seen one leg at a time, so the relationship
between legs is invisible.

**Goal of M7:** add a **single unified ladder** (TranslatorX-style) where *all* participants
across *all* calls become columns at once, and *all* messages are shown in one global,
time-ordered lifeline — so inter-leg relationships are readable on one diagram.

---

## 1. Objective (definition of done)

Add a **Unified view** alongside the existing Per-call view, toggled in the toolbar.

In Unified view:
1. **One shared set of columns** = canonical, de-duplicated participants drawn from *every* message
   (e.g. `MTP_2`, `CFB_5`, `csfmccdev07/09/15`, plus IPs), not per-call actors.
2. **One global lifeline**: all messages from all calls sorted by timestamp ascending, shown as
   rows top-to-bottom on the shared columns.
3. **Leg pairing is visible**: every arrow label carries CSeq, e.g.
   `200 OK w/ SDP (101 INVITE)`, `BYE (3 BYE)` vs `BYE (103 BYE)`. Each Call-ID (dialog) gets a
   distinct, stable color so the two legs of a B2BUA read as two colored threads on one diagram.
4. **Search highlights, never filters**: typing ANI / Session-ID / Call-ID / method dims
   non-matching rows and accents matching ones; the ladder stays whole (do not remove rows).

The existing **Per-call view must remain fully intact** and regression-free. M7 is additive.

---

## 2. New concepts to implement

### 2.1 Participant registry + identity resolution  *(the hard part — do this first)*

Add `sfBuildParticipants(allMessages)` that returns:
```
{ participants: [ {id, label, type, aliases:Set} , ... ],   // ordered columns
  aliasMap: Map(aliasString -> participantId) }
```

Rules:
- Candidate identifiers per message endpoint: `from`/`to` (user@host), `srcIp`/`dstIp`,
  `peerIp`, `trunkName`, and the human strings inside `fromFull`/`toFull`.
- **Merge aliases into one participant.** The same host frequently appears as an IP in one
  message and as a hostname / trunk name in another (SIPT carries `trunkName` + `remoteIp`
  together — use that co-occurrence as a strong alias link). Collapse them to a single column.
- **Collapse "self".** `'self'`, the detected `selfIp`, and `'CUCM'` map to one participant
  (label it with the real host IP/name if known, else `self`).
- **Primary label preference:** human-readable name (trunkName / hostname) > `user@host` > IP.
- `type` ∈ {`caller`,`callee`,`proxy`,`self`,`unknown`} for coloring — best-effort, default
  `proxy`/`unknown`.
- **Column ordering (minimize crossings):** order by first-appearance timestamp as a baseline,
  then a light adjacency pass — participants that exchange the most messages should sit next to
  each other; put the busiest hub (the B2BUA / self) toward the middle. A simple greedy heuristic
  is fine; document it in a comment. Do **not** cap at 8 here — unified view may have more
  columns (allow horizontal scroll, which the canvas already supports).

Add `sfParticipantIdx(msg, participants, aliasMap)` — the unified analogue of `sfActorIdx`.
It resolves a message's from/to to column indices using `aliasMap` first, then the same
fuzzy fallbacks `sfActorIdx` already uses (`user@host` prefix match, direction-based fallback).

### 2.2 Global event stream

Add `sfBuildGlobalStream()`:
- Flatten **all** messages from `sfState.calls` (i.e. all calls) into one array.
- Sort ascending by `ts`. Tie-break / missing-ts fallback: use `origIdx` (original log order)
  so order stays stable and never goes backwards.
- Apply `sfApplyExcludes()` (reuse existing exclude flags) but **not** the text filter
  (search is highlight-only in unified mode — see 2.4).
- Store as `sfState.unifiedMsgs`.

> **Clock-skew note:** LogVault normally analyzes one tab = one source = one clock, so global
> sort is safe. Multi-source offset correction is **out of scope** for M7 (see §6). Just ensure
> messages with unparseable `ts` fall back to `origIdx` order instead of jumping to the top.

### 2.3 Dialog (Call-ID) coloring + CSeq-always labels

- Add `sfCallColor(callId)` — stable hash of `callId` → pick from a fixed palette
  (≥8 distinct hues, color-blind-friendly-ish). Same Call-ID always same color across the
  session. This colors the row accent / arrow per dialog so B2BUA legs are distinguishable.
- Response status color (1xx grey / 2xx green / 3xx-4xx-5xx-6xx) is still used for the arrow
  itself; use the Call-ID color for a left rail / dialog chip on each row so both signals coexist.
- **Label format (always include CSeq):**
  - request: `METHOD (cseqNum cseqMethod)`  e.g. `BYE (103 BYE)`
  - response: `rCode rText (cseqNum cseqMethod)` e.g. `200 OK (101 INVITE)`
  - if `cseqNum` is null (SIPT/SDL paths don't fill it), fall back to current behavior.
- Add a compact **dialog legend** above or beside the diagram: one chip per Call-ID
  (color + short Call-ID + status + msg count), clicking a chip scrolls to its first message.

### 2.4 Search = highlight, not filter  *(unified mode only)*

- In unified mode, `sfFilterMessages(t)` must **not** drop rows. Instead set a highlight set.
- Match `t` (case-insensitive) against, per message: `from`, `to` (covers ANI/DNIS user parts),
  `callId`, `cseqNum`+`cseqMethod`, `method`, `rCode`, and `raw` (so Session-ID and other
  header values inside the raw block are searchable without touching the parsers).
- Matching rows: full opacity + a subtle accent ring/border. Non-matching rows: dim to
  ~0.25 opacity. Empty query = everything full opacity.
- Keep the existing filter-out behavior for **Per-call** mode unchanged.

### 2.5 Virtualization (performance)

A full call flow can be hundreds–thousands of rows. The current `sfRender` builds one big HTML
string — acceptable for one call, risky for the unified stream.
- If `unifiedMsgs.length <= 400`: render all rows (simple path).
- If `> 400`: virtualize — render only rows whose y-range intersects the visible viewport of
  `#sfDiagramArea`, on a scroll handler, with top/bottom spacer divs to preserve scroll height.
  Reuse a fixed row height (define `SF_ROW_H = 32`). Keep the sticky participant header.

---

## 3. UI / wiring

- **Toolbar toggle:** add a segmented control / two buttons in the SIP flow toolbar
  (near `#sfCallIdSelect`, around `index.html` line ~1499): `Per-call` | `Unified`.
  Wire to `sfSetViewMode('call' | 'unified')` which sets `sfState.viewMode` and re-renders.
- Add `sfState.viewMode` (default `'call'`), `sfState.unifiedMsgs`, `sfState.highlightText`,
  `sfState.participants`, `sfState.aliasMap` to the `sfState` object.
- New entry point `sfRenderUnified()` parallel to `sfRender()`. A small dispatcher
  `sfRenderDispatch()` calls one or the other based on `viewMode`; point existing callers
  (`sfGenerate`, `sfFilterMessages`, `sfToggleExclude`, `sfZoom`) at the dispatcher.
- In Unified mode: the per-call list / `#sfCallIdSelect` / "⚡ Generate Flow" become irrelevant —
  either hide them or repurpose the call list as the **dialog legend** (clicking a call scrolls
  to it). The "Generate" banner should not block unified rendering.
- **Reuse, don't rewrite:** click-to-inspect (`sfClickMsg`, `sfDetail`), Jump-to-line
  (`sfGoLog`), zoom (`sfZoom`/`sfZoomReset`), excludes (`sfApplyExcludes`), and HTML escaping
  (`sfEsc`) must all work in unified mode. `sfClickMsg`/`sfDetail` already read
  `sfState.currentMsgs` — in unified mode set `sfState.currentMsgs = sfState.unifiedMsgs` so
  inspection works unchanged.

## 4. Exports

- `exportSipFlowSVG()` and `exportSipFlowText()` must honor the current `viewMode`:
  in unified mode they export the global stream over the participant columns (not one call).
  Keep per-call export behavior identical when `viewMode === 'call'`.
- Unified SVG export filename: `sipflow_unified_<tabname>.svg`.

## 5. Acceptance tests

Use the built-in demo: `window.generateDemoLog()` already emits **two Call-IDs**
(`c1` = established→terminated, `c2` = failed 486 Busy) plus the base demo log.

1. Open the demo, open SIP Flow, switch to **Unified**. Expect: messages from **both** `c1`
   and `c2` appear in **one** time-ordered ladder, sharing columns, with `c1` and `c2` in
   **different** colors.
2. Every request/response label shows CSeq, e.g. `INVITE (1 INVITE)`, `200 OK (1 INVITE)`,
   `BYE (2 BYE)`, and for `c2`: `486 Busy Here (1 INVITE)`.
3. Type `1002` in search → only `c2` rows stay bright; all `c1` rows dim; **no rows disappear**.
   Clear search → all rows bright again.
4. Toggle back to **Per-call** → the original single-call behavior is byte-for-byte unchanged.
5. Load a real CUCM `|SIPT|` calllog (if available) → trunk names and IPs for the same peer
   collapse into a single column (verify via the participant header), not duplicate columns.
6. A trace > 400 messages scrolls smoothly (virtualization active); sticky header stays put.

## 6. Non-goals (do NOT do in M7)

- Multi-source clock-skew offset correction / per-file time alignment (future M8).
- Session-ID first-class parsing into the schema (search-on-`raw` is sufficient for now).
- RTP/media ladder, SDP body diffing, or protocol decode beyond what the parsers already give.
- Touching the four parsers' output schema (additive fields only, and only if unavoidable).
- Any new dependency, build step, or framework.

## 7. Implementation checklist (suggested order)

- [ ] Add `sfState` fields: `viewMode`, `unifiedMsgs`, `participants`, `aliasMap`, `highlightText`.
- [ ] `sfBuildParticipants(allMessages)` + `aliasMap` (identity resolution + column ordering).
- [ ] `sfParticipantIdx(msg, participants, aliasMap)`.
- [ ] `sfBuildGlobalStream()` (flatten + global sort + excludes).
- [ ] `sfCallColor(callId)` palette + always-on CSeq label builder.
- [ ] `sfRenderUnified()` (header from participants, rows from `unifiedMsgs`, dialog coloring).
- [ ] Virtualization path for > 400 rows.
- [ ] Search-as-highlight in unified mode.
- [ ] Dialog legend (reuse/repurpose call list).
- [ ] Toolbar toggle + `sfSetViewMode` + `sfRenderDispatch`; re-point callers.
- [ ] Unified-aware `exportSipFlowSVG` / `exportSipFlowText`.
- [ ] Run all acceptance tests in §5; confirm Per-call regression-free.

> Keep all new logic inside `sipflow.js`. Touch `index.html` only for the toggle control and any
> small CSS. Bump the console banner at the bottom of `sipflow.js` to `SIP Flow v7 ✓ unified`.
