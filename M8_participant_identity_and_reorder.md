# M8 — Unified Ladder v2: real participant identity (name + IP), correct flow routing, draggable columns

> **Project:** LogVault — `sipflow.js` (vanilla JS, zero deps, no build step)
> **Builds on:** M7 (unified ladder). Adapt to the actual function/state names already present
> in `sipflow.js` after M7 — names below (`sfBuildParticipants`, `sfParticipantIdx`,
> `sfRenderUnified`, `sfState.participants/aliasMap/viewMode`) are the M7 spec names; if the real
> code used different names, map onto them, don't duplicate.
> **First action:** open `sipflow.js` and confirm the current unified-view function/state names.

---

## 0. Why this milestone exists (evidence)

Two screenshots from the running app:

- **Current LogVault (per-call view), file "Working Call.txt" detected as `INLINE`:**
  the call is grouped as `[failed] __unknown__ (45)`, endpoints show `? → ?`, the endpoint
  count badge reads **`0ep`**, and the diagram falls back to generic `Caller` / `Callee` columns.
  → For this file the parser is **not extracting endpoint IPs or identities**, so participant
  resolution has nothing to work with.

- **Target (Cisco TranslatorX "Call Flow Sequence Diagram"):**
  each column header is **two lines** — a device/host name on top (`MTP_2`, `CFB_5`,
  `csfmccdev07`, `csfmccdev09`, `csfmccdev15`) and an **IP** below
  (`10.243.227.206`, `10.243.208.221`, `10.113.88.227`, …). Columns whose name is unresolved
  show `not found` / a "(click to change)" placeholder but still hold an IP. Rows are colored
  per dialog, labels carry CSeq (`Re-INVITE w/ SDP (inactive) (105 INVITE)`, `BYE (5 BYE)`,
  `INVITE w/ SDP (sendrecv) (1 INVITE)`, `INVITE (101 INVITE)`), and **columns can be reordered**.

**This milestone makes LogVault's unified ladder match that target.**

---

## 1. Objectives

A. **Reliable endpoint extraction** — every message yields a real source IP and destination IP
   (and a friendly name when the trace provides one). No more `__unknown__` / `0ep` for traces
   that clearly contain endpoint info.
B. **Participant identity = name + IP** — each column carries both a friendly `label` and an `ip`,
   rendered as a **two-line header** (name on top, IP below), TranslatorX-style.
C. **Correct flow routing** — arrows connect the *actual* source and destination columns, not a
   collapsed Caller/Callee pair.
D. **Draggable column reorder** — the user can drag column headers to set server order
   (e.g. reorder `a d f b c` → `a b c d f`); the manual order overrides auto-ordering, persists
   across re-render / filter / exclude toggles, and survives a reload of the same trace.

These fixes benefit **both** the Per-call and Unified views wherever the data allows.

---

## 2. Task A — Diagnose & harden endpoint extraction *(do this first)*

> The exact fix depends on the real log format, which only exists locally. **Inspect before editing.**

1. Ask the user (or detect from open tabs) which file reproduces the `0ep` / `__unknown__` bug.
   Likely the file shown as **"Working Call.txt" `[INLINE]`**. Print 30–50 representative raw
   lines (a full SIP request + response block) so the real shape is visible.
2. Run the current parser on it and log, per message, what
   `from / to / srcIp / dstIp / peerIp / callId / via` actually resolve to. Identify which are null.
3. **Harden the relevant parser** (probably `sfParseInline`, but verify `sfDetectFormat` first —
   see Task A.4) so it reliably fills `srcIp` and `dstIp`. Sources to mine, in order:
   - explicit `a.b.c.d -> a.b.c.d` / `a.b.c.d:port` arrows (current behavior),
   - `Via:` sent-by host + `received=` / `rport=` params (responses route back via Via),
   - `Contact:` URI host,
   - transport / connection lines (`ip=`, `addr=`, `Transport: TCP: ip=…`),
   - From/To/Contact URI hosts (`user@host`) as a last resort.
   Also capture a friendly **name** when present (trunk name, device name like `csf*`,
   media resource like `MTP_*` / `CFB_*`, or the URI user-part).
4. **Fix format mis-detection.** A CUCM trace must not fall through to `INLINE`. Strengthen
   `sfDetectFormat`: if the sample contains CUCM signals (`|SIPT|`, `HostIPAddress:`,
   `routing map:`, device tokens `csf\w+`, `MTP_\d`, `CFB_\d`, `SIPSPI_EV_CC`), pick `SIPT`/`SDL`
   over `INLINE`. Print the chosen format so it's verifiable.
5. For `SIPT` / `SDL`, ensure the **name↔IP pairing** is preserved end-to-end: SIPT already has
   `trunkName` + `remoteIp`; SDL builds `trunkMap` (addr→name). Carry **both** into each message
   (add fields if missing, e.g. `srcName` / `dstName`) without breaking the existing schema.

**Acceptance for A:** the previously-failing file no longer produces `__unknown__` / `0ep`;
logged extraction shows non-null `srcIp` and `dstIp` for the SIP exchanges.

---

## 3. Task B — Participant model with name + IP, two-line headers

1. Extend the participant object built by `sfBuildParticipants(...)` to:
   ```
   { id, label, ip, type, aliases:Set }
   ```
   - `label` = friendly name if known (device/trunk/host or `user@host`), else the IP.
   - `ip`    = best-known IP for this endpoint (may be null → render `not found`).
   - Identity/alias merge stays as in M7: the **same host seen as an IP in one message and a
     name in another collapses to ONE participant** (use name↔IP co-occurrence as the alias link).
2. Render the unified column header as **two stacked lines** (match the TranslatorX capture):
   - line 1: `label` (bold, colored by `type`), truncate with ellipsis + `title` tooltip,
   - line 2: `ip` in a muted monospace; if `ip` is null show `not found`; if `label === ip`,
     show the IP once only.
3. Keep the per-`type` color scheme; `self`/CUCM host stays one column.

---

## 4. Task C — Correct flow routing

1. `sfParticipantIdx(msg, participants, aliasMap)` must resolve **both** endpoints via
   `aliasMap` using all available keys (`srcIp/dstIp`, new `srcName/dstName`, `from/to`,
   `peerIp`, `trunkName`). Only fall back to direction-based guessing when resolution truly fails.
2. Remove the silent collapse to `Caller`/`Callee` when participants exist. The generic
   2-column fallback is allowed **only** when the trace genuinely yields <2 resolvable endpoints —
   and in that case surface a small notice ("endpoints not resolved — check log format"), not a
   silent fake flow.
3. Arrowhead sits at the destination column; line spans exactly source→destination columns;
   uninvolved columns keep their faint lifeline. (Reuse M7 row-drawing; just feed correct indices.)

**Acceptance for C:** on a CUCM trace, arrows land on `csfmccdev07/09/15`, `MTP_2`, `CFB_5`
columns (not Caller/Callee), and a B2BUA's two legs render as two colored threads with paired
CSeq labels (`… (1 INVITE)` vs `… (101 INVITE)`, `BYE (5 BYE)` vs `BYE (107 BYE)`).

---

## 5. Task D — Draggable column reorder (persisted)

1. Make each unified column header **draggable** (`draggable="true"` + `dragstart`/`dragover`/
   `drop`/`dragend`). Dropping header X onto position of header Y reorders the columns.
2. Maintain an explicit order array `sfState.participantOrder` = list of participant `id`s.
   - When present, it **overrides** the auto-ordering from `sfBuildParticipants`.
   - Participants not in the saved order (new/unseen) append at the end.
   - On drop: splice the dragged id to the target position, store, re-render.
3. **Persist** `participantOrder` in `localStorage` under a key derived from the *set* of
   participant ids for the current trace (stable hash of sorted ids), so reopening the same trace
   restores the user's order. (LogVault already persists settings in `localStorage` — reuse that.)
4. Add a small **"Reset order"** button near the view toggle that clears the manual order and
   reverts to auto-ordering.
5. *(Optional, TranslatorX-parity)* also add tiny `←` / `→` buttons on each header for one-step
   moves; they mutate the same `participantOrder`. Keep drag as the primary interaction.

Visual affordance: show a `grab`/`grabbing` cursor and a drop-indicator line between columns
while dragging.

**Acceptance for D:** starting order `a d f b c`, dragging columns yields `a b c d f`; the order
holds after typing in search, toggling EXCLUDE, zooming, and switching Per-call↔Unified; reload
of the same file restores it; "Reset order" returns to auto.

---

## 6. Visual parity checklist (vs TranslatorX capture)

- [ ] Two-line headers: **name over IP**; `not found` placeholder when IP/name missing.
- [ ] Per-dialog row coloring (stable per Call-ID) — already from M7, keep.
- [ ] CSeq on every label; keep response status colors for the arrow itself.
- [ ] *(Optional)* SDP annotation in labels when present: `… w/ SDP (sendrecv|inactive|sendonly) (cseq …)`.
- [ ] Left timestamp column `HH:MM:SS.mmm` (already present via `ts.slice(11,23)`).
- [ ] Columns reorderable by drag.

---

## 7. Constraints

- Vanilla JS only, no new deps, no build. All logic in `sipflow.js`; touch `index.html` only for
  the "Reset order" button + minimal CSS (drag cursor / drop indicator).
- Do **not** change the four parsers' existing output fields; **add** fields (`srcName`,`dstName`,
  participant `ip`) only.
- Keep Per-call view working and regression-free.
- Escape all rendered strings with `sfEsc` (avoid HTML injection from log content).

## 8. Acceptance tests

1. Reopen the file that showed `0ep` → it now resolves real endpoints (no `__unknown__`),
   columns show name+IP, arrows route correctly.
2. Load a CUCM SDL/SIPT trace (csfmccdev*/MTP_*/CFB_*) → unified columns mirror the TranslatorX
   header style; B2BUA legs are two distinctly colored threads with paired CSeq.
3. Drag-reorder columns `a d f b c` → `a b c d f`; persists across search/exclude/zoom/view-switch
   and across a reload; "Reset order" restores auto.
4. Built-in demo (`generateDemoLog`, two Call-IDs) still renders both calls in unified, colored
   per dialog — no regression.
5. Per-call view unchanged for all of the above.

## 9. Non-goals

- Full SDP body parsing (the SDP-attribute label is best-effort/optional).
- Multi-source clock-skew alignment (future).
- Editable/renamable column labels ("click to change" naming) — display only for now.

## 10. Suggested order of work

A (diagnose + extraction) → B (name+IP participants + headers) → C (routing) → D (drag reorder)
→ parity polish. Bump the console banner to `SIP Flow v8 ✓ identity+reorder`.
