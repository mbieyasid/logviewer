/* ═══════════════════════════════════════════════════════════════
   sipflow.js — SIP Flow Analyzer v6  (LogVault)
   traceX-style sequence diagram: colored rows, clean arrows,
   exclude filters, robust multi-format parser
   ═══════════════════════════════════════════════════════════════ */
'use strict';

/* ─── STATE ──────────────────────────────────────────────────── */
const sfState = {
  calls:{}, callIds:[],
  mergedCalls:{}, mergedCallIds:[], combine:false,
  activeCallId:null, activeMsgIdx:null,
  zoom:1.0, filterText:'', generated:false,
  currentMsgs:[],
  excludeOptions:false,
  excludeRegister:false,
  excludeNotify:false,
  excludeSubscribe:false,
  // M7 — unified view
  viewMode:'call',
  unifiedMsgs:[],
  participants:[],
  aliasMap:new Map(),
  highlightText:'',
  // M8 — column reorder
  participantOrder:null,    // null = auto; array of participant ids = manual
  _displayedParticipants:[], // snapshot of ordered participants from last render
  _uniStreamDirty:true,     // rebuild unified stream only when data/excludes change
};

/* ─── COMBINE / CORRELATE CALLS — tunable constants ──────────────
   Time window is a HARD GATE (no ts on either leg ⇒ never merge);
   the rest are additive heuristic scores applied once the gate
   passes. Raise SF_CORR_SCORE_THRESHOLD to merge less eagerly.
   Bias is towards under-merging when signals are ambiguous.        */
const SF_MAX_ACTORS           = 16;   // actor-column cap (was 8)
const SF_CORR_TIME_WINDOW_MS  = 800;  // max |Δt| between two legs' opening INVITE
const SF_CORR_SCORE_THRESHOLD = 2;    // total score needed to merge two legs
const SF_CORR_W_NUMBER        = 1;    // shared From/To user-part (extension/DN)
const SF_CORR_W_NODE          = 1;    // shared peerIp / trunkName / srcIp / dstIp
const SF_CORR_W_HEADER        = 2;    // shared P-Asserted-Identity / Remote-Party-ID / Via branch
const SF_CORR_W_CSEQ          = 0.5;  // both legs opened with INVITE (weak corroborator)
const SF_CORR_USER_EXCLUDE = new Set(['self','remote','unknown','cucm','?','']);
const SF_CORR_NODE_EXCLUDE = new Set(['','unknown','remote','?']);
const SF_ROW_H = 32; // virtual row height (px) used by unified mode

/* ─── SAFE ID STORE (avoids HTML injection) ──────────────────── */
const _sfIdMap={}; let _sfIdN=0;
const sfStoreId=cid=>{for(const[k,v]of Object.entries(_sfIdMap))if(v===cid)return k;const k='sf'+_sfIdN++;_sfIdMap[k]=cid;return k;};
const sfLookupId=k=>_sfIdMap[k]||null;

/* ═══════════════════════════════════════════════════════════════
   FORMAT DETECTION
   ═══════════════════════════════════════════════════════════════ */
function sfDetectFormat(tab) {
  const sample=tab.lines.slice(0,Math.min(300,tab.lines.length)).map(l=>l.raw).join('\n');
  if (/Outbound Message|Inbound Message/i.test(sample)) return 'BLOCK';
  if (/\|SIPT\|/.test(sample)) return 'SIPT';
  if (/sipSPITransportSendMessage|SIPPingReq|SIPSPI_EV_CC/i.test(sample)) return 'SDL';
  // CUCM SDL signals not yet caught: HostIPAddress, routing map, device names
  if (/HostIPAddress:|routing map:|csf\w{2,}|MTP_\d|CFB_\d/i.test(sample)) return 'SDL';
  return 'INLINE';
}

/* ═══════════════════════════════════════════════════════════════
   PARSER 1: BLOCK FORMAT (calls.log)
   Lines are real-newline split. Block boundary = timestamp + ": Outbound/Inbound Message"
   SIP headers each on own line after the boundary
   ═══════════════════════════════════════════════════════════════ */
function sfParseBlock(tab) {
  const lines=tab.lines;
  const n=lines.length;
  const messages=[];

  // Find block start lines: "YYYY-MM-DD HH:MM:SS,mmm : Outbound/Inbound Message"
  const BOUND_RE=/^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}[,.\d]*)\s*:\s*(Outbound|Inbound)\s+Message\s*$/i;

  // Find all boundary line indices
  const bounds=[];
  for (let i=0;i<n;i++) {
    const m=lines[i].raw.match(BOUND_RE);
    if (m) bounds.push({ts:m[1],dir:m[2].toLowerCase(),lineIdx:i,origIdx:lines[i].idx});
  }
  if (bounds.length===0) return [];

  for (let bi=0;bi<bounds.length;bi++) {
    const {ts,dir,lineIdx,origIdx}=bounds[bi];
    const endLine=bi+1<bounds.length?bounds[bi+1].lineIdx:Math.min(lineIdx+200,n);

    // Gather lines of this block
    const blockLines=[];
    for (let i=lineIdx+1;i<endLine;i++) blockLines.push(lines[i].raw);
    const block=blockLines.join('\n');

    // Transport IP
    const tpM=block.match(/Transport:\s*(?:TCP|UDP|TLS)[:\s]+ip=([^,\s]+)/i);
    const peerIp=tpM?tpM[1].trim():null;

    // SIP first line (request or response)
    const reqM=block.match(/^(INVITE|ACK|BYE|CANCEL|REGISTER|OPTIONS|REFER|NOTIFY|SUBSCRIBE|PRACK|INFO|MESSAGE|UPDATE|PUBLISH)\s+\S+\s+SIP\/2\.0/im);
    const respM=block.match(/^SIP\/2\.0\s+(\d{3})\s+([^\r\n]+)/im);
    if (!reqM&&!respM) continue;

    // Header extractor
    const hdr=name=>{
      const r=new RegExp(`^${name}:\\s*([^\\r\\n]+)`,'im');
      const m=block.match(r); return m?m[1].trim():null;
    };

    const callId=hdr('Call-ID')||hdr('i');
    const fromHdr=hdr('From')||hdr('f');
    const toHdr=hdr('To')||hdr('t');
    const viaHdr=hdr('Via')||hdr('v');
    const cseqHdr=hdr('CSeq');
    const cseqM=cseqHdr?cseqHdr.match(/(\d+)\s+(\w+)/):null;
    const fromUri=sfExtractUri(fromHdr);
    const toUri=sfExtractUri(toHdr);

    const from=dir==='outbound'?'self':(fromUri||peerIp||'remote');
    const to  =dir==='outbound'?(toUri||peerIp||'remote'):'self';

    messages.push({
      origIdx, raw:block.slice(0,1200), ts,
      callId, from, fromFull:fromHdr, to, toFull:toHdr,
      via:viaHdr?viaHdr.replace(/^SIP\/2\.0\/\w+\s+/,'').split(';')[0].trim():null,
      cseqNum:cseqM?cseqM[1]:null, cseqMethod:cseqM?cseqM[2].toUpperCase():null,
      reason:hdr('Reason'),
      isReq:!!reqM, isResp:!!respM,
      method:reqM?reqM[1].toUpperCase():null,
      rCode:respM?respM[1]:null, rText:respM?respM[2].trim().slice(0,60):null,
      srcIp:dir==='outbound'?'self':peerIp,
      dstIp:dir==='outbound'?peerIp:'self',
      direction:dir, peerIp,
    });
  }
  return messages;
}

/* ═══════════════════════════════════════════════════════════════
   PARSER 4: CUCM SDI / SIPT FORMAT  (calllogs_*.txt.gz)
   Each line: timestamp|SIPT|ccbID|proto|dir|localIP|localPort|
               trunkName|remoteIP|remotePort|msgRef|size|callID|msgType
   Field [4]  = direction: IN / OUT
   Field [7]  = trunk name (human-readable endpoint name)
   Field [8]  = remote IP
   Field [12] = Call-ID (may have ^suffix, strip it)
   Field [13] = SIP message type ("INVITE", "200 OK", "BYE", etc.)
   ═══════════════════════════════════════════════════════════════ */
function sfParseSIPT(tab) {
  const messages = [];
  const METHODS = new Set(['INVITE','ACK','BYE','CANCEL','REGISTER','OPTIONS',
    'REFER','NOTIFY','SUBSCRIBE','PRACK','INFO','MESSAGE','UPDATE','PUBLISH']);

  // Get host IP from FileHead
  let selfIp = null;
  for (let i = 0; i < Math.min(5, tab.lines.length); i++) {
    const m = tab.lines[i].raw.match(/IPAddress:\s*(?:::ffff:)?(\d+\.\d+\.\d+\.\d+)/);
    if (m) { selfIp = m[1]; break; }
  }

  for (const lineObj of tab.lines) {
    const raw = lineObj.raw;
    if (!raw.includes('|SIPT|')) continue;

    const parts = raw.split('|');
    if (parts.length < 14) continue;

    const ts        = parts[0];
    const ccbId     = parts[2];
    const proto     = parts[3];   // TCP / UDP
    const dir       = parts[4];   // IN / OUT
    const localIp   = parts[5];
    const trunkName = parts[7];   // e.g. SIP-TRUNK-CVPB
    const remoteIp  = parts[8];
    const remotePort= parts[9];
    const rawCallId = parts[12] || '';
    const msgType   = (parts[13] || '').trim();

    if (!msgType) continue;

    // Clean Call-ID — strip ^suffix that CUCM appends
    const callId = rawCallId.split('^')[0].trim();
    if (!callId) continue;

    // Determine if request or response
    const isReq  = METHODS.has(msgType.toUpperCase());
    const isResp = !isReq && /^\d{3}/.test(msgType);
    if (!isReq && !isResp) continue;

    // Method and response code
    const method = isReq ? msgType.toUpperCase() : null;
    let rCode = null, rText = null;
    if (isResp) {
      const rm = msgType.match(/^(\d{3})\s*(.*)/);
      if (rm) { rCode = rm[1]; rText = rm[2].trim(); }
    }

    // Actor assignment:
    // OUT = we (localIP/selfIp) sent to trunkName/remoteIP
    // IN  = trunkName/remoteIP sent to us (localIP/selfIp)
    const selfLabel   = selfIp || localIp || 'CUCM';
    const remoteLabel = trunkName || remoteIp;

    const from = dir === 'OUT' ? selfLabel   : remoteLabel;
    const to   = dir === 'OUT' ? remoteLabel : selfLabel;

    messages.push({
      origIdx:    lineObj.idx,
      raw,
      ts,
      callId,
      from,
      fromFull:   dir === 'OUT' ? selfLabel : `${trunkName} (${remoteIp}:${remotePort})`,
      to,
      toFull:     dir === 'OUT' ? `${trunkName} (${remoteIp}:${remotePort})` : selfLabel,
      via:        null,
      cseqNum:    null,
      cseqMethod: method || (isResp ? msgType : null),
      reason:     null,
      isReq,
      isResp,
      method,
      rCode,
      rText,
      srcIp:      dir === 'OUT' ? selfLabel : remoteIp,
      dstIp:      dir === 'OUT' ? remoteIp  : selfLabel,
      direction:  dir === 'OUT' ? 'outbound' : 'inbound',
      peerIp:     remoteIp,
      trunkName,
      ccbId,
      srcName:    dir === 'IN'  ? (trunkName||null) : null,
      dstName:    dir === 'OUT' ? (trunkName||null) : null,
    });
  }
  return messages;
}
function sfParseSDL(tab) {
  const messages=[], lines=tab.lines;
  let selfIp='CUCM';

  // Get host IP from FileHead
  for (let i=0;i<Math.min(20,lines.length);i++) {
    const m=lines[i].raw.match(/HostIPAddress:\s*(?:::ffff:)?(\d+\.\d+\.\d+\.\d+)/);
    if (m){selfIp=m[1];break;}
  }

  // Build trunk name lookup
  const trunkMap={};
  for (const l of lines) {
    const m=l.raw.match(/routing map:.*?\(([^,):]+)(?::\d+)?,\s*\d+,\s*\d+\)==>\s*(.+)/);
    if (m) trunkMap[m[1].trim()]=m[2].trim().replace(/\s+$/,'');
  }

  for (let i=0;i<lines.length;i++) {
    const raw=lines[i].raw;
    const sendM=raw.match(/sipSPITransportSendMessage:\s*msg=\S+,\s*addr=(\d+\.\d+\.\d+\.\d+),\s*port=\d+,\s*\S+\s*is_req=(\d)/i);
    if (!sendM) continue;

    const addr=sendM[1], isReq=sendM[2]==='1'; // sendM[2] = is_req digit
    const tsM=raw.match(/\|(\d{2}:\d{2}:\d{2}\.\d+)\|/);

    // Detect method by looking back
    let method=isReq?'OPTIONS':null;
    let callId=null;
    for (let j=Math.max(0,i-80);j<=i;j++) {
      const ctx=lines[j].raw;
      if (!method||method==='OPTIONS') {
        if (/SIPSPI_EV_CC_INVITE/.test(ctx)) method='INVITE';
        else if (/SIPSPI_EV_CC_BYE/.test(ctx)) method='BYE';
        else if (/SIPSPI_EV_CC_CANCEL/.test(ctx)) method='CANCEL';
        else if (/SIPSPI_EV_CC_REGISTER/.test(ctx)) method='REGISTER';
        else if (/SIPSPI_EV_CC_NOTIFY/.test(ctx)) method='NOTIFY';
        else if (/SIPSPI_EV_CC_OPTIONS|SIP_STATE_OPTIONS_WAIT/.test(ctx)) method='OPTIONS';
      }
      if (!callId) {
        const cidM=ctx.match(/key=([a-zA-Z0-9\-@.]+@[\d.]+)/)||ctx.match(/ccbID[=:\s]+(\d+)/i);
        if (cidM) callId=cidM[1];
      }
    }

    const trunkName=trunkMap[addr]||addr;
    const from=isReq?selfIp:trunkName;
    const to  =isReq?trunkName:selfIp;
    if (!callId) callId=`sdl-${addr.replace(/\./g,'-')}`;

    messages.push({
      origIdx:lines[i].idx, raw:raw.slice(0,300),
      ts:tsM?tsM[1]:null, callId,
      from, fromFull:null, to, toFull:null,
      via:null, cseqNum:null, cseqMethod:null, reason:null,
      isReq, isResp:!isReq,
      method:isReq?method:null,
      rCode:!isReq?'200':null, rText:!isReq?'OK':null,
      srcIp:isReq?selfIp:addr, dstIp:isReq?addr:selfIp,
      direction:isReq?'outbound':'inbound', peerIp:addr,
      srcName:!isReq?(trunkName!==addr?trunkName:null):null,
      dstName: isReq?(trunkName!==addr?trunkName:null):null,
    });
  }
  return messages;
}

/* ═══════════════════════════════════════════════════════════════
   PARSER 3: INLINE FORMAT (generic) — M8-hardened
   IP cascade: arrow > sent-to/recv-from > transport ip= > Via >
               Contact > Request-URI > From/To URI hosts
   ═══════════════════════════════════════════════════════════════ */
function sfParseInline(tab) {
  const METH='INVITE|ACK|BYE|CANCEL|REGISTER|OPTIONS|REFER|NOTIFY|SUBSCRIBE|PRACK|INFO|MESSAGE|UPDATE|PUBLISH';
  const REQ=new RegExp(`\\b(${METH})\\s+sip:`,'i');
  const RESP=/\bSIP\/2\.0\s+(\d{3})\s+([\w][^\r\n]{0,60})/;
  const IP4=/\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b/;
  const messages=[];
  for (const lineObj of tab.lines) {
    const raw=lineObj.raw;
    const norm=raw.replace(/\\r\\n/g,'\n').replace(/\\n/g,'\n');
    const reqM=norm.match(REQ), respM=norm.match(RESP);
    if (!reqM&&!respM) continue;
    const tsM=norm.match(/(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?|\b\d{2}:\d{2}:\d{2}(?:[.,]\d+)?)/);
    const cidM=norm.match(/\bCall-ID:\s*([^\r\n\s,;]+)/i);
    const fromH=sfHdr(norm,'From')||sfHdr(norm,'f');
    const toH  =sfHdr(norm,'To')  ||sfHdr(norm,'t');
    const viaH =sfHdr(norm,'Via') ||sfHdr(norm,'v');
    const csH  =sfHdr(norm,'CSeq');
    const csM  =csH?csH.match(/(\d+)\s+(\w+)/):null;
    const contH=sfHdr(norm,'Contact')||sfHdr(norm,'m');
    const fromUri=sfExtractUri(fromH),toUri=sfExtractUri(toH);

    /* ── 1. Direction detection ── */
    let dir=null;
    if (/\b(?:Sent|Sending|OUTBOUND|outbound)\b/i.test(norm)) dir='outbound';
    else if (/\b(?:Received|receiving|INBOUND|inbound)\b/i.test(norm)) dir='inbound';

    /* ── 2. IP cascade ── */
    let srcIp=null,dstIp=null;

    // explicit forward arrow  A.B.C.D -> A.B.C.D
    const fwdArr=norm.match(/(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})(?::\d+)?\s*-+>\s*(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})/);
    // explicit reverse arrow  A.B.C.D <- A.B.C.D
    const revArr=norm.match(/(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})(?::\d+)?\s*<-+\s*(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})/);
    if (fwdArr){srcIp=fwdArr[1];dstIp=fwdArr[2];dir=dir||'outbound';}
    else if(revArr){srcIp=revArr[2];dstIp=revArr[1];dir=dir||'inbound';}

    // "Sent to IP"  /  "Received from IP"
    const sentToM =!srcIp&&!dstIp?norm.match(/\bsent\s+to\s+([\d.]+)/i):null;
    const recvFrM =!srcIp&&!dstIp?norm.match(/\brecei\w+\s+from\s+([\d.]+)/i):null;
    if (sentToM){dstIp=sentToM[1];dir=dir||'outbound';}
    if (recvFrM){srcIp=recvFrM[1];dir=dir||'inbound';}

    // transport ip= / addr=
    const tpM=norm.match(/\bip=([\d.]+)/i)||norm.match(/\baddr=([\d.]+)/i);

    // Via sent-by + received=
    const viaRaw=viaH?viaH.replace(/^SIP\/2\.0\/\w+\s+/,'').split(';')[0].trim():null;
    const viaSentByIp=viaRaw?(viaRaw.match(IP4)||[])[1]:null;
    const viaRecvIp  =viaH?(viaH.match(/received=([\d.]+)/i)||[])[1]:null;

    // Contact IP
    const contIp=contH?(contH.match(IP4)||[])[1]:null;

    // Request-URI host IP
    const reqUriM=reqM?norm.match(/\b(?:INVITE|BYE|ACK|CANCEL|OPTIONS|REGISTER|NOTIFY|SUBSCRIBE|PRACK|INFO|MESSAGE|UPDATE|PUBLISH)\s+sip:[^@\s]*@([\w.-]+)/i):null;
    const reqUriIp=reqUriM?(reqUriM[1].match(IP4)||[])[1]:null;

    // From/To URI host IPs (last resort)
    const fromIp=fromUri?(fromUri.match(IP4)||[])[1]:null;
    const toIp  =toUri  ?(toUri  .match(IP4)||[])[1]:null;

    // Fill gaps from cascade
    if (!srcIp){
      if (dir==='inbound') srcIp=tpM?tpM[1]:viaRecvIp||viaSentByIp||fromIp||null;
      else                 srcIp=viaSentByIp||fromIp||null;
    }
    if (!dstIp){
      if (dir==='outbound') dstIp=tpM?tpM[1]:reqUriIp||contIp||toIp||null;
      else                  dstIp=reqUriIp||contIp||toIp||null;
    }
    // last-resort: any two IPs on the line
    if (!srcIp&&!dstIp){
      const allIps=norm.match(/\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b/g)||[];
      if(allIps.length>=2){srcIp=allIps[0];dstIp=allIps[1];}
      else if(allIps.length===1){dir==='outbound'?dstIp=allIps[0]:srcIp=allIps[0];}
    }

    // Device name from log prefix (csf*, MTP_*, CFB_*) → srcName/dstName
    const devM=norm.match(/\b(csf\w+|MTP_\d+|CFB_\d+)\b/i);
    const localDev=devM?devM[1]:null;
    const srcName=dir==='outbound'?localDev:(dir==='inbound'?null:localDev);
    const dstName=dir==='inbound' ?localDev:null;

    const peerIp=dir==='outbound'?dstIp:(dir==='inbound'?srcIp:null);

    messages.push({
      origIdx:lineObj.idx, raw, ts:tsM?tsM[1]:null,
      callId:cidM?cidM[1].trim():null,
      from:fromUri, fromFull:fromH,
      to:toUri,     toFull:toH,
      via:viaRaw?viaRaw.split(':')[0]:null,
      cseqNum:csM?csM[1]:null, cseqMethod:csM?csM[2].toUpperCase():null,
      reason:sfHdr(norm,'Reason'),
      isReq:!!reqM, isResp:!!respM,
      method:reqM?reqM[1].toUpperCase():null,
      rCode:respM?respM[1]:null, rText:respM?respM[2].trim().slice(0,60):null,
      srcIp, dstIp,
      direction:dir, peerIp,
      srcName, dstName,
    });
  }
  return messages;
}

/* ─── HELPERS ────────────────────────────────────────────────── */
function sfHdr(text,name){const r=new RegExp(`(?:^|\\n)${name}:\\s*([^\\r\\n]+)`,'i');const m=text.match(r);return m?m[1].trim():null;}
function sfExtractUri(hdr){
  if(!hdr)return null;
  const m1=hdr.match(/<(sip:[^>]+)>/i);if(m1)return sfShort(m1[1]);
  const m2=hdr.match(/(sip:[^\s;,>]+)/i);if(m2)return sfShort(m2[1]);
  return null;
}
function sfShort(uri){
  if(!uri)return'';
  const m=uri.match(/sip:([^@>;\s,]+)@([^>;\s,:@]+)/i);if(m)return`${m[1]}@${m[2]}`;
  const m2=uri.match(/sip:([^>;\s,:]+)/i);if(m2)return m2[1];
  return uri.slice(0,30);
}
function sfEsc(s){return String(s||'').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');}
function sfEncId(s){try{return btoa(unescape(encodeURIComponent(s))).replace(/[+/=]/g,'_');}catch{return Math.abs(s.split('').reduce((a,c)=>a*31+c.charCodeAt(0),0)).toString(36);}}

/* ─── GROUPING ───────────────────────────────────────────────── */
function sfGroup(messages){
  const map={};
  for(const m of messages){
    let key=m.callId;
    if(!key){const a=m.from||'',b=m.to||'';key=(a&&b)?[a,b].sort().join('↔'):'__unknown__';}
    if(!map[key])map[key]={id:key,messages:[],from:m.from,to:m.to,startTs:m.ts,endTs:m.ts};
    map[key].messages.push(m);
    if(m.ts)map[key].endTs=m.ts;
  }
  for(const c of Object.values(map)){c.actors=sfBuildActors(c);c.status=sfStatus(c.messages);c.msgCount=c.messages.length;}
  return map;
}
function sfStatus(msgs){
  const codes=msgs.filter(m=>m.isResp).map(m=>parseInt(m.rCode));
  const meths=new Set(msgs.map(m=>m.method||m.cseqMethod).filter(Boolean));
  if(codes.some(c=>c>=400))return'failed';
  if(meths.has('BYE')&&codes.some(c=>c===200))return'terminated';
  if(meths.has('INVITE')&&codes.some(c=>c===200))return'established';
  if(meths.has('REGISTER')&&codes.some(c=>c===200))return'registered';
  return'incomplete';
}
function sfBuildActors(call){
  const msgs=call.messages, ep=new Map();
  const firstReq=msgs.find(m=>m.isReq&&m.method!=='OPTIONS'&&m.method!=='REGISTER')||msgs.find(m=>m.isReq);
  const callerUri=firstReq?(firstReq.from||firstReq.srcIp):null;
  const calleeUri=firstReq?(firstReq.to  ||firstReq.dstIp):null;
  for(const m of msgs){
    const f=m.from||m.srcIp,t=m.to||m.dstIp;
    if(f&&f!=='?')ep.set(f,'proxy');
    if(t&&t!=='?')ep.set(t,'proxy');
  }
  if(callerUri&&callerUri!=='?')ep.set(callerUri,'caller');
  if(calleeUri&&calleeUri!=='?'&&calleeUri!==callerUri)ep.set(calleeUri,'callee');
  const ordered=[
    ...[...ep.entries()].filter(([,r])=>r==='caller'),
    ...[...ep.entries()].filter(([,r])=>r==='proxy'),
    ...[...ep.entries()].filter(([,r])=>r==='callee'),
  ].slice(0,SF_MAX_ACTORS).map(([uri,type])=>({uri,type}));
  if(ordered.length<2){
    const seen=new Set(ordered.map(a=>a.uri));
    for(const m of msgs){
      if(ordered.length>=4)break;
      const f=m.from||m.srcIp,t=m.to||m.dstIp;
      if(f&&f!=='?'&&!seen.has(f)){ordered.push({uri:f,type:ordered.length===0?'caller':'proxy'});seen.add(f);}
      if(t&&t!=='?'&&!seen.has(t)){ordered.push({uri:t,type:'callee'});seen.add(t);}
    }
  }
  return ordered.slice(0,SF_MAX_ACTORS);
}

/* ─── ACTOR INDEX ────────────────────────────────────────────── */
function sfActorIdx(msg,actors){
  const nA=actors.length;
  if(nA<2)return{fromIdx:0,toIdx:Math.min(1,nA-1)};
  const fromCands=[msg.from,msg.srcIp,msg.direction==='inbound'?msg.peerIp:null,msg.direction==='inbound'?msg.trunkName:null].filter(Boolean);
  const toCands  =[msg.to,  msg.dstIp,msg.direction==='outbound'?msg.peerIp:null,msg.direction==='outbound'?msg.trunkName:null].filter(Boolean);
  const find=cands=>{
    for(const pass of[0,1,2])for(const c of cands){
      if(!c)continue;
      const idx=actors.findIndex(a=>
        pass===0?a.uri===c:
        pass===1?(a.uri.includes(c.split('@')[0])&&c.split('@')[0].length>2):
                 (c.includes(a.uri.split('@')[0])&&a.uri.split('@')[0].length>2)
      );
      if(idx>=0)return idx;
    }
    return -1;
  };
  let fi=find(fromCands),ti=find(toCands);
  if(fi<0)fi=msg.direction==='outbound'?0:nA-1;
  if(ti<0)ti=msg.direction==='outbound'?nA-1:0;
  if(fi===ti)ti=fi===0?Math.min(1,nA-1):fi-1;
  return{fromIdx:Math.max(0,Math.min(fi,nA-1)),toIdx:Math.max(0,Math.min(ti,nA-1))};
}

/* ═══════════════════════════════════════════════════════════════
   COMBINE / CORRELATE CALLS
   Merge call-legs that look like the same end-to-end session into
   one continuous ladder. Score-based heuristic: time proximity is
   a hard gate (no parsable ts ⇒ never merge), then number / node /
   header signals corroborate. Under-merge is preferred over a
   wrong merge — see SF_CORR_* constants near sfState to tune.
   ═══════════════════════════════════════════════════════════════ */
function sfTsMs(ts){
  if(!ts)return NaN;
  const s=String(ts).trim();
  let d=new Date(s.replace(' ','T').replace(',','.'));
  if(!isNaN(d.getTime()))return d.getTime();
  const m=s.match(/^(\d{2})\/(\d{2})\/(\d{4})[ T](\d{2}):(\d{2}):(\d{2})[.,](\d+)/);
  if(m){
    const[,mm,dd,yyyy,hh,mi,ss,ms]=m;
    d=new Date(`${yyyy}-${mm}-${dd}T${hh}:${mi}:${ss}.${ms.slice(0,3).padEnd(3,'0')}`);
    if(!isNaN(d.getTime()))return d.getTime();
  }
  return NaN;
}
function sfCallInviteTsMs(call){
  const inv=call.messages.find(m=>m.isReq&&m.method==='INVITE')||call.messages[0];
  return inv?sfTsMs(inv.ts):NaN;
}
function sfUserPart(uri){return uri?String(uri).split('@')[0].trim().toLowerCase():'';}
function sfCallUserTokens(call){
  const set=new Set();
  const add=u=>{const t=sfUserPart(u);if(t&&t.length>=2&&!SF_CORR_USER_EXCLUDE.has(t))set.add(t);};
  for(const a of call.actors||[])add(a.uri);
  add(call.from);add(call.to);
  for(const m of call.messages){add(m.from);add(m.to);}
  return set;
}
function sfCallNodeTokens(call){
  const set=new Set();
  const add=v=>{const t=v?String(v).trim().toLowerCase():'';if(t&&!SF_CORR_NODE_EXCLUDE.has(t))set.add(t);};
  for(const m of call.messages){add(m.peerIp);add(m.trunkName);add(m.srcIp);add(m.dstIp);}
  return set;
}
function sfCallHeaderTokens(call){
  const set=new Set();
  for(const m of call.messages){
    const raw=m.raw||'';
    const pa=sfHdr(raw,'P-Asserted-Identity'),rp=sfHdr(raw,'Remote-Party-ID');
    [pa,rp].forEach(h=>{if(h){const u=sfExtractUri(h)||h;set.add('id:'+sfShort(u).toLowerCase());}});
    const br=raw.match(/;branch=([^;\s>]+)/i);
    if(br)set.add('branch:'+br[1].toLowerCase());
  }
  return set;
}
function sfSetIntersects(a,b){for(const x of a)if(b.has(x))return true;return false;}
function sfCorrelationScore(sigA,sigB){
  const tA=sigA.inviteTsMs,tB=sigB.inviteTsMs;
  if(isNaN(tA)||isNaN(tB))return{within:false,score:0};
  if(Math.abs(tB-tA)>SF_CORR_TIME_WINDOW_MS)return{within:false,score:0};
  let score=0;
  if(sfSetIntersects(sigA.headerTokens,sigB.headerTokens))score+=SF_CORR_W_HEADER;
  if(sfSetIntersects(sigA.nodeTokens,sigB.nodeTokens))score+=SF_CORR_W_NODE;
  if(sfSetIntersects(sigA.userTokens,sigB.userTokens))score+=SF_CORR_W_NUMBER;
  if(sigA.hasInvite&&sigB.hasInvite)score+=SF_CORR_W_CSEQ;
  return{within:true,score};
}
function sfStableSortByTs(msgs){
  return msgs.map((m,i)=>({m,i,t:sfTsMs(m.ts)})).sort((a,b)=>{
    if(!isNaN(a.t)&&!isNaN(b.t)&&a.t!==b.t)return a.t-b.t;
    if(a.m.ts&&b.m.ts&&a.m.ts!==b.m.ts)return String(a.m.ts).localeCompare(String(b.m.ts));
    return(a.m.origIdx??a.i)-(b.m.origIdx??b.i);
  }).map(x=>x.m);
}
function sfBuildFirstSeenMap(msgs){
  const map={};
  msgs.forEach((m,i)=>{[m.from,m.to].forEach(u=>{if(u&&!(u in map))map[u]=i;});});
  return map;
}
/* Order columns caller→(intermediate nodes by connection topology)→callee,
   not just first-appearance order: BFS over the per-leg actor chains so a
   node discovered "early" in time but graph-distant from the caller still
   lands after its closer neighbours.                                      */
function sfBuildActorsMerged(memberCalls,allMsgs){
  // NOTE: per-leg actor "type" (caller/proxy/callee) is leg-local and not
  // reusable once merged — e.g. the CUCM hub is "callee" from an inbound
  // leg's own point of view but is really just a mid-path proxy once that
  // leg is stitched to the next one. So type is recomputed below from the
  // GLOBAL caller/callee only; everything else collapses to 'proxy'.
  const adj={},allUris=new Set();
  const addEdge=(a,b)=>{if(!a||!b||a===b)return;(adj[a]=adj[a]||new Set()).add(b);(adj[b]=adj[b]||new Set()).add(a);};
  for(const call of memberCalls){
    const las=call.actors||[];
    for(let i=0;i<las.length;i++){
      allUris.add(las[i].uri);
      if(i+1<las.length)addEdge(las[i].uri,las[i+1].uri);
    }
  }
  for(const m of allMsgs){if(m.from)allUris.add(m.from);if(m.to)allUris.add(m.to);}
  const byTime=memberCalls.slice().sort((a,b)=>sfCallInviteTsMs(a)-sfCallInviteTsMs(b));
  const firstLeg=byTime[0],lastLeg=byTime[byTime.length-1];
  const callerUri=firstLeg&&((firstLeg.actors||[]).find(a=>a.type==='caller')||(firstLeg.actors||[])[0])?.uri;
  const calleeUri=lastLeg&&((lastLeg.actors||[]).find(a=>a.type==='callee')||(lastLeg.actors||[])[(lastLeg.actors||[]).length-1])?.uri;
  const firstSeen=sfBuildFirstSeenMap(allMsgs);
  const visited=new Set(),bfsOrder=[],queue=[];
  if(callerUri){visited.add(callerUri);queue.push(callerUri);}
  while(queue.length){
    const u=queue.shift();bfsOrder.push(u);
    const neighbors=[...(adj[u]||[])].sort((x,y)=>(firstSeen[x]??Infinity)-(firstSeen[y]??Infinity));
    for(const v of neighbors)if(!visited.has(v)){visited.add(v);queue.push(v);}
  }
  const remaining=[...allUris].filter(u=>!visited.has(u)&&u!==calleeUri)
    .sort((a,b)=>(firstSeen[a]??Infinity)-(firstSeen[b]??Infinity));
  let order=[...bfsOrder.filter(u=>u!==calleeUri),...remaining];
  order=[...new Set(order)].filter(Boolean);
  if(calleeUri){order=order.filter(u=>u!==calleeUri);order.push(calleeUri);}
  if(order.length===0)order=[...allUris];
  return order.slice(0,SF_MAX_ACTORS).map(u=>({
    uri:u,
    type: u===callerUri?'caller':(u===calleeUri?'callee':'proxy'),
  }));
}
function sfIndexById(arr){const m={};for(const c of arr)m[c.id]=c;return m;}
function sfCorrelateCalls(callsMap){
  const ids=Object.keys(callsMap);
  if(ids.length===0)return[];
  const sig=ids.map(id=>{
    const call=callsMap[id];
    return{
      id,call,
      inviteTsMs:sfCallInviteTsMs(call),
      userTokens:sfCallUserTokens(call),
      nodeTokens:sfCallNodeTokens(call),
      headerTokens:sfCallHeaderTokens(call),
      hasInvite:call.messages.some(m=>m.isReq&&m.method==='INVITE'),
    };
  });
  const parent=sig.map((_,i)=>i);
  const find=x=>{while(parent[x]!==x)x=parent[x];return x;};
  const union=(a,b)=>{const ra=find(a),rb=find(b);if(ra!==rb)parent[ra]=rb;};
  // Sort by ts and only compare within a sliding time window — keeps this
  // close to O(n log n) instead of a full O(n²) pairwise scan on big traces.
  const order=sig.map((_,i)=>i).filter(i=>!isNaN(sig[i].inviteTsMs))
    .sort((a,b)=>sig[a].inviteTsMs-sig[b].inviteTsMs);
  for(let oi=0;oi<order.length;oi++){
    const i=order[oi];
    for(let oj=oi+1;oj<order.length;oj++){
      const j=order[oj];
      if(sig[j].inviteTsMs-sig[i].inviteTsMs>SF_CORR_TIME_WINDOW_MS)break;
      const{within,score}=sfCorrelationScore(sig[i],sig[j]);
      if(within&&score>=SF_CORR_SCORE_THRESHOLD)union(i,j);
    }
  }
  const groups={};
  for(let i=0;i<sig.length;i++){const r=find(i);(groups[r]=groups[r]||[]).push(i);}
  const merged=[];
  for(const root in groups){
    const memberCalls=groups[root].map(i=>sig[i].call);
    const callIds=memberCalls.map(c=>c.id);
    let allMsgs=[];
    for(const c of memberCalls)for(const m of c.messages)allMsgs.push(m);
    allMsgs=sfStableSortByTs(allMsgs);
    const actors=sfBuildActorsMerged(memberCalls,allMsgs);
    merged.push({
      id: callIds.length>1?('merged:'+callIds.join('|')):callIds[0],
      callIds,messages:allMsgs,actors,
      status:sfStatus(allMsgs),
      startTs:allMsgs.length?allMsgs[0].ts:null,
      endTs:allMsgs.length?allMsgs[allMsgs.length-1].ts:null,
      msgCount:allMsgs.length,
      from:actors[0]?actors[0].uri:(memberCalls[0].from),
      to:actors.length?actors[actors.length-1].uri:(memberCalls[0].to),
      legCount:callIds.length,
    });
  }
  merged.sort((a,b)=>(a.startTs||'').localeCompare(b.startTs||''));
  return merged;
}

/* ─── APPLY EXCLUDE FILTERS ──────────────────────────────────── */
function sfApplyExcludes(msgs){
  return msgs.filter(m=>{
    const meth=(m.method||m.cseqMethod||'').toUpperCase();
    if(sfState.excludeOptions&&meth==='OPTIONS')return false;
    if(sfState.excludeRegister&&meth==='REGISTER')return false;
    if(sfState.excludeNotify&&meth==='NOTIFY')return false;
    if(sfState.excludeSubscribe&&meth==='SUBSCRIBE')return false;
    return true;
  });
}

/* ─── ROW COLOR (traceX style alternating per call leg) ─────── */
const ROW_COLORS=[
  'rgba(77,171,247,0.07)',  // blue  - caller side
  'rgba(32,201,151,0.07)',  // teal  - callee side
  'rgba(204,93,232,0.06)',  // purple- proxy
  'rgba(255,212,59,0.06)',  // yellow
  'rgba(255,107,107,0.06)', // red
];
function sfRowBg(msg,actors){
  const{fromIdx}=sfActorIdx(msg,actors);
  return ROW_COLORS[fromIdx%ROW_COLORS.length]||'transparent';
}

/* ═══════════════════════════════════════════════════════════════
   M7 — UNIFIED LADDER: helpers, participant registry, global stream
   ═══════════════════════════════════════════════════════════════ */

/* ── Dialog color palette (≥8 hues, roughly color-blind-friendly) */
const SF_CALL_PALETTE=[
  '#4dabf7','#51cf66','#ffd43b','#ff6b6b',
  '#cc5de8','#20c997','#ff922b','#74c0fc',
  '#a9e34b','#f783ac',
];
const _sfCallColorCache=new Map();
function sfCallColor(callId){
  if(_sfCallColorCache.has(callId))return _sfCallColorCache.get(callId);
  let h=0;
  for(let i=0;i<callId.length;i++)h=(Math.imul(h,31)+callId.charCodeAt(i))>>>0;
  const c=SF_CALL_PALETTE[h%SF_CALL_PALETTE.length];
  _sfCallColorCache.set(callId,c);
  return c;
}

/* ── Always-CSeq label (M7 §2.3) */
function sfMsgLabel(msg){
  const base=msg.isReq?(msg.method||'?'):`${msg.rCode||'?'} ${msg.rText||''}`;
  if(msg.cseqNum)return`${base} (${msg.cseqNum} ${msg.cseqMethod||msg.method||''})`;
  return base;
}

/* ── Unified highlight match (M7 §2.4) */
function sfUnifiedMatchMsg(msg,text){
  if(!text)return true;
  const t=text;
  return(msg.from&&msg.from.toLowerCase().includes(t))||
    (msg.to&&msg.to.toLowerCase().includes(t))||
    (msg.callId&&msg.callId.toLowerCase().includes(t))||
    (msg.cseqNum&&String(msg.cseqNum).includes(t))||
    (msg.cseqMethod&&msg.cseqMethod.toLowerCase().includes(t))||
    (msg.method&&msg.method.toLowerCase().includes(t))||
    (msg.rCode&&msg.rCode.includes(t))||
    (msg.raw&&msg.raw.toLowerCase().includes(t));
}

/* ── Extract host part of a SIP URI (user@HOST) */
function sfUriHost(uri){
  if(!uri)return null;
  const m=uri.match(/@([^>;\s,:@]+)/);
  return m?m[1]:null;
}

/* ── Participant registry + identity resolution (M7 §2.1) */
function sfBuildParticipants(allMessages){
  /* Union-Find ─ path-compressed */
  const _par=new Map();
  const _find=key=>{
    if(!_par.has(key))_par.set(key,key);
    let root=key;
    while(_par.get(root)!==root)root=_par.get(root);
    let cur=key;
    while(_par.get(cur)!==root){const nxt=_par.get(cur);_par.set(cur,root);cur=nxt;}
    return root;
  };
  const _union=(a,b)=>{
    if(!a||!b||a===b)return;
    const ra=_find(a),rb=_find(b);
    if(ra!==rb)_par.set(ra,rb);
  };

  /* Detect "self" IP from first directional message */
  let selfIpDetected=null;
  for(const m of allMessages){
    if(m.direction==='outbound'&&m.srcIp&&m.srcIp!=='self'&&m.srcIp!=='CUCM'){selfIpDetected=m.srcIp;break;}
    if(m.direction==='inbound' &&m.dstIp&&m.dstIp!=='self'&&m.dstIp!=='CUCM'){selfIpDetected=m.dstIp;break;}
  }

  /* Register every candidate endpoint value */
  const _reg=v=>{if(v&&v!=='?'&&v!=='')_find(v);};
  for(const m of allMessages){
    [m.from,m.to,m.srcIp,m.dstIp,m.peerIp,m.trunkName,m.srcName,m.dstName].forEach(_reg);
    /* SIPT strong alias: trunkName and peerIp are the same physical node */
    if(m.trunkName&&m.peerIp)_union(m.trunkName,m.peerIp);
    /* srcName/dstName are device-name aliases for the respective endpoint */
    if(m.srcName){
      if(m.srcIp&&m.srcIp!=='self')_union(m.srcName,m.srcIp);
      if(m.from&&m.from!=='self')  _union(m.srcName,m.from);
    }
    if(m.dstName){
      if(m.dstIp&&m.dstIp!=='self')_union(m.dstName,m.dstIp);
      if(m.to&&m.to!=='self')       _union(m.dstName,m.to);
    }
    /* URI host-part matches transport IP → same endpoint */
    const fh=sfUriHost(m.from);
    if(fh&&m.srcIp&&fh===m.srcIp)_union(m.from,m.srcIp);
    const th=sfUriHost(m.to);
    if(th&&m.dstIp&&th===m.dstIp)_union(m.to,m.dstIp);
    /* peerIp = the remote endpoint (from/to based on direction) */
    if(m.peerIp){
      if(m.direction==='inbound' &&m.from&&m.from!=='self')_union(m.peerIp,m.from);
      if(m.direction==='outbound'&&m.to  &&m.to  !=='self')_union(m.peerIp,m.to);
    }
  }
  /* Collapse self / CUCM / detected-self-IP to one participant */
  const selfGroup=['self','CUCM'];
  if(selfIpDetected)selfGroup.push(selfIpDetected);
  for(let i=1;i<selfGroup.length;i++)_union(selfGroup[0],selfGroup[i]);

  /* Gather groups: root → Set<alias> */
  const groups=new Map();
  for(const[key]of _par){
    const r=_find(key);
    if(!groups.has(r))groups.set(r,new Set());
    groups.get(r).add(key);
  }

  /* First-appearance origIdx per root (for column ordering) */
  const firstSeen=new Map();
  for(const m of allMessages){
    const cands=[m.from,m.to,m.srcIp,m.dstIp,m.peerIp,m.trunkName].filter(v=>v&&v!=='?');
    for(const c of cands){
      const r=_find(c);
      if(!firstSeen.has(r)||m.origIdx<firstSeen.get(r))firstSeen.set(r,m.origIdx);
    }
  }

  // Best label priority: device-name (csf* / MTP_* / CFB_*) > trunk-name > hostname > user@host > IP
  const _label=(root,aliases)=>{
    const al=[...aliases];
    const dev=al.find(a=>/^(?:csf\w+|MTP_\d+|CFB_\d+)$/i.test(a));
    if(dev)return dev;
    const trunk=al.find(a=>/^[A-Z][A-Z0-9\-_]{2,}$/.test(a)&&!a.includes('@')&&!/^\d/.test(a));
    if(trunk)return trunk;
    const host=al.find(a=>/^[a-zA-Z]/.test(a)&&a.includes('.')&&!a.includes('@')&&a!=='self'&&a!=='CUCM'&&a!=='remote');
    if(host)return host;
    if(al.includes('self')||al.includes('CUCM')||(selfIpDetected&&al.includes(selfIpDetected)))
      return selfIpDetected||'self';
    const uah=al.find(a=>a.includes('@'));
    if(uah)return uah;
    const ip=al.find(a=>/^\d+\.\d+\.\d+\.\d+/.test(a));
    if(ip)return ip;
    return root;
  };
  /* Best IP: first pure IPv4 address in aliases */
  const _ip=(aliases)=>{
    const al=[...aliases];
    return al.find(a=>/^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(a))||null;
  };

  /* Build participant array */
  let participants=[];
  const aliasMap=new Map();
  for(const[root,aliases]of groups){
    if([...aliases].every(a=>!a||a==='?'||a===''))continue;
    const label=_label(root,aliases);
    const isSelf=aliases.has('self')||aliases.has('CUCM')||(selfIpDetected&&aliases.has(selfIpDetected));
    participants.push({id:root,label,ip:_ip(aliases),type:isSelf?'self':'unknown',aliases});
  }

  /* Sort by first-appearance */
  participants.sort((a,b)=>(firstSeen.get(a.id)??Infinity)-(firstSeen.get(b.id)??Infinity));

  /* Build aliasMap: every known alias → participant id */
  for(const p of participants){
    for(const alias of p.aliases)aliasMap.set(alias,p.id);
    aliasMap.set(p.id,p.id);
    aliasMap.set(p.label,p.id);
  }

  /* Light adjacency pass: put the "self" hub toward the center to minimize
     crossings. Greedy: find self-typed participant, splice to middle.       */
  const selfIdx=participants.findIndex(p=>p.type==='self');
  if(selfIdx>=0&&participants.length>=3){
    const mid=Math.floor(participants.length/2);
    if(selfIdx!==mid){
      const[sp]=participants.splice(selfIdx,1);
      participants.splice(mid,0,sp);
    }
  }

  return{participants,aliasMap};
}

/* ── Unified analogue of sfActorIdx (M7 §2.1) */
function sfParticipantIdx(msg,participants,aliasMap){
  const nP=participants.length;
  if(nP<2)return{fromIdx:0,toIdx:Math.min(1,nP-1)};

  const fromCands=[msg.from,msg.srcIp,msg.srcName,
    msg.direction==='inbound' ?msg.peerIp   :null,
    msg.direction==='inbound' ?msg.trunkName:null].filter(Boolean);
  const toCands  =[msg.to,  msg.dstIp,msg.dstName,
    msg.direction==='outbound'?msg.peerIp   :null,
    msg.direction==='outbound'?msg.trunkName:null].filter(Boolean);

  const resolve=cands=>{
    for(const c of cands){
      const pid=aliasMap.get(c);
      if(pid!==undefined){const idx=participants.findIndex(p=>p.id===pid);if(idx>=0)return idx;}
    }
    for(const pass of[0,1,2])for(const c of cands){
      if(!c)continue;
      const idx=participants.findIndex(p=>
        pass===0?p.label===c:
        pass===1?(p.label.includes(c.split('@')[0])&&c.split('@')[0].length>2):
                 (c.includes(p.label.split('@')[0])&&p.label.split('@')[0].length>2));
      if(idx>=0)return idx;
    }
    return-1;
  };

  let fi=resolve(fromCands),ti=resolve(toCands);
  const bothResolved=fi>=0&&ti>=0; // a real self-message vs. a failed resolve
  if(fi<0)fi=msg.direction==='outbound'?0:nP-1;
  if(ti<0)ti=msg.direction==='outbound'?nP-1:0;
  // Only force columns apart when the collision came from defaulting; a
  // genuine self-addressed message keeps fromIdx===toIdx (drawn as self-box).
  if(fi===ti&&!bothResolved)ti=fi===0?Math.min(1,nP-1):fi-1;
  return{fromIdx:Math.max(0,Math.min(fi,nP-1)),toIdx:Math.max(0,Math.min(ti,nP-1))};
}

/* ── Flatten + sort all messages across all calls (M7 §2.2) */
function sfBuildGlobalStream(){
  let all=[];
  for(const cid of sfState.callIds){
    const call=sfState.calls[cid];
    if(call)all=all.concat(call.messages);
  }
  all=all.map((m,i)=>({m,i,t:sfTsMs(m.ts)}))
    .sort((a,b)=>{
      if(!isNaN(a.t)&&!isNaN(b.t)&&a.t!==b.t)return a.t-b.t;
      if(a.m.ts&&b.m.ts&&a.m.ts!==b.m.ts)return String(a.m.ts).localeCompare(String(b.m.ts));
      return(a.m.origIdx??a.i)-(b.m.origIdx??b.i);
    })
    .map(x=>x.m);
  sfState.unifiedMsgs=sfApplyExcludes(all);
}

/* ═══════════════════════════════════════════════════════════════
   MODAL OPEN / CLOSE
   ═══════════════════════════════════════════════════════════════ */
function openSipFlow(){
  const tab=getActiveTab();
  if(!tab){alert('Open a log file first.');return;}
  Object.keys(_sfIdMap).forEach(k=>delete _sfIdMap[k]); _sfIdN=0;
  document.getElementById('sipFlowModal').classList.remove('hidden');
  sfState.zoom=1.0;sfState.filterText='';sfState.activeCallId=null;
  sfState.activeMsgIdx=null;sfState.generated=false;sfState.currentMsgs=[];
  sfState.combine=false;
  sfState.viewMode='call';sfState.unifiedMsgs=[];sfState.participants=[];
  sfState.aliasMap=new Map();sfState.highlightText='';sfState.participantOrder=null;
  _sfCallColorCache.clear();
  _sfClearVirt();
  document.getElementById('sfSearchBox').value='';
  document.getElementById('sfZoomLabel').textContent='100%';
  document.getElementById('sfDiagramCanvas').style.display='none';
  document.getElementById('sfGenerateBanner').style.display='flex';
  document.getElementById('sfDiagramEmpty').style.display='none';
  sfSyncExcludeUI();
  sfSyncCombineUI();
  sfSyncViewModeUI();
  document.getElementById('sfDetailBody').innerHTML=
    '<div style="color:var(--text-muted);font-size:12px;line-height:1.8;">Select a call<br>then click ⚡ Generate Flow.</div>';
  sfBuild(tab);
}
function closeSipFlow(){document.getElementById('sipFlowModal').classList.add('hidden');}
document.getElementById('sipFlowModal').addEventListener('click',e=>{
  if(e.target===document.getElementById('sipFlowModal'))closeSipFlow();
});

/* ─── BUILD ──────────────────────────────────────────────────── */
function sfBuild(tab){
  document.getElementById('sfSubtitle').textContent=`📄 ${tab.name}`;
  const fmt=sfDetectFormat(tab);
  let parsed=[];
  if      (fmt==='BLOCK') parsed=sfParseBlock(tab);
  else if (fmt==='SIPT')  parsed=sfParseSIPT(tab);
  else if (fmt==='SDL')   parsed=sfParseSDL(tab);
  else                    parsed=sfParseInline(tab);
  document.getElementById('sfSubtitle').textContent=`📄 ${tab.name}  [${fmt}]`;
  sfState.calls=sfGroup(parsed);
  sfState.callIds=Object.keys(sfState.calls).sort((a,b)=>
    (sfState.calls[a].startTs||'').localeCompare(sfState.calls[b].startTs||''));
  // Build the "combine" view alongside the untouched per-Call-ID view —
  // correlation never mutates sfState.calls/callIds.
  sfState.mergedCalls=sfIndexById(sfCorrelateCalls(sfState.calls));
  sfState.mergedCallIds=Object.keys(sfState.mergedCalls).sort((a,b)=>
    (sfState.mergedCalls[a].startTs||'').localeCompare(sfState.mergedCalls[b].startTs||''));
  sfState._fmt=fmt;sfState._msgN=parsed.length;
  sfState._uniStreamDirty=true; // new file parsed
  sfRefreshCallListUI();
}

/* ─── COMBINE-AWARE ACCESSORS ────────────────────────────────── */
function sfGetIds(){return sfState.combine?sfState.mergedCallIds:sfState.callIds;}
function sfGetCall(cid){return sfState.combine?sfState.mergedCalls[cid]:sfState.calls[cid];}

/* ─── CALL LIST ──────────────────────────────────────────────── */
function sfRefreshCallListUI(){
  const ids=sfGetIds(),fmt=sfState._fmt||'',msgN=sfState._msgN||0,total=ids.length;
  const label=sfState.combine?`${total} merged call${total!==1?'s':''}`:`${total} call${total!==1?'s':''}`;
  document.getElementById('sfCallCount').textContent=`${label} · ${msgN} msgs [${fmt}]`;
  const sel=document.getElementById('sfCallIdSelect');
  sel.innerHTML='<option value="">— Select a Call-ID —</option>';
  for(const cid of ids){
    const c=sfGetCall(cid),opt=document.createElement('option');
    opt.value=cid;
    const legTag=c.legCount>1?` (${c.legCount} legs)`:'';
    opt.textContent=`[${c.status}] ${cid.length>40?cid.slice(0,39)+'…':cid}${legTag} (${c.msgCount})`;
    sel.appendChild(opt);
  }
  sfPopulateList();
  if(ids.length>0)sfHighlight(ids[0]);
  else sfState.activeCallId=null;
}
function sfPopulateList(){
  const body=document.getElementById('sfCallListBody');
  const ids=sfGetIds();
  if(ids.length===0){
    body.innerHTML='<div style="padding:20px 12px;color:var(--text-muted);font-size:11px;line-height:1.9;">No SIP calls detected.<br>Supported:<br>• Outbound/Inbound blocks<br>• CUCM SDL trace<br>• Generic SIP logs</div>';
    return;
  }
  const SC={established:'#51cf66',failed:'#ff6b6b',terminated:'#ffd43b',registered:'#4dabf7',incomplete:'#8b8d97'};
  body.innerHTML='';
  for(const cid of ids){
    const c=sfGetCall(cid),sc=SC[c.status]||'#8b8d97';
    const dur=sfDur(c),el=document.createElement('div');
    el.className='sf-call-item';
    const key=sfStoreId(cid);
    el.id=`sfci_${sfEncId(cid)}`;
    const isMerged=c.legCount>1;
    const shortCid=isMerged?`${(c.callIds[0]||'').slice(0,26)}…`:(cid.length>34?cid.slice(0,33)+'…':cid);
    const legBadge=isMerged?`<span class="sf-leg-badge" title="${sfEsc(c.callIds.join('\n'))}">🔗 ${c.legCount} legs</span>`:'';
    el.innerHTML=
      `<div style="display:flex;align-items:center;gap:6px;margin-bottom:3px;">
        <div class="sf-call-status ${c.status}">${c.status}</div>
        ${legBadge}
        ${dur?`<span style="font-size:9px;color:var(--text-muted);">⏱ ${dur}</span>`:''}
       </div>
       <div class="sf-call-id" title="${sfEsc(isMerged?c.callIds.join('\n'):cid)}">${sfEsc(shortCid)}</div>
       <div class="sf-call-meta" style="margin-top:3px;">
         <span style="color:#4dabf7;">👤 ${sfEsc((c.from||'?').split('@')[0])}</span>
         <span style="color:${sc};">⟶</span>
         <span style="color:#20c997;">👤 ${sfEsc((c.to||'?').split('@')[0])}</span>
       </div>
       <div class="sf-call-meta" style="margin-top:2px;">
         <span>📨 ${c.msgCount}</span>
         ${c.startTs?`<span>🕐 ${String(c.startTs).slice(11,19)}</span>`:''}
         <span style="color:${sc};">${c.actors.length}ep</span>
       </div>
       <button class="sf-gen-btn" data-sfkey="${key}">⚡ Generate Flow</button>`;
    el.querySelector('.sf-gen-btn').addEventListener('click',ev=>{
      ev.stopPropagation();
      const r=sfLookupId(ev.currentTarget.dataset.sfkey);
      if(r)sfGenerate(r);
    });
    el.addEventListener('click',()=>sfHighlight(cid));
    body.appendChild(el);
  }
}

function sfDur(c){
  if(!c.startTs||!c.endTs)return null;
  try{
    const ms=new Date(String(c.endTs).replace(' ','T'))-new Date(String(c.startTs).replace(' ','T'));
    if(isNaN(ms)||ms<=0)return null;
    if(ms<1000)return ms+'ms';if(ms<60000)return(ms/1000).toFixed(1)+'s';
    return Math.floor(ms/60000)+'m '+Math.floor((ms%60000)/1000)+'s';
  }catch{return null;}
}
function sfHighlight(cid){
  sfState.activeCallId=cid;
  document.querySelectorAll('.sf-call-item').forEach(el=>el.classList.remove('active'));
  const el=document.getElementById(`sfci_${sfEncId(cid)}`);
  if(el){el.classList.add('active');el.scrollIntoView({block:'nearest'});}
  const sel=document.getElementById('sfCallIdSelect');
  if(sel)sel.value=cid;
}
function sfGenerate(cid){
  if(!cid||!sfGetCall(cid))return;
  sfHighlight(cid);
  sfState.generated=true;sfState.activeMsgIdx=null;
  sfState.filterText=(document.getElementById('sfSearchBox').value||'').toLowerCase().trim();
  document.getElementById('sfGenerateBanner').style.display='none';
  document.getElementById('sfDiagramEmpty').style.display='none';
  document.getElementById('sfDiagramCanvas').style.display='block';
  document.getElementById('sfDetailBody').innerHTML=
    '<div style="color:var(--text-muted);font-size:12px;">Click a row to inspect the message.</div>';
  sfRenderDispatch();
}
function sfSelectCall(cid){sfHighlight(cid);if(sfState.generated)sfGenerate(cid);}

/* ─── EXCLUDE FILTER UI ──────────────────────────────────────── */
function sfToggleExclude(type){
  sfState['exclude'+type]=!sfState['exclude'+type];
  sfState._uniStreamDirty=true; // excludes change the unified stream
  sfSyncExcludeUI();
  if(sfState.generated)sfRenderDispatch();
}
function sfSyncExcludeUI(){
  ['Options','Register','Notify','Subscribe'].forEach(t=>{
    const btn=document.getElementById('sfExcl'+t);
    if(btn)btn.classList.toggle('active',sfState['exclude'+t]);
  });
}

/* ─── COMBINE MODE TOGGLE ────────────────────────────────────── */
function sfToggleCombine(){
  sfState.combine=!sfState.combine;
  sfSyncCombineUI();
  sfState.activeMsgIdx=null;
  sfRefreshCallListUI();
  if(sfState.generated){
    const ids=sfGetIds();
    if(ids.length>0){
      sfGenerate(ids[0]);
    } else {
      sfState.generated=false;
      document.getElementById('sfDiagramCanvas').style.display='none';
      document.getElementById('sfGenerateBanner').style.display='flex';
    }
  }
}
function sfSyncCombineUI(){
  const btn=document.getElementById('sfCombineToggle');
  if(btn)btn.classList.toggle('active',sfState.combine);
}

/* ─── VIEW MODE DISPATCH (M7 §3) ─────────────────────────────── */
function sfSyncViewModeUI(){
  const b1=document.getElementById('sfViewCall'),b2=document.getElementById('sfViewUnified');
  if(b1)b1.classList.toggle('active',sfState.viewMode==='call');
  if(b2)b2.classList.toggle('active',sfState.viewMode==='unified');
  const grp=document.getElementById('sfCallIdGroup');
  if(grp)grp.style.display=sfState.viewMode==='unified'?'none':'';
  const sb=document.getElementById('sfSearchBox');
  if(sb)sb.placeholder=sfState.viewMode==='unified'?'Highlight messages…':'Filter messages…';
  const rb=document.getElementById('sfResetOrder');
  if(rb){rb.style.display=sfState.viewMode==='unified'?'':'none';rb.style.opacity=sfState.participantOrder?'1':'0.4';}
}
function sfSetViewMode(mode){
  sfState.viewMode=mode;sfState.activeMsgIdx=null;
  sfSyncViewModeUI();
  if(mode==='unified'){
    const allMsgs=sfState.callIds.flatMap(cid=>sfState.calls[cid]?.messages||[]);
    const{participants,aliasMap}=sfBuildParticipants(allMsgs);
    sfState.participants=participants;sfState.aliasMap=aliasMap;
    _sfLoadParticipantOrder();
    sfPopulateUnifiedLegend();
    document.getElementById('sfGenerateBanner').style.display='none';
    document.getElementById('sfDiagramEmpty').style.display='none';
    document.getElementById('sfDiagramCanvas').style.display='block';
    sfState.generated=true;
    sfRenderUnified();
  }else{
    sfPopulateList();
    if(sfState.activeCallId&&sfGetCall(sfState.activeCallId)){
      document.getElementById('sfDiagramCanvas').style.display='block';
      sfRender();
    }else{
      document.getElementById('sfDiagramCanvas').style.display='none';
      document.getElementById('sfGenerateBanner').style.display='flex';
    }
  }
}
function sfRenderDispatch(){
  if(sfState.viewMode==='unified')sfRenderUnified();else sfRender();
}

/* ─── UNIFIED SIDEBAR LEGEND ─────────────────────────────────── */
function sfPopulateUnifiedLegend(){
  const body=document.getElementById('sfCallListBody');
  const ids=sfState.callIds;
  if(ids.length===0){body.innerHTML='<div style="padding:20px 12px;color:var(--text-muted);font-size:11px;">No calls detected.</div>';return;}
  const SC={established:'#51cf66',failed:'#ff6b6b',terminated:'#ffd43b',registered:'#4dabf7',incomplete:'#8b8d97'};
  body.innerHTML='';
  for(const cid of ids){
    const c=sfState.calls[cid],color=sfCallColor(cid);
    const el=document.createElement('div');
    el.className='sf-call-item';el.style.cursor='pointer';
    el.innerHTML=`<div style="display:flex;align-items:center;gap:6px;margin-bottom:3px;">
      <div style="width:10px;height:10px;border-radius:50%;background:${color};flex-shrink:0;"></div>
      <div class="sf-call-status ${c.status}">${c.status}</div>
      <span style="font-size:9px;color:var(--text-muted);">${c.msgCount} msgs</span></div>
    <div class="sf-call-id" title="${sfEsc(cid)}"
      style="border-left:3px solid ${color};padding-left:6px;">${sfEsc(cid.length>34?cid.slice(0,33)+'…':cid)}</div>`;
    el.addEventListener('click',()=>sfScrollToDialog(cid));
    body.appendChild(el);
  }
}
function sfScrollToDialog(cid){
  const idx=sfState.unifiedMsgs.findIndex(m=>m.callId===cid);
  if(idx<0)return;
  const area=document.getElementById('sfDiagramArea');
  const z=sfState.zoom||1; // rows/header are CSS-scaled by zoom
  area.scrollTop=Math.max(0,(100+idx*SF_ROW_H)*z-area.clientHeight/3);
}

/* ─── M8: COLUMN REORDER — participant order helpers ─────────── */
function _sfApplyParticipantOrder(participants){
  if(!sfState.participantOrder||!sfState.participantOrder.length)return[...participants];
  const byId=new Map(participants.map(p=>[p.id,p]));
  const ordered=sfState.participantOrder.filter(id=>byId.has(id)).map(id=>byId.get(id));
  const ordSet=new Set(sfState.participantOrder);
  const rest=participants.filter(p=>!ordSet.has(p.id));
  return[...ordered,...rest];
}
function _sfParticipantOrderKey(){
  const sorted=sfState.participants.map(p=>p.label).sort().join('|');
  let h=0;for(let i=0;i<sorted.length;i++)h=(Math.imul(h,31)+sorted.charCodeAt(i))>>>0;
  return`lv_porder_${h.toString(36)}`;
}
function _sfSaveParticipantOrder(){
  try{
    const key=_sfParticipantOrderKey();
    if(!sfState.participantOrder){localStorage.removeItem(key);return;}
    const labels=sfState.participantOrder.map(id=>{
      const p=sfState.participants.find(p=>p.id===id);return p?p.label:id;
    });
    localStorage.setItem(key,JSON.stringify(labels));
  }catch{}
}
function _sfLoadParticipantOrder(){
  try{
    const saved=localStorage.getItem(_sfParticipantOrderKey());
    if(!saved){sfState.participantOrder=null;return;}
    const labels=JSON.parse(saved);
    const byLabel=new Map(sfState.participants.map(p=>[p.label,p.id]));
    const order=labels.map(l=>byLabel.get(l)).filter(Boolean);
    sfState.participantOrder=order.length>0?order:null;
  }catch{sfState.participantOrder=null;}
}
function sfResetParticipantOrder(){
  sfState.participantOrder=null;
  _sfSaveParticipantOrder();
  const btn=document.getElementById('sfResetOrder');
  if(btn)btn.style.opacity='0.4';
  sfRenderUnified();
}

/* ─── M8: DRAG-AND-DROP column reorder ───────────────────────── */
let _sfDragPIdx=null;
function sfDragStart(e,idx){
  _sfDragPIdx=idx;
  e.dataTransfer.effectAllowed='move';
  e.dataTransfer.setData('text/plain',String(idx));
  e.currentTarget.style.opacity='0.5';
}
function sfDragOver(e,idx){
  e.preventDefault();e.dataTransfer.dropEffect='move';
  document.querySelectorAll('.sf-pcol-hdr').forEach((el,i)=>{
    el.style.borderLeft=i===idx&&_sfDragPIdx!==idx?'3px solid #cc5de8':'';
  });
}
function sfDrop(e,targetIdx){
  e.preventDefault();
  document.querySelectorAll('.sf-pcol-hdr').forEach(el=>el.style.borderLeft='');
  if(_sfDragPIdx===null||_sfDragPIdx===targetIdx){_sfDragPIdx=null;return;}
  const order=(sfState._displayedParticipants||sfState.participants).map(p=>p.id);
  const[dragged]=order.splice(_sfDragPIdx,1);
  order.splice(targetIdx,0,dragged);
  sfState.participantOrder=order;
  _sfSaveParticipantOrder();
  _sfDragPIdx=null;
  const btn=document.getElementById('sfResetOrder');
  if(btn)btn.style.opacity='1';
  sfRenderUnified();
}
function sfDragEnd(e){
  _sfDragPIdx=null;
  if(e.currentTarget)e.currentTarget.style.opacity='';
  document.querySelectorAll('.sf-pcol-hdr').forEach(el=>el.style.borderLeft='');
}
function sfMoveColumn(idx,delta){
  const order=(sfState._displayedParticipants||sfState.participants).map(p=>p.id);
  const newIdx=idx+delta;
  if(newIdx<0||newIdx>=order.length)return;
  const[moved]=order.splice(idx,1);
  order.splice(newIdx,0,moved);
  sfState.participantOrder=order;
  _sfSaveParticipantOrder();
  const btn=document.getElementById('sfResetOrder');
  if(btn)btn.style.opacity='1';
  sfRenderUnified();
}

/* ─── VIRTUALIZATION HANDLER ─────────────────────────────────── */
let _sfVirtHandler=null;
function _sfClearVirt(){
  if(_sfVirtHandler){
    const area=document.getElementById('sfDiagramArea');
    if(area)area.removeEventListener('scroll',_sfVirtHandler);
    _sfVirtHandler=null;
  }
}

/* ─── SHARED ARROW CELL ──────────────────────────────────────────
   One column's cell for a message row, used by BOTH the per-call and
   the unified ladder so the arrow geometry stays single-sourced.
   `compact` keeps each view's exact sizing. Callers pass final
   (already-truncated) labels and wrap the return in the column div. */
function sfArrowCell(i,fromIdx,toIdx,arrowCol,selfLabel,arrowLabel,reason,colW,rowH,compact){
  const minI=Math.min(fromIdx,toIdx),maxI=Math.max(fromIdx,toIdx),isRTL=fromIdx>toIdx;
  const inSpan=i>minI&&i<maxI,isLeft=i===minI,isRight=i===maxI;
  if(fromIdx===toIdx){
    if(i!==fromIdx)return'';
    const box=compact?16:18,ml=compact?3:4,fnt=compact?10:11,pad=compact?'1px 5px':'1px 6px',mx=colW-(compact?46:50);
    return`<div style="display:flex;align-items:center;justify-content:center;width:100%;padding:2px 4px;">
      <div style="border:1.5px solid ${arrowCol};border-left:none;border-radius:0 5px 5px 0;width:${box}px;height:${box}px;flex-shrink:0;"></div>
      <div style="margin-left:${ml}px;font-size:${fnt}px;font-weight:700;color:${arrowCol};background:${arrowCol}18;padding:${pad};border-radius:4px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;max-width:${mx}px;">${sfEsc(selfLabel)}</div></div>`;
  }
  const H=rowH;
  const lblFont=compact?10:10.5,lblPad=compact?'1px 5px':'1px 6px',lblMax=(maxI-minI)*colW-(compact?18:24),rsnFont=compact?8:8.5;
  const labelHtml=`<div style="position:absolute;left:50%;top:50%;font-size:${lblFont}px;font-weight:700;color:${arrowCol};background:${arrowCol}18;padding:${lblPad};border-radius:4px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;max-width:${lblMax}px;transform:translateX(-50%) translateY(-100%);z-index:5;pointer-events:none;">${sfEsc(arrowLabel)}</div>`;
  const reasonHtml=reason?`<div style="position:absolute;left:50%;top:50%;font-size:${rsnFont}px;color:#8b8d97;white-space:nowrap;transform:translateX(-50%) translateY(4px);z-index:5;pointer-events:none;">${sfEsc(reason.slice(0,40))}</div>`:'';
  if(isLeft&&!isRTL)return`<div style="display:flex;align-items:center;width:100%;height:${H}px;position:relative;"><div style="position:absolute;left:50%;right:0;top:50%;height:0;border-top:2px solid ${arrowCol};"></div>${labelHtml}${reasonHtml}</div>`;
  if(isRight&&!isRTL)return`<div style="display:flex;align-items:center;width:100%;height:${H}px;position:relative;"><div style="position:absolute;left:0;right:50%;top:50%;height:0;border-top:2px solid ${arrowCol};"></div><div style="position:absolute;left:50%;top:50%;width:0;height:0;border-top:6px solid transparent;border-bottom:6px solid transparent;border-left:10px solid ${arrowCol};transform:translateX(-50%) translateY(-50%);"></div></div>`;
  if(isRight&&isRTL)return`<div style="display:flex;align-items:center;width:100%;height:${H}px;position:relative;"><div style="position:absolute;left:0;right:50%;top:50%;height:0;border-top:2px solid ${arrowCol};"></div>${labelHtml}${reasonHtml}</div>`;
  if(isLeft&&isRTL)return`<div style="display:flex;align-items:center;width:100%;height:${H}px;position:relative;"><div style="position:absolute;left:50%;right:0;top:50%;height:0;border-top:2px solid ${arrowCol};"></div><div style="position:absolute;left:50%;top:50%;width:0;height:0;border-top:6px solid transparent;border-bottom:6px solid transparent;border-right:10px solid ${arrowCol};transform:translateX(-50%) translateY(-50%);"></div></div>`;
  if(inSpan)return`<div style="width:100%;height:${H}px;position:relative;"><div style="position:absolute;left:0;right:0;top:50%;height:0;border-top:2px solid ${arrowCol};"></div></div>`;
  return`<div style="width:100%;height:${H}px;position:relative;"><div style="position:absolute;left:50%;top:0;bottom:0;width:0;border-left:1px dashed #2c2d33;"></div></div>`;
}

/* ═══════════════════════════════════════════════════════════════
   RENDER — traceX style HTML table (not SVG)
   Sticky actor header, colored rows, horizontal arrows via CSS
   ═══════════════════════════════════════════════════════════════ */
function sfRender(){
  _sfClearVirt();
  const cid=sfState.activeCallId;
  if(!cid||!sfGetCall(cid))return;
  const call=sfGetCall(cid);
  let actors=call.actors;
  if(actors.length<2)actors=[{uri:call.from||'Caller',type:'caller'},{uri:call.to||'Callee',type:'callee'}];
  const nA=Math.min(actors.length,SF_MAX_ACTORS);

  let msgs=call.messages.slice();
  // Apply excludes
  msgs=sfApplyExcludes(msgs);
  // Apply text filter
  if(sfState.filterText)msgs=msgs.filter(m=>
    m.raw.toLowerCase().includes(sfState.filterText)||
    (m.method&&m.method.toLowerCase().includes(sfState.filterText))||
    (m.rCode&&m.rCode.includes(sfState.filterText))
  );
  sfState.currentMsgs=msgs;

  const canvas=document.getElementById('sfDiagramCanvas');
  canvas.style.transform=`scale(${sfState.zoom})`;
  canvas.style.transformOrigin='top left';
  canvas.style.overflow='visible';

  if(msgs.length===0){
    canvas.innerHTML='<div style="padding:40px;color:var(--text-muted);font-family:var(--font-ui);">No messages match the current filters.</div>';
    return;
  }

  // Column widths
  const TS_COL=110; // timestamp
  const acMin=nA>8?110:140; // many-actor merged ladders get a narrower floor
  const AC_COL=Math.max(acMin, Math.min(200, Math.floor((800 - TS_COL) / nA))); // actor col
  const totalW=TS_COL + nA*AC_COL;

  const AC_COLORS={
    caller:{bg:'rgba(77,171,247,0.15)',border:'#4dabf7',text:'#4dabf7'},
    callee:{bg:'rgba(32,201,151,0.15)',border:'#20c997',text:'#20c997'},
    proxy: {bg:'rgba(204,93,232,0.12)',border:'#cc5de8',text:'#cc5de8'},
    unknown:{bg:'rgba(255,212,59,0.10)',border:'#ffd43b',text:'#ffd43b'},
  };

  /* ── Build HTML table ── */
  let html=`<div style="min-width:${totalW}px;font-family:'JetBrains Mono',Menlo,monospace;font-size:12px;">`;

  /* ── Sticky actor header ── */
  html+=`<div style="
    position:sticky;top:0;z-index:20;
    background:#1a1b1e;
    border-bottom:3px solid #35363d;
    display:flex;
    min-width:${totalW}px;">`;

  // Timestamp header
  html+=`<div style="width:${TS_COL}px;flex-shrink:0;padding:8px 6px;
    font-size:9px;color:#8b8d97;text-transform:uppercase;letter-spacing:0.8px;
    border-right:1px solid #2c2d33;text-align:right;">Time</div>`;

  // Actor headers
  for(let i=0;i<nA;i++){
    const a=actors[i],col=AC_COLORS[a.type]||AC_COLORS.unknown;
    const lbl=a.uri.length>20?a.uri.slice(0,19)+'…':a.uri;
    html+=`<div style="
      width:${AC_COL}px;flex-shrink:0;
      display:flex;flex-direction:column;align-items:center;
      padding:6px 4px;
      border-right:${i<nA-1?'1px solid #2c2d33':'none'};">
      <div style="font-size:8.5px;color:#8b8d97;text-transform:uppercase;letter-spacing:0.7px;margin-bottom:3px;">${a.type}</div>
      <div style="
        background:${col.bg};border:2px solid ${col.border};
        border-radius:7px;padding:4px 8px;
        font-size:11px;font-weight:700;color:${col.text};
        text-align:center;width:100%;box-sizing:border-box;
        overflow:hidden;text-overflow:ellipsis;white-space:nowrap;"
        title="${sfEsc(a.uri)}">${sfEsc(lbl)}</div>
    </div>`;
  }
  html+='</div>'; // end sticky header

  /* ── Message rows ── */
  html+=`<div style="position:relative;min-width:${totalW}px;">`;

  for(let mi=0;mi<msgs.length;mi++){
    const msg=msgs[mi];
    const{fromIdx,toIdx}=sfActorIdx(msg,actors);
    const isActive=sfState.activeMsgIdx===mi;
    const rowBg=sfRowBg(msg,actors);
    const isRTL=fromIdx>toIdx;
    const minI=Math.min(fromIdx,toIdx),maxI=Math.max(fromIdx,toIdx);
    const ts=msg.ts?String(msg.ts).slice(11,23):'';
    const label=msg.isReq?msg.method:`${msg.rCode} ${msg.rText||''}`;
    const cseqStr=msg.cseqNum?` (${msg.cseqNum} ${msg.cseqMethod||msg.method||''})`:'';
    const displayLabel=label+(cseqStr.length<16?cseqStr:'');

    // Arrow color
    let arrowCol='#4dabf7';
    if(msg.isResp){
      const c=parseInt(msg.rCode);
      arrowCol=c<200?'#adb5bd':c<300?'#51cf66':c<400?'#ffd43b':'#ff6b6b';
    }

    // Row
    html+=`<div data-mi="${mi}" style="
      display:flex;align-items:center;
      min-height:32px;
      background:${isActive?'rgba(204,93,232,0.18)':rowBg};
      border-bottom:1px solid rgba(255,255,255,0.03);
      cursor:pointer;
      border-left:${isActive?'3px solid #cc5de8':'3px solid transparent'};
      transition:background 0.08s;"
      onmouseenter="this.style.background='rgba(255,255,255,0.06)'"
      onmouseleave="this.style.background='${isActive?'rgba(204,93,232,0.18)':rowBg}'"
      onclick="sfClickMsg(${mi})">`;

    // Timestamp
    html+=`<div style="
      width:${TS_COL}px;flex-shrink:0;
      text-align:right;padding:0 8px 0 4px;
      font-size:10px;color:#5a5c66;
      border-right:1px solid #2c2d33;
      white-space:nowrap;">${sfEsc(ts)}</div>`;

    // Actor columns with arrow
    const arrowLabel=displayLabel.length>28?displayLabel.slice(0,27)+'…':displayLabel;
    for(let i=0;i<nA;i++){
      const borderR=i<nA-1?'border-right:1px solid #2c2d33;':'';
      const cellContent=sfArrowCell(i,fromIdx,toIdx,arrowCol,label,arrowLabel,msg.reason,AC_COL,32,false);
      html+=`<div style="width:${AC_COL}px;flex-shrink:0;${borderR}overflow:visible;position:relative;">${cellContent}</div>`;
    }

    html+='</div>'; // end row
  }

  html+='</div>'; // end messages container
  html+='</div>'; // end outer

  canvas.innerHTML=html;
  canvas.style.height='auto';
  canvas.style.minWidth=totalW+'px';

  // Event delegation on canvas div
  canvas.addEventListener('click',ev=>{
    const row=ev.target.closest('[data-mi]');
    if(row)sfClickMsg(parseInt(row.dataset.mi));
  },{once:true});
}

/* ═══════════════════════════════════════════════════════════════
   RENDER: UNIFIED LADDER  (M7 §2 + §3)
   ═══════════════════════════════════════════════════════════════ */
function sfRenderUnified(){
  _sfClearVirt();
  // Stream only depends on parsed calls + exclude filters — not on highlight
  // or column order, which re-render often. Rebuild only when it changed.
  if(sfState._uniStreamDirty||!sfState.unifiedMsgs.length){
    sfBuildGlobalStream();
    sfState._uniStreamDirty=false;
  }
  const msgs=sfState.unifiedMsgs;
  sfState.currentMsgs=msgs;

  const participants=_sfApplyParticipantOrder(sfState.participants);
  sfState._displayedParticipants=participants;
  const aliasMap=sfState.aliasMap,nP=participants.length;
  const canvas=document.getElementById('sfDiagramCanvas');
  canvas.style.transform=`scale(${sfState.zoom})`;
  canvas.style.transformOrigin='top left';canvas.style.overflow='visible';

  if(nP===0||msgs.length===0){
    canvas.innerHTML='<div style="padding:40px;color:var(--text-muted);font-family:var(--font-ui);">No messages in unified stream.</div>';
    return;
  }

  const TS_COL=90,RAIL=3;
  const acMin=nP>8?100:130;
  const AC_COL=Math.max(acMin,Math.min(180,Math.floor((860-TS_COL-RAIL)/nP)));
  const totalW=RAIL+TS_COL+nP*AC_COL;
  const hl=sfState.highlightText;

  const AC_COLORS={
    self:   {bg:'rgba(255,212,59,0.12)', border:'#ffd43b',text:'#ffd43b'},
    proxy:  {bg:'rgba(204,93,232,0.12)', border:'#cc5de8',text:'#cc5de8'},
    unknown:{bg:'rgba(148,163,184,0.12)',border:'#94a3b8',text:'#94a3b8'},
    caller: {bg:'rgba(77,171,247,0.15)', border:'#4dabf7',text:'#4dabf7'},
    callee: {bg:'rgba(32,201,151,0.15)', border:'#20c997',text:'#20c997'},
  };

  /* ── Dialog legend strip ── */
  let legendHtml=`<div style="display:flex;flex-wrap:wrap;gap:5px;padding:5px 10px;
    background:#1a1b1e;border-bottom:1px solid #35363d;">`;
  for(const cid of sfState.callIds){
    const c=sfState.calls[cid],color=sfCallColor(cid);
    const short=cid.length>28?cid.slice(0,27)+'…':cid;
    legendHtml+=`<div class="sf-dialog-chip" data-cid="${sfEsc(cid)}" title="${sfEsc(cid)}"
      style="display:inline-flex;align-items:center;gap:4px;
        border:1.5px solid ${color};border-radius:20px;
        padding:2px 7px;cursor:pointer;font-size:9.5px;color:${color};
        background:${color}15;white-space:nowrap;font-family:var(--font-mono);">
      <span style="width:6px;height:6px;border-radius:50%;background:${color};flex-shrink:0;"></span>
      ${sfEsc(short)} &middot; ${c.status} &middot; ${c.msgCount}
    </div>`;
  }
  legendHtml+='</div>';

  /* ── Participant header ── */
  let headerHtml=`<div style="position:sticky;top:0;z-index:20;
    background:#1a1b1e;min-width:${totalW}px;">
    ${legendHtml}
    <div style="display:flex;min-width:${totalW}px;border-bottom:3px solid #35363d;">
    <div style="width:${RAIL}px;flex-shrink:0;"></div>
    <div style="width:${TS_COL}px;flex-shrink:0;padding:8px 6px;
      font-size:9px;color:#8b8d97;text-transform:uppercase;letter-spacing:0.8px;
      border-right:1px solid #2c2d33;text-align:right;">Time</div>`;
  for(let i=0;i<nP;i++){
    const p=participants[i],col=AC_COLORS[p.type]||AC_COLORS.unknown;
    const lbl=p.label.length>18?p.label.slice(0,17)+'…':p.label;
    const ipLine=p.ip&&p.ip!==p.label
      ?`<div style="font-size:9px;color:#5a5c66;font-family:'JetBrains Mono',Menlo,monospace;
          margin-top:2px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;"
          title="${sfEsc(p.ip||'')}">${sfEsc(p.ip)}</div>`
      :(p.ip===p.label
        ?''
        :`<div style="font-size:9px;color:#3a3c44;margin-top:2px;">not found</div>`);
    const moveL=i>0?`<span onclick="sfMoveColumn(${i},-1)" title="Move left"
      style="cursor:pointer;font-size:10px;color:#5a5c66;padding:0 2px;user-select:none;">←</span>`:'';
    const moveR=i<nP-1?`<span onclick="sfMoveColumn(${i},1)" title="Move right"
      style="cursor:pointer;font-size:10px;color:#5a5c66;padding:0 2px;user-select:none;">→</span>`:'';
    headerHtml+=`<div class="sf-pcol-hdr" draggable="true"
      data-pidx="${i}"
      ondragstart="sfDragStart(event,${i})"
      ondragover="sfDragOver(event,${i})"
      ondrop="sfDrop(event,${i})"
      ondragend="sfDragEnd(event)"
      style="width:${AC_COL}px;flex-shrink:0;
        display:flex;flex-direction:column;align-items:center;padding:5px 3px;
        border-right:${i<nP-1?'1px solid #2c2d33':'none'};user-select:none;">
      <div style="display:flex;align-items:center;gap:2px;width:100%;justify-content:center;">
        ${moveL}
        <div style="font-size:8px;color:#8b8d97;text-transform:uppercase;letter-spacing:0.6px;">${sfEsc(p.type)}</div>
        ${moveR}
      </div>
      <div style="background:${col.bg};border:2px solid ${col.border};
        border-radius:7px;padding:3px 6px;font-size:10.5px;font-weight:700;color:${col.text};
        text-align:center;width:100%;box-sizing:border-box;
        overflow:hidden;text-overflow:ellipsis;white-space:nowrap;margin-top:2px;"
        title="${sfEsc(p.label)}">${sfEsc(lbl)}</div>
      ${ipLine}
    </div>`;
  }
  headerHtml+='</div></div>';

  /* ── Build one row's HTML ── */
  const buildRow=(msg,mi)=>{
    const{fromIdx,toIdx}=sfParticipantIdx(msg,participants,aliasMap);
    const isActive=sfState.activeMsgIdx===mi;
    const rowColor=sfCallColor(msg.callId||'__unknown__');
    const rowBg=isActive?'rgba(204,93,232,0.18)':`${rowColor}0d`;
    const hlMatch=sfUnifiedMatchMsg(msg,hl);
    const dimStyle=hl?(hlMatch?'':'opacity:0.22;'):'';
    const accentStyle=hl&&hlMatch?`outline:1.5px solid ${rowColor};outline-offset:-1px;`:'';
    const isRTL=fromIdx>toIdx;
    const minI=Math.min(fromIdx,toIdx),maxI=Math.max(fromIdx,toIdx);
    const ts=msg.ts?String(msg.ts).slice(11,23):'';
    const displayLabel=sfMsgLabel(msg);
    const shortLabel=displayLabel.length>32?displayLabel.slice(0,31)+'…':displayLabel;

    let arrowCol='#4dabf7';
    if(msg.isResp){const rc=parseInt(msg.rCode);arrowCol=rc<200?'#adb5bd':rc<300?'#51cf66':rc<400?'#ffd43b':'#ff6b6b';}

    let r=`<div data-mi="${mi}" style="
      display:flex;align-items:center;min-height:${SF_ROW_H}px;
      background:${rowBg};border-bottom:1px solid rgba(255,255,255,0.03);
      cursor:pointer;border-left:${isActive?'3px solid #cc5de8':`3px solid ${rowColor}`};
      ${dimStyle}${accentStyle}transition:background 0.08s;"
      onclick="sfClickMsg(${mi})">`;

    // Timestamp
    r+=`<div style="width:${TS_COL}px;flex-shrink:0;text-align:right;padding:0 8px 0 0;
      font-size:10px;color:#5a5c66;border-right:1px solid #2c2d33;white-space:nowrap;">${sfEsc(ts)}</div>`;

    // Actor columns
    for(let i=0;i<nP;i++){
      const bR=i<nP-1?'border-right:1px solid #2c2d33;':'';
      const cell=sfArrowCell(i,fromIdx,toIdx,arrowCol,shortLabel,shortLabel,msg.reason,AC_COL,SF_ROW_H,true);
      r+=`<div style="width:${AC_COL}px;flex-shrink:0;${bR}overflow:visible;position:relative;">${cell}</div>`;
    }
    r+='</div>';
    return r;
  };

  const wireLegend=el=>el.querySelectorAll('.sf-dialog-chip').forEach(chip=>
    chip.addEventListener('click',()=>sfScrollToDialog(chip.dataset.cid)));

  /* ── Simple path (≤400 rows) ── */
  if(msgs.length<=400){
    let rowsHtml='';
    for(let mi=0;mi<msgs.length;mi++)rowsHtml+=buildRow(msgs[mi],mi);
    canvas.innerHTML=`<div style="min-width:${totalW}px;font-family:'JetBrains Mono',Menlo,monospace;font-size:12px;">
      ${headerHtml}
      <div style="position:relative;min-width:${totalW}px;">${rowsHtml}</div>
    </div>`;
    wireLegend(canvas);
    return;
  }

  /* ── Virtualized path (>400 rows) ── */
  const VBUF=20,totalRowH=msgs.length*SF_ROW_H;
  canvas.innerHTML=`<div id="sfUniWrap" style="min-width:${totalW}px;font-family:'JetBrains Mono',Menlo,monospace;font-size:12px;">
    ${headerHtml}
    <div id="sfUniRows" style="position:relative;min-width:${totalW}px;height:${totalRowH}px;"></div>
  </div>`;
  wireLegend(canvas);

  const rowsDiv=document.getElementById('sfUniRows');
  const area   =document.getElementById('sfDiagramArea');
  const renderWindow=()=>{
    if(!rowsDiv||!area)return;
    // The canvas is CSS-scaled by zoom, so on-screen scroll distance is in
    // scaled px; map it back through zoom before dividing by the row height.
    const z=sfState.zoom||1;
    const rowH=SF_ROW_H*z;
    const scrollTop=area.scrollTop,viewH=area.clientHeight;
    const relTop=Math.max(0,scrollTop-100*z); // approx header height (scaled)
    const start=Math.max(0,Math.floor(relTop/rowH)-VBUF);
    const end  =Math.min(msgs.length,Math.ceil((relTop+viewH)/rowH)+VBUF);
    let html=`<div style="height:${start*SF_ROW_H}px;"></div>`;
    for(let mi=start;mi<end;mi++)html+=buildRow(msgs[mi],mi);
    html+=`<div style="height:${(msgs.length-end)*SF_ROW_H}px;"></div>`;
    rowsDiv.innerHTML=html;
  };
  renderWindow();
  _sfVirtHandler=renderWindow;
  area.addEventListener('scroll',_sfVirtHandler);
}

/* ─── MSG CLICK ──────────────────────────────────────────────── */
function sfClickMsg(mi){
  const msgs=sfState.currentMsgs;
  if(!msgs||mi<0||mi>=msgs.length)return;
  const prev=sfState.activeMsgIdx;
  sfState.activeMsgIdx=mi;

  // Update row highlights without full re-render
  if(prev!==null){
    const oldRow=document.querySelector(`[data-mi="${prev}"]`);
    if(oldRow){
      if(sfState.viewMode==='unified'){
        const oc=sfCallColor((msgs[prev].callId)||'__unknown__');
        oldRow.style.background=`${oc}0d`;
        oldRow.style.borderLeft=`3px solid ${oc}`;
      }else{
        oldRow.style.background=sfRowBg(msgs[prev],sfGetCall(sfState.activeCallId)?.actors||[]);
        oldRow.style.borderLeft='3px solid transparent';
      }
    }
  }
  const newRow=document.querySelector(`[data-mi="${mi}"]`);
  if(newRow){
    newRow.style.background='rgba(204,93,232,0.18)';
    newRow.style.borderLeft='3px solid #cc5de8';
  }
  sfDetail(msgs[mi]);
}

function sfDetail(msg){
  const body=document.getElementById('sfDetailBody');
  const arrowCol=msg.isReq?'#4dabf7':(()=>{const c=parseInt(msg.rCode);return c<200?'#adb5bd':c<300?'#51cf66':c<400?'#ffd43b':'#ff6b6b';})();
  const label=msg.isReq?msg.method:`${msg.rCode} ${msg.rText||''}`;
  const fields=[
    ['Type',     msg.isReq?'↗ Request':'↙ Response'],
    ['Message',  label],
    ['Direction',msg.direction?(msg.direction==='outbound'?'📤 Outbound':'📥 Inbound'):'—'],
    ['Trunk',    msg.trunkName||'—'],
    ['CCB ID',   msg.ccbId   ||'—'],
    ['Peer IP',  msg.peerIp  ||'—'],
    ['From',     msg.fromFull||msg.from||'—'],
    ['To',       msg.toFull  ||msg.to  ||'—'],
    ['Call-ID',  msg.callId  ||'—'],
    ['CSeq',     msg.cseqNum?`${msg.cseqNum} ${msg.cseqMethod}`:'—'],
    ['Via',      msg.via     ||'—'],
    ['Reason',   msg.reason  ||'—'],
    ['Time',     msg.ts      ||'—'],
    ['Log Line', '#'+(msg.origIdx+1)],
  ].filter(([,v])=>v&&v!=='—');

  let html=`<div style="color:${arrowCol};font-size:13px;font-weight:700;
    padding:8px 10px;background:${arrowCol}18;border-radius:6px;
    margin-bottom:12px;border-left:3px solid ${arrowCol};">${sfEsc(label)}</div>`;
  for(const[k,v]of fields)
    html+=`<div class="sf-detail-row"><span class="sf-detail-key">${sfEsc(k)}</span>
      <span class="sf-detail-val" style="word-break:break-all;">${sfEsc(v)}</span></div>`;

  const rawShort=msg.raw.slice(0,800)+(msg.raw.length>800?'\n…':'');
  html+=`<div style="margin-top:14px;font-size:10px;color:var(--text-muted);
    text-transform:uppercase;letter-spacing:0.7px;margin-bottom:6px;font-weight:600;">Raw</div>
  <div class="sf-detail-raw" data-raw="${sfEsc(msg.raw)}">${sfEsc(rawShort)}</div>`;
  html+=`<button class="sf-goto-btn" data-oi="${msg.origIdx}">↗ Jump to Line #${msg.origIdx+1}</button>`;
  body.innerHTML=html;

  body.querySelector('.sf-detail-raw')?.addEventListener('click',ev=>{
    navigator.clipboard.writeText(ev.currentTarget.dataset.raw).then(()=>{
      ev.currentTarget.style.borderColor='var(--log-debug)';
      setTimeout(()=>ev.currentTarget.style.borderColor='',700);
    });
  });
  body.querySelector('.sf-goto-btn')?.addEventListener('click',ev=>{
    sfGoLog(parseInt(ev.currentTarget.dataset.oi));
  });
}

/* ─── GO TO LOG ──────────────────────────────────────────────── */
function sfGoLog(origIdx){
  closeSipFlow();
  const tab=getActiveTab();if(!tab||!tab.scrollEl)return;
  const fi=tab.filteredLines.findIndex(l=>l.idx===origIdx);
  if(fi>=0){
    tab.scrollEl.scrollTop=Math.max(0,fi*LINE_HEIGHT-tab.scrollEl.clientHeight/2);
    setTimeout(()=>{
      renderVisibleLines(tab);
      setTimeout(()=>document.querySelectorAll('.log-line').forEach(r=>{
        if(parseInt(r.dataset.origIdx)===origIdx)r.classList.add('highlighted');
      }),80);
    },60);
  }
}

/* ─── FILTER / ZOOM ──────────────────────────────────────────── */
function sfFilterMessages(t){
  const lower=t.toLowerCase().trim();
  if(sfState.viewMode==='unified'){
    sfState.highlightText=lower;
    if(sfState.generated)sfRenderUnified();
  }else{
    sfState.filterText=lower;
    if(sfState.generated)sfRender();
  }
}
function sfZoom(d){
  sfState.zoom=Math.max(0.25,Math.min(3,sfState.zoom+d));
  document.getElementById('sfZoomLabel').textContent=Math.round(sfState.zoom*100)+'%';
  const c=document.getElementById('sfDiagramCanvas');
  c.style.transform=`scale(${sfState.zoom})`;c.style.transformOrigin='top left';
}
function sfZoomReset(){
  sfState.zoom=1;document.getElementById('sfZoomLabel').textContent='100%';
  const c=document.getElementById('sfDiagramCanvas');c.style.transform='scale(1)';
}

/* ─── EXPORT SVG ─────────────────────────────────────────────── */
function exportSipFlowSVG(){
  const isUnified=sfState.viewMode==='unified';
  let actors,msgs,exportName;
  if(isUnified){
    if(!sfState.participants.length){alert('Switch to Unified view and generate first.');return;}
    actors=sfState.participants.map(p=>({uri:p.label,type:p.type}));
    msgs=sfState.unifiedMsgs||[];
    const tab=getActiveTab();
    exportName=`sipflow_unified_${(tab?.name||'log').replace(/[^a-z0-9]/gi,'_').slice(0,20)}`;
  }else{
    const cid=sfState.activeCallId;
    const call=sfGetCall(cid);
    if(!cid||!call){alert('Generate a flow first.');return;}
    actors=call.actors;msgs=sfState.currentMsgs||[];
    exportName=`sipflow_${cid.slice(0,20).replace(/[^a-z0-9]/gi,'_')}`;
  }
  if(msgs.length===0){alert('No messages to export.');return;}
  const _actorIdx=(msg)=>isUnified?sfParticipantIdx(msg,sfState.participants,sfState.aliasMap):sfActorIdx(msg,actors);
  const _label=(msg)=>isUnified?sfMsgLabel(msg):(msg.isReq?msg.method:`${msg.rCode} ${msg.rText||''}`);

  const TS=110,ROW=32,HEAD=70,PAD=10;
  const nA=Math.min(actors.length,isUnified?actors.length:SF_MAX_ACTORS);
  const COL=nA>8?130:180;
  const W=PAD+TS+nA*COL+PAD, H=HEAD+msgs.length*ROW+40;
  const lx=i=>PAD+TS+i*COL+Math.floor(COL/2);
  const AC={caller:'#4dabf7',callee:'#20c997',proxy:'#cc5de8',unknown:'#ffd43b'};
  const mc=msg=>{if(msg.isReq)return'#4dabf7';const c=parseInt(msg.rCode);return c<200?'#adb5bd':c<300?'#51cf66':c<400?'#ffd43b':'#ff6b6b';};

  let defs='',body=`<rect width="${W}" height="${H}" fill="#1a1b1e"/>`;
  body+=`<rect x="0" y="0" width="${W}" height="${HEAD}" fill="#1e1f23"/>`;
  body+=`<line x1="0" y1="${HEAD}" x2="${W}" y2="${HEAD}" stroke="#35363d" stroke-width="2"/>`;

  for(let i=0;i<nA;i++){
    const a=actors[i],cx=lx(i),col=AC[a.type]||AC.unknown;
    const lbl=a.uri.length>20?a.uri.slice(0,19)+'…':a.uri;
    const bw=Math.min(COL-12,160);
    body+=`<rect x="${cx-bw/2}" y="12" width="${bw}" height="28" rx="7" fill="${col}1a" stroke="${col}" stroke-width="1.5"/>`;
    body+=`<text x="${cx}" y="24" text-anchor="middle" font-size="8" fill="#8b8d97" letter-spacing="0.7">${sfEsc(a.type.toUpperCase())}</text>`;
    body+=`<text x="${cx}" y="36" text-anchor="middle" font-size="11" font-weight="700" fill="${col}" font-family="monospace">${sfEsc(lbl)}</text>`;
    body+=`<line x1="${cx}" y1="${HEAD}" x2="${cx}" y2="${H-20}" stroke="#2c2d33" stroke-width="1.5" stroke-dasharray="5,6"/>`;
  }

  for(let mi=0;mi<msgs.length;mi++){
    const msg=msgs[mi],col=mc(msg);
    const{fromIdx,toIdx}=_actorIdx(msg);
    const y=HEAD+mi*ROW+Math.floor(ROW/2);
    const x1=lx(fromIdx),x2=lx(toIdx);
    const isRTL=x1>x2,isSelf=fromIdx===toIdx;
    const label=_label(msg);
    const ts=msg.ts?String(msg.ts).slice(11,19):'';
    const mk='mk'+mi;

    body+=`<text x="${PAD+TS-5}" y="${y+4}" text-anchor="end" font-size="9" fill="#5a5c66" font-family="monospace">${sfEsc(ts)}</text>`;
    body+=`<rect x="0" y="${HEAD+mi*ROW}" width="${W}" height="${ROW}" fill="${col}08"/>`;

    if(!isSelf){
      defs+=`<marker id="${mk}" markerWidth="8" markerHeight="8" refX="${isRTL?1:7}" refY="4" orient="auto">
        <polygon points="${isRTL?'8 0,0 4,8 8':'0 0,8 4,0 8'}" fill="${col}"/></marker>`;
      const le=isRTL?x2+8:x2-8;
      body+=`<line x1="${x1}" y1="${y}" x2="${le}" y2="${y}" stroke="${col}" stroke-width="2"
        marker-end="${isRTL?'':'url(#'+mk+')'}"\
        marker-start="${isRTL?'url(#'+mk+')':''}"/>`;
      body+=`<circle cx="${x1}" cy="${y}" r="4" fill="${col}" opacity="0.85"/>`;
      const mx=(x1+x2)/2,lw=Math.min(Math.abs(x2-x1)-16,label.length*7+14);
      body+=`<rect x="${mx-lw/2}" y="${y-18}" width="${lw}" height="16" rx="4" fill="${col}1a"/>`;
      body+=`<text x="${mx}" y="${y-6}" text-anchor="middle" font-size="10.5" font-weight="700" fill="${col}" font-family="monospace">${sfEsc(label.slice(0,24))}</text>`;
    }
  }

  const svg=`<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" width="${W}" height="${H}" viewBox="0 0 ${W} ${H}" style="font-family:JetBrains Mono,Menlo,monospace;">
<defs>${defs}</defs>${body}</svg>`;
  const blob=new Blob([svg],{type:'image/svg+xml;charset=utf-8'});
  const url=URL.createObjectURL(blob);
  const a=document.createElement('a');
  a.href=url;a.download=`${exportName}.svg`;
  a.click();URL.revokeObjectURL(url);
}

/* ─── EXPORT TEXT ────────────────────────────────────────────── */
function exportSipFlowText(){
  const isUnified=sfState.viewMode==='unified';
  let actors,msgs,titleLine,statusLine,exportName;
  if(isUnified){
    if(!sfState.participants.length){alert('Switch to Unified view and generate first.');return;}
    actors=sfState.participants.map(p=>({uri:p.label,type:p.type}));
    msgs=sfState.unifiedMsgs||[];
    const tab=getActiveTab();
    titleLine=`Unified: ${(tab?.name||'log').slice(0,52).padEnd(52)}`;
    statusLine=`${sfState.callIds.length} dialogs`.padEnd(16)+`${msgs.length} messages  LogVault`;
    exportName=`sipflow_unified_${(tab?.name||'log').replace(/[^a-z0-9]/gi,'_').slice(0,20)}`;
  }else{
    const cid=sfState.activeCallId;
    const call=sfGetCall(cid);
    if(!cid||!call){alert('Generate a flow first.');return;}
    actors=call.actors.slice(0,SF_MAX_ACTORS);msgs=sfState.currentMsgs||call.messages;
    titleLine=`SIP Flow: ${cid.slice(0,52).padEnd(52)}`;
    statusLine=`${call.status.padEnd(16)}${msgs.length} messages  LogVault             `;
    exportName=`sipflow_${cid.slice(0,20).replace(/[^a-z0-9]/gi,'_')}`;
  }
  const _actorIdx=(msg)=>isUnified?sfParticipantIdx(msg,sfState.participants,sfState.aliasMap):sfActorIdx(msg,actors);
  const _label=(msg)=>isUnified?sfMsgLabel(msg):(msg.isReq?msg.method:`${msg.rCode} ${msg.rText||''}`);
  const CW=actors.length>10?16:22;
  const lines=[
    `╔${'═'.repeat(64)}╗`,
    `║  ${titleLine}  ║`,
    `║  ${statusLine}║`,
    `╚${'═'.repeat(64)}╝`,'',
    '           '+actors.map(a=>a.uri.slice(0,CW-2).padEnd(CW)).join(''),
    '           '+actors.map(()=>'─'.repeat(CW)).join(''),
  ];
  for(const msg of msgs){
    const{fromIdx,toIdx}=_actorIdx(msg);
    const lbl=_label(msg).slice(0,CW-6);
    const ts=(msg.ts?String(msg.ts).slice(11,19):'').padEnd(10);
    const isRTL=fromIdx>toIdx;
    const minI=Math.min(fromIdx,toIdx),maxI=Math.max(fromIdx,toIdx);
    const row=actors.map((_,i)=>{
      if(i===minI&&!isRTL)return`+${lbl.padEnd(CW-5,'-')}-->`;
      if(i===maxI&&!isRTL)return`---+${' '.repeat(CW-4)}`;
      if(i===minI&&isRTL)return`<--${lbl.padEnd(CW-5,'-')}+`;
      if(i===maxI&&isRTL)return`   +${' '.repeat(CW-4)}`;
      if(i>minI&&i<maxI)return'-'.repeat(CW);
      return'|'.padEnd(CW);
    });
    lines.push(`${ts}  ${row.join('')}`);
  }
  lines.push('');
  const blob=new Blob([lines.join('\n')],{type:'text/plain;charset=utf-8'});
  const url=URL.createObjectURL(blob);
  const a=document.createElement('a');
  a.href=url;a.download=`${exportName}.txt`;
  a.click();URL.revokeObjectURL(url);
}

/* ─── DEMO ───────────────────────────────────────────────────── */
const _baseDL=typeof window.generateDemoLog==='function'?window.generateDemoLog:null;
window.generateDemoLog=function(){
  const base=_baseDL?_baseDL():'';
  const now=new Date(),ts=off=>new Date(now-off).toISOString().replace('T',' ').slice(0,23).replace('.',',');
  const c1=`8a783f52${Date.now().toString(16)}@192.168.86.24`;
  const c2=`3d94b3e8${(Date.now()+1).toString(16)}@192.168.86.24`;
  // Correlated multi-node pair (demonstrates "Combine related calls"):
  // c3 = inbound leg, external caller -> CUCM ext 2010
  // c4 = CUCM relays the SAME call out a SIP trunk to another node
  // Both legs share P-Asserted-Identity (the original caller) and start
  // ~150ms apart, so Combine ON should merge them into one continuous
  // ladder. c1/c2 above are tens-of-seconds/minutes apart and stay
  // separate even with Combine ON (negative control for the time gate).
  const ipCaller='10.30.30.30', ipTrunk='10.40.40.40', cucmIp='10.50.50.50';
  const pai=`P-Asserted-Identity: <sip:9005551234@${ipCaller}>`;
  const c3=`5f21a9c4${(Date.now()+2).toString(16)}@${cucmIp}`;
  const c4=`9b6e7d10${(Date.now()+3).toString(16)}@${cucmIp}`;
  return [
    `${ts(90000)} : Outbound Message\nTransport: TCP: ip=10.204.173.12, port=5060, secure=false\n\nINVITE sip:1001@10.204.173.12 SIP/2.0\nCall-ID: ${c1}\nCSeq: 1 INVITE\nFrom: <sip:assist@192.168.86.24>;tag=abc1\nTo: <sip:1001@10.204.173.12>\nContent-Length: 0`,
    `${ts(89000)} : Inbound Message\nTransport: TCP: ip=10.204.173.12, port=5060, secure=false\n\nSIP/2.0 100 Trying\nCall-ID: ${c1}\nCSeq: 1 INVITE\nFrom: <sip:assist@192.168.86.24>;tag=abc1\nTo: <sip:1001@10.204.173.12>`,
    `${ts(88000)} : Inbound Message\nTransport: TCP: ip=10.204.173.12, port=5060, secure=false\n\nSIP/2.0 180 Ringing\nCall-ID: ${c1}\nCSeq: 1 INVITE\nFrom: <sip:assist@192.168.86.24>;tag=abc1\nTo: <sip:1001@10.204.173.12>;tag=xyz2`,
    `${ts(84000)} : Inbound Message\nTransport: TCP: ip=10.204.173.12, port=5060, secure=false\n\nSIP/2.0 200 OK\nCall-ID: ${c1}\nCSeq: 1 INVITE\nFrom: <sip:assist@192.168.86.24>;tag=abc1\nTo: <sip:1001@10.204.173.12>;tag=xyz2`,
    `${ts(83500)} : Outbound Message\nTransport: TCP: ip=10.204.173.12, port=5060, secure=false\n\nACK sip:1001@10.204.173.12 SIP/2.0\nCall-ID: ${c1}\nCSeq: 1 ACK\nFrom: <sip:assist@192.168.86.24>;tag=abc1\nTo: <sip:1001@10.204.173.12>;tag=xyz2`,
    `${ts(10000)} : Outbound Message\nTransport: TCP: ip=10.204.173.12, port=5060, secure=false\n\nBYE sip:1001@10.204.173.12 SIP/2.0\nCall-ID: ${c1}\nCSeq: 2 BYE\nFrom: <sip:assist@192.168.86.24>;tag=abc1\nTo: <sip:1001@10.204.173.12>;tag=xyz2`,
    `${ts(9500)} : Inbound Message\nTransport: TCP: ip=10.204.173.12, port=5060, secure=false\n\nSIP/2.0 200 OK\nCall-ID: ${c1}\nCSeq: 2 BYE\nFrom: <sip:assist@192.168.86.24>;tag=abc1\nTo: <sip:1001@10.204.173.12>;tag=xyz2`,
    `${ts(200000)} : Outbound Message\nTransport: TCP: ip=10.204.173.11, port=5060, secure=false\n\nINVITE sip:1002@10.204.173.11 SIP/2.0\nCall-ID: ${c2}\nCSeq: 1 INVITE\nFrom: <sip:assist@192.168.86.24>;tag=def3\nTo: <sip:1002@10.204.173.11>`,
    `${ts(199000)} : Inbound Message\nTransport: TCP: ip=10.204.173.11, port=5060, secure=false\n\nSIP/2.0 486 Busy Here\nCall-ID: ${c2}\nCSeq: 1 INVITE\nFrom: <sip:assist@192.168.86.24>;tag=def3\nTo: <sip:1002@10.204.173.11>;tag=ghi4\nReason: SIP;cause=486;text="User Is Busy"`,
    `${ts(50150)} : Inbound Message\nTransport: TCP: ip=${ipCaller}, port=5060, secure=false\n\nINVITE sip:2010@${cucmIp} SIP/2.0\nCall-ID: ${c3}\nCSeq: 1 INVITE\nFrom: <sip:9005551234@${ipCaller}>;tag=capt1\nTo: <sip:2010@${cucmIp}>\n${pai}\nContent-Length: 0`,
    `${ts(50000)} : Outbound Message\nTransport: TCP: ip=${ipTrunk}, port=5060, secure=false\n\nINVITE sip:2010@${ipTrunk} SIP/2.0\nCall-ID: ${c4}\nCSeq: 1 INVITE\nFrom: <sip:2010@${cucmIp}>;tag=relay1\nTo: <sip:2010@${ipTrunk}>\n${pai}\nContent-Length: 0`,
    `${ts(49950)} : Inbound Message\nTransport: TCP: ip=${ipTrunk}, port=5060, secure=false\n\nSIP/2.0 100 Trying\nCall-ID: ${c4}\nCSeq: 1 INVITE\nFrom: <sip:2010@${cucmIp}>;tag=relay1\nTo: <sip:2010@${ipTrunk}>`,
    `${ts(49900)} : Outbound Message\nTransport: TCP: ip=${ipCaller}, port=5060, secure=false\n\nSIP/2.0 100 Trying\nCall-ID: ${c3}\nCSeq: 1 INVITE\nFrom: <sip:9005551234@${ipCaller}>;tag=capt1\nTo: <sip:2010@${cucmIp}>`,
    `${ts(49500)} : Inbound Message\nTransport: TCP: ip=${ipTrunk}, port=5060, secure=false\n\nSIP/2.0 180 Ringing\nCall-ID: ${c4}\nCSeq: 1 INVITE\nFrom: <sip:2010@${cucmIp}>;tag=relay1\nTo: <sip:2010@${ipTrunk}>;tag=trk1`,
    `${ts(49450)} : Outbound Message\nTransport: TCP: ip=${ipCaller}, port=5060, secure=false\n\nSIP/2.0 180 Ringing\nCall-ID: ${c3}\nCSeq: 1 INVITE\nFrom: <sip:9005551234@${ipCaller}>;tag=capt1\nTo: <sip:2010@${cucmIp}>;tag=cuc1`,
    `${ts(49000)} : Inbound Message\nTransport: TCP: ip=${ipTrunk}, port=5060, secure=false\n\nSIP/2.0 200 OK\nCall-ID: ${c4}\nCSeq: 1 INVITE\nFrom: <sip:2010@${cucmIp}>;tag=relay1\nTo: <sip:2010@${ipTrunk}>;tag=trk1`,
    `${ts(48950)} : Outbound Message\nTransport: TCP: ip=${ipCaller}, port=5060, secure=false\n\nSIP/2.0 200 OK\nCall-ID: ${c3}\nCSeq: 1 INVITE\nFrom: <sip:9005551234@${ipCaller}>;tag=capt1\nTo: <sip:2010@${cucmIp}>;tag=cuc1`,
    `${ts(48900)} : Outbound Message\nTransport: TCP: ip=${ipTrunk}, port=5060, secure=false\n\nACK sip:2010@${ipTrunk} SIP/2.0\nCall-ID: ${c4}\nCSeq: 1 ACK\nFrom: <sip:2010@${cucmIp}>;tag=relay1\nTo: <sip:2010@${ipTrunk}>;tag=trk1\nContent-Length: 0`,
    `${ts(48850)} : Inbound Message\nTransport: TCP: ip=${ipCaller}, port=5060, secure=false\n\nACK sip:2010@${cucmIp} SIP/2.0\nCall-ID: ${c3}\nCSeq: 1 ACK\nFrom: <sip:9005551234@${ipCaller}>;tag=capt1\nTo: <sip:2010@${cucmIp}>;tag=cuc1\nContent-Length: 0`,
    `${ts(20000)} : Outbound Message\nTransport: TCP: ip=${ipCaller}, port=5060, secure=false\n\nBYE sip:9005551234@${ipCaller} SIP/2.0\nCall-ID: ${c3}\nCSeq: 2 BYE\nFrom: <sip:9005551234@${ipCaller}>;tag=capt1\nTo: <sip:2010@${cucmIp}>;tag=cuc1`,
    `${ts(19950)} : Inbound Message\nTransport: TCP: ip=${ipCaller}, port=5060, secure=false\n\nSIP/2.0 200 OK\nCall-ID: ${c3}\nCSeq: 2 BYE\nFrom: <sip:9005551234@${ipCaller}>;tag=capt1\nTo: <sip:2010@${cucmIp}>;tag=cuc1`,
    `${ts(19900)} : Outbound Message\nTransport: TCP: ip=${ipTrunk}, port=5060, secure=false\n\nBYE sip:2010@${ipTrunk} SIP/2.0\nCall-ID: ${c4}\nCSeq: 2 BYE\nFrom: <sip:2010@${cucmIp}>;tag=relay1\nTo: <sip:2010@${ipTrunk}>;tag=trk1`,
    `${ts(19850)} : Inbound Message\nTransport: TCP: ip=${ipTrunk}, port=5060, secure=false\n\nSIP/2.0 200 OK\nCall-ID: ${c4}\nCSeq: 2 BYE\nFrom: <sip:2010@${cucmIp}>;tag=relay1\nTo: <sip:2010@${ipTrunk}>;tag=trk1`,
    base
  ].join('\n\n');
};
console.log('%c SIP Flow v8 ✓ identity+reorder','background:#cc5de8;color:#fff;font-weight:bold;padding:4px 8px;');
