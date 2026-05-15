/* ═══════════════════════════════════════════════════════════════
   sipflow.js — SIP Flow Analyzer v6  (LogVault)
   traceX-style sequence diagram: colored rows, clean arrows,
   exclude filters, robust multi-format parser
   ═══════════════════════════════════════════════════════════════ */
'use strict';

/* ─── STATE ──────────────────────────────────────────────────── */
const sfState = {
  calls:{}, callIds:[],
  activeCallId:null, activeMsgIdx:null,
  zoom:1.0, filterText:'', generated:false,
  currentMsgs:[],
  excludeOptions:false,
  excludeRegister:false,
  excludeNotify:false,
  excludeSubscribe:false,
};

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
  if (/\|SIPT\|/.test(sample)) return 'SIPT';  // CUCM SDI calllogs format
  if (/sipSPITransportSendMessage|SIPPingReq|SIPSPI_EV_CC/i.test(sample)) return 'SDL';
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

    const addr=sendM[1], isReq=sendM[3]==='1';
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
    });
  }
  return messages;
}

/* ═══════════════════════════════════════════════════════════════
   PARSER 3: INLINE FORMAT (generic)
   ═══════════════════════════════════════════════════════════════ */
function sfParseInline(tab) {
  const METH='INVITE|ACK|BYE|CANCEL|REGISTER|OPTIONS|REFER|NOTIFY|SUBSCRIBE|PRACK|INFO|MESSAGE|UPDATE|PUBLISH';
  const REQ=new RegExp(`\\b(${METH})\\s+sip:`,'i');
  const RESP=/\bSIP\/2\.0\s+(\d{3})\s+([\w][^\r\n]{0,60})/;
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
    const ipM  =norm.match(/(\d+\.\d+\.\d+\.\d+)(?::\d+)?\s*[-=>]+\s*(\d+\.\d+\.\d+\.\d+)/);
    messages.push({
      origIdx:lineObj.idx, raw, ts:tsM?tsM[1]:null,
      callId:cidM?cidM[1].trim():null,
      from:sfExtractUri(fromH), fromFull:fromH,
      to:sfExtractUri(toH),     toFull:toH,
      via:viaH?viaH.replace(/^SIP\/2\.0\/\w+\s+/,'').split(';')[0].trim():null,
      cseqNum:csM?csM[1]:null, cseqMethod:csM?csM[2].toUpperCase():null,
      reason:sfHdr(norm,'Reason'),
      isReq:!!reqM, isResp:!!respM,
      method:reqM?reqM[1].toUpperCase():null,
      rCode:respM?respM[1]:null, rText:respM?respM[2].trim().slice(0,60):null,
      srcIp:ipM?ipM[1]:null, dstIp:ipM?ipM[2]:null,
      direction:null, peerIp:null,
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
  ].slice(0,8).map(([uri,type])=>({uri,type}));
  if(ordered.length<2){
    const seen=new Set(ordered.map(a=>a.uri));
    for(const m of msgs){
      if(ordered.length>=4)break;
      const f=m.from||m.srcIp,t=m.to||m.dstIp;
      if(f&&f!=='?'&&!seen.has(f)){ordered.push({uri:f,type:ordered.length===0?'caller':'proxy'});seen.add(f);}
      if(t&&t!=='?'&&!seen.has(t)){ordered.push({uri:t,type:'callee'});seen.add(t);}
    }
  }
  return ordered.slice(0,8);
}

/* ─── ACTOR INDEX ────────────────────────────────────────────── */
function sfActorIdx(msg,actors){
  const nA=actors.length;
  if(nA<2)return{fromIdx:0,toIdx:Math.min(1,nA-1)};
  const fromCands=[msg.from,msg.srcIp,msg.direction==='inbound'?msg.peerIp:null].filter(Boolean);
  const toCands  =[msg.to,  msg.dstIp,msg.direction==='outbound'?msg.peerIp:null].filter(Boolean);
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
   MODAL OPEN / CLOSE
   ═══════════════════════════════════════════════════════════════ */
function openSipFlow(){
  const tab=getActiveTab();
  if(!tab){alert('Open a log file first.');return;}
  Object.keys(_sfIdMap).forEach(k=>delete _sfIdMap[k]); _sfIdN=0;
  document.getElementById('sipFlowModal').classList.remove('hidden');
  sfState.zoom=1.0;sfState.filterText='';sfState.activeCallId=null;
  sfState.activeMsgIdx=null;sfState.generated=false;sfState.currentMsgs=[];
  document.getElementById('sfSearchBox').value='';
  document.getElementById('sfZoomLabel').textContent='100%';
  document.getElementById('sfDiagramCanvas').style.display='none';
  document.getElementById('sfGenerateBanner').style.display='flex';
  document.getElementById('sfDiagramEmpty').style.display='none';
  sfSyncExcludeUI();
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
  const total=sfState.callIds.length,msgN=parsed.length;
  document.getElementById('sfCallCount').textContent=`${total} call${total!==1?'s':''} · ${msgN} msgs [${fmt}]`;
  const sel=document.getElementById('sfCallIdSelect');
  sel.innerHTML='<option value="">— Select a Call-ID —</option>';
  for(const cid of sfState.callIds){
    const c=sfState.calls[cid],opt=document.createElement('option');
    opt.value=cid;
    opt.textContent=`[${c.status}] ${cid.length>44?cid.slice(0,43)+'…':cid} (${c.msgCount})`;
    sel.appendChild(opt);
  }
  sfPopulateList();
  if(sfState.callIds.length>0)sfHighlight(sfState.callIds[0]);
}

/* ─── CALL LIST ──────────────────────────────────────────────── */
function sfPopulateList(){
  const body=document.getElementById('sfCallListBody');
  if(sfState.callIds.length===0){
    body.innerHTML='<div style="padding:20px 12px;color:var(--text-muted);font-size:11px;line-height:1.9;">No SIP calls detected.<br>Supported:<br>• Outbound/Inbound blocks<br>• CUCM SDL trace<br>• Generic SIP logs</div>';
    return;
  }
  const SC={established:'#51cf66',failed:'#ff6b6b',terminated:'#ffd43b',registered:'#4dabf7',incomplete:'#8b8d97'};
  body.innerHTML='';
  for(const cid of sfState.callIds){
    const c=sfState.calls[cid],sc=SC[c.status]||'#8b8d97';
    const dur=sfDur(c),el=document.createElement('div');
    el.className='sf-call-item';
    const key=sfStoreId(cid);
    el.id=`sfci_${sfEncId(cid)}`;
    const shortCid=cid.length>34?cid.slice(0,33)+'…':cid;
    el.innerHTML=
      `<div style="display:flex;align-items:center;gap:6px;margin-bottom:3px;">
        <div class="sf-call-status ${c.status}">${c.status}</div>
        ${dur?`<span style="font-size:9px;color:var(--text-muted);">⏱ ${dur}</span>`:''}
       </div>
       <div class="sf-call-id" title="${sfEsc(cid)}">${sfEsc(shortCid)}</div>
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
  if(!cid||!sfState.calls[cid])return;
  sfHighlight(cid);
  sfState.generated=true;sfState.activeMsgIdx=null;
  sfState.filterText=(document.getElementById('sfSearchBox').value||'').toLowerCase().trim();
  document.getElementById('sfGenerateBanner').style.display='none';
  document.getElementById('sfDiagramEmpty').style.display='none';
  document.getElementById('sfDiagramCanvas').style.display='block';
  document.getElementById('sfDetailBody').innerHTML=
    '<div style="color:var(--text-muted);font-size:12px;">Click a row to inspect the message.</div>';
  sfRender();
}
function sfSelectCall(cid){sfHighlight(cid);if(sfState.generated)sfGenerate(cid);}

/* ─── EXCLUDE FILTER UI ──────────────────────────────────────── */
function sfToggleExclude(type){
  sfState['exclude'+type]=!sfState['exclude'+type];
  sfSyncExcludeUI();
  if(sfState.generated)sfRender();
}
function sfSyncExcludeUI(){
  ['Options','Register','Notify','Subscribe'].forEach(t=>{
    const btn=document.getElementById('sfExcl'+t);
    if(btn)btn.classList.toggle('active',sfState['exclude'+t]);
  });
}

/* ═══════════════════════════════════════════════════════════════
   RENDER — traceX style HTML table (not SVG)
   Sticky actor header, colored rows, horizontal arrows via CSS
   ═══════════════════════════════════════════════════════════════ */
function sfRender(){
  const cid=sfState.activeCallId;
  if(!cid||!sfState.calls[cid])return;
  const call=sfState.calls[cid];
  let actors=call.actors;
  if(actors.length<2)actors=[{uri:call.from||'Caller',type:'caller'},{uri:call.to||'Callee',type:'callee'}];
  const nA=Math.min(actors.length,8);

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
  const AC_COL=Math.max(140, Math.min(200, Math.floor((800 - TS_COL) / nA))); // actor col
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
    for(let i=0;i<nA;i++){
      const isFrom=i===fromIdx, isTo=i===toIdx;
      const inSpan=i>minI&&i<maxI;
      const isLeft =i===minI, isRight=i===maxI;
      const borderR=i<nA-1?'border-right:1px solid #2c2d33;':'';

      let cellContent='';

      if(fromIdx===toIdx){
        // Self message — show in the from column
        if(i===fromIdx){
          cellContent=`<div style="display:flex;align-items:center;justify-content:center;width:100%;padding:2px 4px;">
            <div style="
              border:1.5px solid ${arrowCol};border-left:none;border-radius:0 5px 5px 0;
              width:18px;height:18px;flex-shrink:0;"></div>
            <div style="
              margin-left:4px;font-size:11px;font-weight:700;color:${arrowCol};
              background:${arrowCol}18;padding:1px 6px;border-radius:4px;
              white-space:nowrap;overflow:hidden;text-overflow:ellipsis;max-width:${AC_COL-50}px;">
              ${sfEsc(label)}</div>
          </div>`;
        }
      } else if(isLeft&&!isRTL){
        // Arrow starts here going right
        cellContent=`<div style="display:flex;align-items:center;width:100%;height:32px;position:relative;">
          <div style="position:absolute;left:50%;right:0;top:50%;height:0;
            border-top:2px solid ${arrowCol};"></div>
          <div style="position:absolute;left:50%;top:50%;
            font-size:10.5px;font-weight:700;color:${arrowCol};
            background:${arrowCol}18;padding:1px 6px;border-radius:4px;
            white-space:nowrap;overflow:hidden;text-overflow:ellipsis;
            max-width:${(maxI-minI)*AC_COL-24}px;
            transform:translateX(-50%) translateY(-100%);
            z-index:5;pointer-events:none;">
            ${sfEsc(displayLabel.length>28?displayLabel.slice(0,27)+'…':displayLabel)}</div>
          ${msg.reason?`<div style="position:absolute;left:50%;top:50%;
            font-size:8.5px;color:#8b8d97;white-space:nowrap;
            transform:translateX(-50%) translateY(4px);z-index:5;pointer-events:none;">
            ${sfEsc(msg.reason.slice(0,40))}</div>`:''}
        </div>`;
      } else if(isRight&&!isRTL){
        // Arrow ends here — arrowhead
        cellContent=`<div style="display:flex;align-items:center;width:100%;height:32px;position:relative;">
          <div style="position:absolute;left:0;right:50%;top:50%;height:0;
            border-top:2px solid ${arrowCol};"></div>
          <div style="position:absolute;left:50%;top:50%;width:0;height:0;
            border-top:6px solid transparent;border-bottom:6px solid transparent;
            border-left:10px solid ${arrowCol};
            transform:translateX(-50%) translateY(-50%);"></div>
          <div style="position:absolute;right:50%;top:50%;width:8px;height:8px;
            border-radius:50%;background:${arrowCol};
            transform:translateX(-100%) translateY(-50%);
            display:none;"></div>
        </div>`;
      } else if(isRight&&isRTL){
        // RTL: arrow starts here going left
        cellContent=`<div style="display:flex;align-items:center;width:100%;height:32px;position:relative;">
          <div style="position:absolute;left:0;right:50%;top:50%;height:0;
            border-top:2px solid ${arrowCol};"></div>
          <div style="position:absolute;left:50%;top:50%;
            font-size:10.5px;font-weight:700;color:${arrowCol};
            background:${arrowCol}18;padding:1px 6px;border-radius:4px;
            white-space:nowrap;overflow:hidden;text-overflow:ellipsis;
            max-width:${(maxI-minI)*AC_COL-24}px;
            transform:translateX(-50%) translateY(-100%);z-index:5;pointer-events:none;">
            ${sfEsc(displayLabel.length>28?displayLabel.slice(0,27)+'…':displayLabel)}</div>
          ${msg.reason?`<div style="position:absolute;left:50%;top:50%;font-size:8.5px;color:#8b8d97;
            white-space:nowrap;transform:translateX(-50%) translateY(4px);z-index:5;pointer-events:none;">
            ${sfEsc(msg.reason.slice(0,40))}</div>`:''}
        </div>`;
      } else if(isLeft&&isRTL){
        // RTL: arrow ends here — arrowhead pointing left
        cellContent=`<div style="display:flex;align-items:center;width:100%;height:32px;position:relative;">
          <div style="position:absolute;left:50%;right:0;top:50%;height:0;
            border-top:2px solid ${arrowCol};"></div>
          <div style="position:absolute;left:50%;top:50%;width:0;height:0;
            border-top:6px solid transparent;border-bottom:6px solid transparent;
            border-right:10px solid ${arrowCol};
            transform:translateX(-50%) translateY(-50%);"></div>
        </div>`;
      } else if(inSpan){
        // Middle of arrow span — just draw the line
        cellContent=`<div style="width:100%;height:32px;position:relative;">
          <div style="position:absolute;left:0;right:0;top:50%;height:0;border-top:2px solid ${arrowCol};"></div>
        </div>`;
      } else {
        // Not involved — draw faint lifeline
        cellContent=`<div style="width:100%;height:32px;position:relative;">
          <div style="position:absolute;left:50%;top:0;bottom:0;width:0;
            border-left:1px dashed #2c2d33;"></div>
        </div>`;
      }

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
      oldRow.style.background=sfRowBg(msgs[prev],sfState.calls[sfState.activeCallId]?.actors||[]);
      oldRow.style.borderLeft='3px solid transparent';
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
function sfFilterMessages(t){sfState.filterText=t.toLowerCase().trim();if(sfState.generated)sfRender();}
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
  const cid=sfState.activeCallId;
  if(!cid||!sfState.calls[cid]){alert('Generate a flow first.');return;}
  const call=sfState.calls[cid],actors=call.actors,msgs=sfState.currentMsgs||[];
  if(msgs.length===0){alert('No messages to export.');return;}

  const TS=110,COL=180,ROW=32,HEAD=70,PAD=10;
  const nA=Math.min(actors.length,8);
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
    const{fromIdx,toIdx}=sfActorIdx(msg,actors);
    const y=HEAD+mi*ROW+Math.floor(ROW/2);
    const x1=lx(fromIdx),x2=lx(toIdx);
    const isRTL=x1>x2,isSelf=fromIdx===toIdx;
    const label=msg.isReq?msg.method:`${msg.rCode} ${msg.rText||''}`;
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
  a.href=url;a.download=`sipflow_${cid.slice(0,20).replace(/[^a-z0-9]/gi,'_')}.svg`;
  a.click();URL.revokeObjectURL(url);
}

/* ─── EXPORT TEXT ────────────────────────────────────────────── */
function exportSipFlowText(){
  const cid=sfState.activeCallId;
  if(!cid||!sfState.calls[cid]){alert('Generate a flow first.');return;}
  const call=sfState.calls[cid],actors=call.actors,msgs=sfState.currentMsgs||call.messages;
  const CW=22;
  const lines=[
    `╔${'═'.repeat(64)}╗`,
    `║  SIP Flow: ${cid.slice(0,52).padEnd(52)}  ║`,
    `║  ${call.status.padEnd(16)}${msgs.length} messages  LogVault             ║`,
    `╚${'═'.repeat(64)}╝`,'',
    '           '+actors.map(a=>a.uri.slice(0,CW-2).padEnd(CW)).join(''),
    '           '+actors.map(()=>'─'.repeat(CW)).join(''),
  ];
  for(const msg of msgs){
    const{fromIdx,toIdx}=sfActorIdx(msg,actors);
    const lbl=(msg.isReq?msg.method:`${msg.rCode} ${msg.rText||''}`).slice(0,CW-6);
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
  a.href=url;a.download=`sipflow_${cid.slice(0,20).replace(/[^a-z0-9]/gi,'_')}.txt`;
  a.click();URL.revokeObjectURL(url);
}

/* ─── DEMO ───────────────────────────────────────────────────── */
const _baseDL=typeof window.generateDemoLog==='function'?window.generateDemoLog:null;
window.generateDemoLog=function(){
  const base=_baseDL?_baseDL():'';
  const now=new Date(),ts=off=>new Date(now-off).toISOString().replace('T',' ').slice(0,23).replace('.',',');
  const c1=`8a783f52${Date.now().toString(16)}@192.168.86.24`;
  const c2=`3d94b3e8${(Date.now()+1).toString(16)}@192.168.86.24`;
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
    base
  ].join('\n\n');
};
console.log('%c SIP Flow v6 ✓ traceX-style','background:#cc5de8;color:#fff;font-weight:bold;padding:4px 8px;');
