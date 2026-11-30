'use strict';

/**
 * lib/httpx.js — HTTP/1.x plumbing shared by the traffic-trace analysers
 * (lib/mcptrace.js, lib/resttrace.js): secret redaction, HTTP/SSE stream parsing,
 * and pcap -> request/response exchanges (per-direction seq-ordered TCP reassembly,
 * Content-Length / chunked / close-delimited framing, request i pairs with
 * response i per flow). Plaintext HTTP/1.x only — no TLS, no HTTP/2.
 *
 * Zero runtime dependencies. CommonJS.
 */

const MAX_STREAM_BYTES = 8 * 1024 * 1024;

// ------------------------------------------------------------------ redaction
const SECRET_KEY = /token|secret|password|passwd|api[-_]?key|authorization|credential|cookie|client[-_]?secret/i;

function redactValue(v, depth) {
  if (depth > 8 || v === null || typeof v !== 'object') return v;
  if (Array.isArray(v)) return v.map((x) => redactValue(x, depth + 1));
  const out = {};
  for (const k of Object.keys(v)) {
    out[k] = SECRET_KEY.test(k) && !/^token_?type$/i.test(k) && typeof v[k] === 'string' ? 'REDACTED' : redactValue(v[k], depth + 1);
  }
  return out;
}

function redactHeaders(h) {
  const out = {};
  for (const k of Object.keys(h || {})) {
    const lk = k.toLowerCase();
    let v = String(h[k]);
    if (lk === 'authorization' || lk === 'proxy-authorization') v = v.replace(/^(\S+)\s+.*/, '$1 REDACTED');
    else if (lk === 'cookie' || lk === 'set-cookie') v = 'REDACTED';
    else if (/^x-.*(key|token|secret)/.test(lk)) v = 'REDACTED';
    else if (lk === 'mcp-session-id') v = v.length > 8 ? v.slice(0, 6) + '…' : v;
    out[lk] = v;
  }
  return out;
}

// ----------------------------------------------------------------- HTTP / SSE
const REQ_LINE = /^(POST|GET|DELETE|PUT|PATCH|OPTIONS|HEAD) (\S+) HTTP\/1\.[01]$/;
const RES_LINE = /^HTTP\/1\.[01] (\d{3})(?: (.*))?$/;
const START_RE = /(?:^|\r\n)(?:(?:POST|GET|DELETE|PUT|PATCH|OPTIONS|HEAD) \S+ HTTP\/1\.[01]|HTTP\/1\.[01] \d{3})/g;

function parseHeaderBlock(lines) {
  const h = {};
  for (let i = 1; i < lines.length; i++) {
    const c = lines[i].indexOf(':');
    if (c <= 0) continue;
    const k = lines[i].slice(0, c).trim().toLowerCase();
    const v = lines[i].slice(c + 1).trim();
    h[k] = k in h ? h[k] + ', ' + v : v;
  }
  return h;
}

/** Decode a chunked body starting at `off`. Returns what is complete so far. */
function decodeChunked(buf, off) {
  const parts = [];
  let p = off;
  for (;;) {
    const e = buf.indexOf('\r\n', p, 'latin1');
    if (e < 0) return { body: Buffer.concat(parts), end: p, complete: false };
    const size = Number.parseInt(buf.toString('latin1', p, e).split(';')[0].trim(), 16);
    if (!Number.isFinite(size)) return { body: Buffer.concat(parts), end: p, complete: false };
    if (size === 0) {
      const t = buf.indexOf('\r\n\r\n', e, 'latin1');
      return { body: Buffer.concat(parts), end: t < 0 ? buf.length : t + 4, complete: true };
    }
    if (e + 2 + size > buf.length) {
      parts.push(buf.slice(e + 2));
      return { body: Buffer.concat(parts), end: buf.length, complete: false };
    }
    parts.push(buf.slice(e + 2, e + 2 + size));
    p = e + 2 + size + 2;
  }
}

function parseHttpStream(buf) {
  const out = [];
  let off = 0;
  while (off < buf.length) {
    const he = buf.indexOf('\r\n\r\n', off, 'latin1');
    if (he < 0) break;
    const lines = buf.toString('latin1', off, he).split('\r\n');
    const rq = REQ_LINE.exec(lines[0]);
    const rs = rq ? null : RES_LINE.exec(lines[0]);
    if (!rq && !rs) {
      START_RE.lastIndex = off + 1;
      const m = START_RE.exec(buf.toString('latin1', off + 1));
      if (!m) break;
      off = off + 1 + m.index + (m[0].startsWith('\r\n') ? 2 : 0);
      continue;
    }
    const headers = parseHeaderBlock(lines);
    const bodyStart = he + 4;
    const status = rs ? Number.parseInt(rs[1], 10) : 0;
    const noBody = status < 200 || status === 204 || status === 304 || (rq && rq[1] === 'HEAD');
    let body = Buffer.alloc(0);
    let end = bodyStart;
    let complete = true;
    if (noBody && rs) {
      end = bodyStart;
    } else if (/chunked/i.test(headers['transfer-encoding'] || '')) {
      const d = decodeChunked(buf, bodyStart);
      body = d.body; end = d.end; complete = d.complete;
    } else if (headers['content-length'] !== undefined) {
      const n = Number.parseInt(headers['content-length'], 10) || 0;
      end = Math.min(buf.length, bodyStart + n);
      body = buf.slice(bodyStart, end);
      complete = bodyStart + n <= buf.length;
    } else if (rs) {
      body = buf.slice(bodyStart); end = buf.length; complete = false;     // close-delimited / open SSE
    }
    out.push({
      kind: rq ? 'req' : 'res', start: off, method: rq ? rq[1] : null, path: rq ? rq[2] : null,
      status, reason: rs ? (rs[2] || '') : '', headers, body, complete,
    });
    off = Math.max(end, off + 1);
  }
  return out;
}

function parseSse(text) {
  const events = [];
  const blocks = text.replace(/\r\n/g, '\n').split('\n\n');
  for (const b of blocks) {
    if (!b.trim()) continue;
    let ev = 'message'; const data = [];
    let id = null;
    for (const line of b.split('\n')) {
      if (line.startsWith(':')) continue;
      const c = line.indexOf(':');
      const field = c < 0 ? line : line.slice(0, c);
      const val = c < 0 ? '' : line.slice(c + 1).replace(/^ /, '');
      if (field === 'event') ev = val; else if (field === 'data') data.push(val); else if (field === 'id') id = val;
    }
    events.push({ event: ev, data: data.join('\n'), id });
  }
  return events;
}


// ----------------------------------------------------------- pcap → exchanges
function assembleDirs(packets) {
  const dirs = new Map();
  for (const p of packets) {
    if (!p || p.transport !== 'tcp' || !p.payload || !p.payload.length) continue;
    const key = p.src + ':' + p.sport + '>' + p.dst + ':' + p.dport;
    let d = dirs.get(key);
    if (!d) { d = { src: p.src, dst: p.dst, sport: p.sport, dport: p.dport, segs: [] }; dirs.set(key, d); }
    d.segs.push(p);
  }
  const out = [];
  for (const d of dirs.values()) {
    const seen = new Set();
    const haveSeq = d.segs.every((s) => s.tcp && Number.isFinite(s.tcp.seq));
    let segs = d.segs;
    if (haveSeq) {
      segs = segs.filter((s) => (seen.has(s.tcp.seq) ? false : (seen.add(s.tcp.seq), true)));
      segs.sort((a, b) => (a.tcp.seq - b.tcp.seq) || (a.n - b.n));
    } else segs = segs.slice().sort((a, b) => a.n - b.n);
    if (!segs.length) continue;
    const first = segs[0].payload.toString('latin1', 0, 16);
    if (!/^(POST|GET|DELETE|PUT|PATCH|OPTIONS|HEAD) |^HTTP\/1\./.test(first)) continue;
    const ranges = [];
    let off = 0;
    for (const s of segs) { ranges.push({ start: off, ts: s.ts }); off += s.payload.length; }
    if (off > MAX_STREAM_BYTES) continue;
    out.push({ src: d.src, dst: d.dst, sport: d.sport, dport: d.dport, buf: Buffer.concat(segs.map((s) => s.payload)), ranges });
  }
  return out;
}

function tsAt(ranges, off) {
  let ts = ranges[0] ? ranges[0].ts : 0;
  for (const r of ranges) { if (r.start <= off) ts = r.ts; else break; }
  return ts;
}

function exchangesFromPackets(packets) {
  const warnings = [];
  const dirs = assembleDirs(packets);
  const msgsByDir = new Map();
  for (const d of dirs) {
    const msgs = parseHttpStream(d.buf).map((m) => Object.assign(m, { ts: tsAt(d.ranges, m.start) }));
    msgsByDir.set(d.src + ':' + d.sport + '>' + d.dst + ':' + d.dport, { d, msgs });
  }
  const exchanges = [];
  for (const [key, { d, msgs }] of msgsByDir) {
    const reqs = msgs.filter((m) => m.kind === 'req');
    if (!reqs.length) continue;
    const back = msgsByDir.get(d.dst + ':' + d.dport + '>' + d.src + ':' + d.sport);
    const ress = back ? back.msgs.filter((m) => m.kind === 'res' && m.status >= 200) : [];
    reqs.forEach((rq, i) => {
      const rs = ress[i] || null;
      exchanges.push({
        ts: rq.ts, endTs: rs ? rs.ts : null,
        flow: key,
        client: d.src, server: d.dst + ':' + d.dport,
        http: {
          method: rq.method, path: rq.path, status: rs ? rs.status : null, reason: rs ? rs.reason : '',
          reqHeaders: rq.headers, resHeaders: rs ? rs.headers : {}, sseOpen: !!(rs && !rs.complete),
        },
        reqBody: rq.body, resBody: rs ? rs.body : null,
      });
    });
  }
  exchanges.sort((a, b) => a.ts - b.ts);
  return { exchanges, warnings };
}


function safeJson(s) { try { return JSON.parse(s); } catch (e) { return null; } }

/**
 * HAR -> Exchange[]. `keep(entryParts)` may veto an entry (used to claim MCP vs REST).
 * Exchange = {ts, endTs, flow, client, server, http, reqBody, resBody}
 */
function harExchanges(har, keep) {
  const out = [];
  const entries = har && har.log && Array.isArray(har.log.entries) ? har.log.entries : [];
  for (const e of entries) {
    const rq = e.request || {}; const rs = e.response || {};
    const reqText = rq.postData && rq.postData.text;
    const resText = rs.content && rs.content.text;
    const hdr = (list) => { const o = {}; for (const h of list || []) o[String(h.name).toLowerCase()] = h.value; return o; };
    const reqH = hdr(rq.headers); const resH = hdr(rs.headers);
    if (!resH['content-type'] && rs.content && rs.content.mimeType) resH['content-type'] = rs.content.mimeType;
    const resBody = rs.content && rs.content.encoding === 'base64' && resText
      ? Buffer.from(resText, 'base64') : Buffer.from(resText || '', 'utf8');
    const reqBody = Buffer.from(reqText || '', 'utf8');
    if (keep && !keep({ reqText: reqText || '', resText: resText || '', reqH, resH, rq, rs })) continue;
    const ts = Date.parse(e.startedDateTime) / 1000;
    let urlPath = rq.url || ''; let server = '';
    try { const u = new URL(rq.url); urlPath = u.pathname + (u.search || ''); server = u.host; } catch (err) { /* keep raw */ }
    out.push({
      ts: Number.isFinite(ts) ? ts : out.length,
      endTs: Number.isFinite(ts) && Number.isFinite(e.time) && e.time >= 0 ? ts + e.time / 1000 : null,
      flow: 'har', client: reqH['x-forwarded-for'] || 'har-client', server,
      http: { method: rq.method, url: rq.url || '', path: urlPath, status: rs.status || null, reason: rs.statusText || '',
        reqHeaders: reqH, resHeaders: resH, sseOpen: false },
      reqBody, resBody,
    });
  }
  return out;
}

module.exports = {
  SECRET_KEY, redactValue, redactHeaders, parseHttpStream, parseSse, assembleDirs, tsAt,
  exchangesFromPackets, safeJson, harExchanges,
};
