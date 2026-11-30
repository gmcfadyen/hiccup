#!/usr/bin/env node
'use strict';
// Generates a synthetic pcap: a customer-engagement platform's integration worker (Insider One style)
// syncing contacts/events with an internal CRM REST API (plaintext hop behind a TLS terminator).
// All hosts, ids and data are fictional. Usage: node gen-insider-crm.js <out.pcap>

const fs = require('fs');

const CLIENT = { ip: '10.20.4.17', mac: [0x02, 0x42, 0x0a, 0x14, 0x04, 0x11] };   // insider-sync worker
const SERVER = { ip: '10.30.8.40', mac: [0x02, 0x42, 0x0a, 0x1e, 0x08, 0x28], port: 8080 }; // crm-api (behind gateway)
const T0 = 1764000000;                     // fixed epoch -> deterministic file
const frames = [];
let sport = 41200;

function csum(buf) {
  let s = 0;
  for (let i = 0; i < buf.length; i += 2) s += (buf[i] << 8) + (i + 1 < buf.length ? buf[i + 1] : 0);
  while (s >> 16) s = (s & 0xffff) + (s >> 16);
  return (~s) & 0xffff;
}
const ipb = (s) => Buffer.from(s.split('.').map(Number));

function frame(ts, from, to, sp, dp, seq, ack, flags, payload) {
  payload = payload || Buffer.alloc(0);
  const tcp = Buffer.alloc(20 + payload.length);
  tcp.writeUInt16BE(sp, 0); tcp.writeUInt16BE(dp, 2); tcp.writeUInt32BE(seq >>> 0, 4); tcp.writeUInt32BE(ack >>> 0, 8);
  tcp[12] = 0x50; tcp[13] = flags; tcp.writeUInt16BE(64240, 14); payload.copy(tcp, 20);
  const ip = Buffer.alloc(20);
  ip[0] = 0x45; ip.writeUInt16BE(20 + tcp.length, 2); ip.writeUInt16BE(frames.length & 0xffff, 4); ip[6] = 0x40; ip[8] = 64; ip[9] = 6;
  ipb(from.ip).copy(ip, 12); ipb(to.ip).copy(ip, 16);
  ip.writeUInt16BE(csum(ip), 10);
  const pseudo = Buffer.concat([ipb(from.ip), ipb(to.ip), Buffer.from([0, 6, (tcp.length >> 8) & 255, tcp.length & 255])]);
  tcp.writeUInt16BE(csum(Buffer.concat([pseudo, tcp])), 16);
  const eth = Buffer.concat([Buffer.from(to.mac), Buffer.from(from.mac), Buffer.from([0x08, 0x00])]);
  frames.push({ ts, data: Buffer.concat([eth, ip, tcp]) });
}

/** One TCP connection; exchanges = [{at, reqText, delayMs, resText}] (offsets in seconds from T0). */
function connection(startAt, exchanges, opts) {
  opts = opts || {};
  const cp = sport++; const sp = SERVER.port;
  let cs = 1000 + cp; let ss = 7000 + cp;
  const rtt = 0.0006;
  let t = T0 + startAt;
  frame(t, CLIENT, SERVER, cp, sp, cs, 0, 0x02); cs += 1; t += rtt;
  frame(t, SERVER, CLIENT, sp, cp, ss, cs, 0x12); ss += 1; t += rtt;
  frame(t, CLIENT, SERVER, cp, sp, cs, ss, 0x10);
  for (const ex of exchanges) {
    t = T0 + ex.at;
    const rq = Buffer.from(ex.req, 'utf8');
    for (let o = 0; o < rq.length; o += 1400) {           // segment like a real stack
      const chunk = rq.slice(o, o + 1400);
      frame(t, CLIENT, SERVER, cp, sp, cs, ss, 0x18, chunk); cs += chunk.length; t += 0.00005;
    }
    if (ex.res === null) continue;                         // never answered
    t = T0 + ex.at + ex.ms / 1000;
    frame(t - 0.0004, SERVER, CLIENT, sp, cp, ss, cs, 0x10);
    const rs = Buffer.from(ex.res, 'utf8');
    for (let o = 0; o < rs.length; o += 1400) {
      const chunk = rs.slice(o, o + 1400);
      frame(t, SERVER, CLIENT, sp, cp, ss, cs, 0x18, chunk); ss += chunk.length; t += 0.00005;
    }
    frame(t + 0.0002, CLIENT, SERVER, cp, sp, cs, ss, 0x10);
  }
  if (!opts.keepOpen) {
    const last = T0 + exchanges[exchanges.length - 1].at + (exchanges[exchanges.length - 1].ms || 0) / 1000 + 0.05;
    frame(last, CLIENT, SERVER, cp, sp, cs, ss, 0x11); cs += 1;
    frame(last + rtt, SERVER, CLIENT, sp, cp, ss, cs, 0x11); ss += 1;
    frame(last + 2 * rtt, CLIENT, SERVER, cp, sp, cs, ss, 0x10);
  }
}

// ----------------------------------------------------------------- HTTP helpers
const HOST = 'crm-api.corp.example';
const UA = 'insider-sync-worker/3.8.1 (+integration; node-fetch)';
function req(method, path, o) {
  o = o || {};
  const body = o.body === undefined ? '' : (typeof o.body === 'string' ? o.body : JSON.stringify(o.body));
  const h = ['Host: ' + HOST, 'User-Agent: ' + UA, 'Accept: application/json'];
  if (o.token) h.push('Authorization: Bearer ' + o.token);
  if (o.idem) h.push('Idempotency-Key: ' + o.idem);
  if (o.extra) h.push(...o.extra);
  if (body) h.push('Content-Type: ' + (o.ct || 'application/json'), 'Content-Length: ' + Buffer.byteLength(body));
  return method + ' ' + path + ' HTTP/1.1\r\n' + h.join('\r\n') + '\r\n\r\n' + body;
}
function res(status, reason, body, extra, ct) {
  const b = body === undefined ? '' : (typeof body === 'string' ? body : JSON.stringify(body));
  const h = ['Content-Type: ' + (ct || 'application/json; charset=utf-8'), 'Content-Length: ' + Buffer.byteLength(b), 'X-Request-Id: req-' + Math.random().toString(16).slice(2, 10), ...(extra || [])];
  return 'HTTP/1.1 ' + status + ' ' + reason + '\r\n' + h.join('\r\n') + '\r\n\r\n' + b;
}
// deterministic "random" request ids
let seed = 7; Math.random = () => { seed = (seed * 16807) % 2147483647; return seed / 2147483647; };

const TOK1 = 'eyJhbGciOiJSUzI1NiJ9.crm-access-1.sig-aaaa';
const TOK2 = 'eyJhbGciOiJSUzI1NiJ9.crm-access-2.sig-bbbb';
const contact = (id, first, last, email, seg) => ({ id, first_name: first, last_name: last, email, phone: '+4670' + id.slice(-3) + '1234', lifecycle_stage: 'customer',
  attributes: { insider_segment: seg, loyalty_tier: 'gold', last_purchase_at: '2025-11-2' + (id.length % 9) + 'T09:12:00Z' }, updated_at: '2025-11-24T08:0' + (id.length % 9) + ':11Z' });

// ------------------------------------------------------------ 1. OAuth (client credentials)
connection(0.00, [{
  at: 0.05, ms: 142,
  req: req('POST', '/oauth2/token', { ct: 'application/x-www-form-urlencoded', body: 'grant_type=client_credentials&client_id=insider-sync&client_secret=s3cr3t-DO-NOT-LOG&scope=contacts.read+contacts.write+events.write' }),
  res: res(200, 'OK', { access_token: TOK1, token_type: 'Bearer', expires_in: 40, scope: 'contacts.read contacts.write events.write' }, ['Cache-Control: no-store']),
}]);

// ------------------------------------------------------------ 2. Contact sync, paged, keep-alive connection
const page1 = { data: [contact('c_1001', 'Maja', 'Lindqvist', 'maja.lindqvist@mail.example', 'vip-nordics'), contact('c_1002', 'Omar', 'Haddad', 'omar.haddad@mail.example', 'cart-abandoners')], total: 214, next_cursor: 'cur_Zm9vMg' };
const page2 = { data: [contact('c_1003', 'Elin', 'Berg', 'elin.berg@mail.example', 'new-subscribers'), contact('c_1004', 'Jonas', 'Ek', 'jonas.ek@mail.example', 'vip-nordics')], total: 214, next_cursor: 'cur_Zm9vMw' };
connection(0.40, [
  { at: 0.45, ms: 188, req: req('GET', '/api/v2/contacts?updated_since=2025-11-24T00:00:00Z&page_size=2', { token: TOK1 }), res: res(200, 'OK', page1, ['X-RateLimit-Limit: 100', 'X-RateLimit-Remaining: 61']) },
  { at: 0.80, ms: 171, req: req('GET', '/api/v2/contacts?updated_since=2025-11-24T00:00:00Z&page_size=2&cursor=cur_Zm9vMg', { token: TOK1 }), res: res(200, 'OK', page2, ['X-RateLimit-Limit: 100', 'X-RateLimit-Remaining: 60']) },
  { at: 1.20, ms: 96, req: req('GET', '/api/v2/contacts/c_1001', { token: TOK1 }), res: res(200, 'OK', contact('c_1001', 'Maja', 'Lindqvist', 'maja.lindqvist@mail.example', 'vip-nordics'), ['X-RateLimit-Remaining: 59']) },
], { keepOpen: false });

// ------------------------------------------------------------ 3. Behavioural events pushed to the CRM (batch)
connection(2.00, [{
  at: 2.05, ms: 233,
  req: req('POST', '/api/v2/events/batch', { token: TOK1, idem: 'ins-batch-20251124-0001', body: { source: 'insider', events: [
    { contact_id: 'c_1001', type: 'purchase', occurred_at: '2025-11-24T08:41:10Z', properties: { order_id: 'SO-88213', total: 1249.0, currency: 'SEK', items: 3 } },
    { contact_id: 'c_1002', type: 'cart_abandoned', occurred_at: '2025-11-24T08:44:52Z', properties: { cart_value: 799.5, currency: 'SEK', items: 2 } },
    { contact_id: 'c_1004', type: 'push_opened', occurred_at: '2025-11-24T08:46:03Z', properties: { campaign: 'BF-NORDICS-01' } } ] } }),
  res: res(202, 'Accepted', { accepted: 3, rejected: 0, batch_id: 'bat_5521' }, ['Location: /api/v2/events/batches/bat_5521']),
}]);

// ------------------------------------------------------------ 4. Write back Insider segments / attributes
connection(3.00, [
  { at: 3.05, ms: 154, req: req('PATCH', '/api/v2/contacts/c_1002', { token: TOK1, body: { attributes: { insider_segment: 'cart-abandoners', predicted_churn_score: 0.72 } } }), res: res(200, 'OK', contact('c_1002', 'Omar', 'Haddad', 'omar.haddad@mail.example', 'cart-abandoners')) },
  { at: 3.40, ms: 87, req: req('PATCH', '/api/v2/contacts/c_1003', { token: TOK1, body: { attributes: { predicted_churn_score: 'high', consent_marketing: 'yes' }, email: 'not-an-email' } }),
    res: res(422, 'Unprocessable Entity', { type: 'https://crm-api.corp.example/problems/validation', title: 'Validation failed', status: 422, errors: [{ field: 'email', message: 'must be a valid email address' }, { field: 'attributes.predicted_churn_score', message: 'must be a number between 0 and 1' }] }, [], 'application/problem+json') },
  { at: 3.80, ms: 64, req: req('GET', '/api/v2/contacts/c_9999', { token: TOK1 }), res: res(404, 'Not Found', { title: 'Not Found', detail: 'contact c_9999 does not exist (merged into c_1004?)', status: 404 }) },
]);

// ------------------------------------------------------------ 5. Token expires -> 401, refresh, retry succeeds
connection(45.00, [
  { at: 45.02, ms: 52, req: req('GET', '/api/v2/contacts/c_1004', { token: TOK1 }),
    res: res(401, 'Unauthorized', { error: 'invalid_token', error_description: 'The access token expired' }, ['WWW-Authenticate: Bearer realm="crm", error="invalid_token", error_description="The access token expired"']) },
  { at: 45.10, ms: 131, req: req('POST', '/oauth2/token', { ct: 'application/x-www-form-urlencoded', body: 'grant_type=client_credentials&client_id=insider-sync&client_secret=s3cr3t-DO-NOT-LOG&scope=contacts.read+contacts.write+events.write' }),
    res: res(200, 'OK', { access_token: TOK2, token_type: 'Bearer', expires_in: 3600 }, ['Cache-Control: no-store']) },
  { at: 45.30, ms: 91, req: req('GET', '/api/v2/contacts/c_1004', { token: TOK2 }), res: res(200, 'OK', contact('c_1004', 'Jonas', 'Ek', 'jonas.ek@mail.example', 'vip-nordics'), ['X-RateLimit-Remaining: 58']) },
]);

// ------------------------------------------------------------ 6. Bulk write hits the rate limit
const bulk = [];
for (let i = 0; i < 3; i++) {
  bulk.push({ at: 60.00 + i * 0.12, ms: 70, req: req('PATCH', '/api/v2/contacts/c_10' + (10 + i), { token: TOK2, body: { attributes: { insider_segment: 'black-friday-2025' } } }), res: res(200, 'OK', { id: 'c_10' + (10 + i), ok: true }, ['X-RateLimit-Limit: 100', 'X-RateLimit-Remaining: ' + (6 - i * 3)]) });
}
bulk.push({ at: 60.40, ms: 20, req: req('PATCH', '/api/v2/contacts/c_1013', { token: TOK2, body: { attributes: { insider_segment: 'black-friday-2025' } } }),
  res: res(429, 'Too Many Requests', { error: 'rate_limited', message: 'Rate limit exceeded: 100 requests/min per client' }, ['Retry-After: 12', 'X-RateLimit-Limit: 100', 'X-RateLimit-Remaining: 0']) });
bulk.push({ at: 72.50, ms: 84, req: req('PATCH', '/api/v2/contacts/c_1013', { token: TOK2, body: { attributes: { insider_segment: 'black-friday-2025' } } }), res: res(200, 'OK', { id: 'c_1013', ok: true }, ['X-RateLimit-Remaining: 97']) });
connection(59.90, bulk);

// ------------------------------------------------------------ 7. Create opportunity: 503, naive retry w/o Idempotency-Key, slow lookup
const opp = { contact_id: 'c_1001', name: 'Upsell - loyalty gold -> platinum', amount: 15000, currency: 'SEK', stage: 'qualification', source: 'insider-predictive' };
connection(90.00, [
  { at: 90.05, ms: 2900, req: req('POST', '/api/v2/opportunities', { token: TOK2, body: opp }), res: res(503, 'Service Unavailable', { error: 'upstream_unavailable', message: 'pricing-service did not respond' }, ['Retry-After: 1']) },
  { at: 93.20, ms: 310, req: req('POST', '/api/v2/opportunities', { token: TOK2, body: opp }), res: res(201, 'Created', { id: 'opp_7731', contact_id: 'c_1001', stage: 'qualification' }, ['Location: /api/v2/opportunities/opp_7731']) },
  { at: 94.00, ms: 4200, req: req('GET', '/api/v2/reports/segment-revenue?segment=vip-nordics&period=30d', { token: TOK2 }), res: res(200, 'OK', { segment: 'vip-nordics', period: '30d', revenue: 482310.5, currency: 'SEK', customers: 214 }) },
  { at: 99.00, ms: 0, req: req('GET', '/api/v2/contacts/c_1001/timeline', { token: TOK2 }), res: null },
]);

frames.sort((a, b) => a.ts - b.ts);
const hdr = Buffer.alloc(24);
hdr.writeUInt32LE(0xa1b2c3d4, 0); hdr.writeUInt16LE(2, 4); hdr.writeUInt16LE(4, 6); hdr.writeUInt32LE(65535, 16); hdr.writeUInt32LE(1, 20);
const parts = [hdr];
for (const f of frames) {
  const ph = Buffer.alloc(16);
  ph.writeUInt32LE(Math.floor(f.ts), 0); ph.writeUInt32LE(Math.round((f.ts % 1) * 1e6), 4);
  ph.writeUInt32LE(f.data.length, 8); ph.writeUInt32LE(f.data.length, 12);
  parts.push(ph, f.data);
}
fs.writeFileSync(process.argv[2] || 'insider-crm-rest.pcap', Buffer.concat(parts));
console.log('wrote ' + (process.argv[2] || 'insider-crm-rest.pcap') + ' — ' + frames.length + ' frames');
