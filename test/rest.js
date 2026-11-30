#!/usr/bin/env node
'use strict';
// test/rest.js — REST / HTTP-API trace reading (lib/resttrace.js), end to end through
// analyzeCapture(): plaintext-HTTP pcaps and HAR exports; and the chat toolset for a REST capture.
// Captures are built in memory (minimal raw-IP pcap writer). Zero dependencies.

const assert = require('assert');
const { analyzeCapture } = require('../lib/analyze');
const agent = require('../lib/agent');

let pass = 0; let fail = 0;
function t(name, fn) {
  try { fn(); pass++; console.log('PASS ' + name); } catch (e) {
    fail++; console.log('FAIL ' + name + '\n     ' + String(e && e.message).split('\n')[0]);
  }
}

function tcpFrame(src, dst, sport, dport, seq, payload) {
  const b = Buffer.alloc(40 + payload.length);
  b[0] = 0x45; b.writeUInt16BE(b.length, 2); b[8] = 64; b[9] = 6;
  src.split('.').forEach((x, i) => { b[12 + i] = +x; }); dst.split('.').forEach((x, i) => { b[16 + i] = +x; });
  b.writeUInt16BE(sport, 20); b.writeUInt16BE(dport, 22); b.writeUInt32BE(seq >>> 0, 24);
  b[32] = 0x50; b[33] = 0x18; b.writeUInt16BE(65535, 34); payload.copy(b, 40);
  return b;
}
function pcap(frames) {
  const hdr = Buffer.alloc(24);
  hdr.writeUInt32LE(0xa1b2c3d4, 0); hdr.writeUInt16LE(2, 4); hdr.writeUInt16LE(4, 6); hdr.writeUInt32LE(65535, 16); hdr.writeUInt32LE(101, 20);
  const parts = [hdr];
  for (const f of frames) {
    const ph = Buffer.alloc(16);
    ph.writeUInt32LE(1750000000 + Math.floor(f.ts), 0); ph.writeUInt32LE(Math.round((f.ts % 1) * 1e6), 4);
    ph.writeUInt32LE(f.data.length, 8); ph.writeUInt32LE(f.data.length, 12);
    parts.push(ph, f.data);
  }
  return Buffer.concat(parts);
}
function conversation(msgs, server) {
  const C = '172.20.1.5'; const S = server || '203.0.113.20'; let cs = 1; let ss = 1;
  const frames = [];
  for (const m of msgs) {
    const d = Buffer.from(m.text, 'utf8');
    if (m.dir === 'c') { frames.push({ ts: m.ts, data: tcpFrame(C, S, 40000, 80, cs, d) }); cs += d.length; }
    else { frames.push({ ts: m.ts, data: tcpFrame(S, C, 80, 40000, ss, d) }); ss += d.length; }
  }
  return pcap(frames);
}
const req = (line, body, extra) => line + ' HTTP/1.1\r\nHost: api.example.com\r\n' + (extra || '')
  + (body ? 'Content-Type: application/json\r\nContent-Length: ' + Buffer.byteLength(body) + '\r\n' : '') + '\r\n' + (body || '');
const res = (status, body, extra, ct) => 'HTTP/1.1 ' + status + ' X\r\nContent-Type: ' + (ct || 'application/json') + '\r\n' + (extra || '')
  + 'Content-Length: ' + Buffer.byteLength(body) + '\r\n\r\n' + body;

const codes = (a) => [].concat(...a.aux.filter((x) => x.protocol === 'rest').map((x) => x.detail.issues.map((i) => i.code)));
const find = (a, re) => a.findings.find((f) => f.category === 'rest' && re.test(f.title));
const PRIV = '10.1.1.9';

t('healthy API session: explained, no problems, scenario is rest', () => {
  const a = analyzeCapture(conversation([
    { dir: 'c', ts: 1, text: req('GET /v1/orders/123?expand=items') },
    { dir: 's', ts: 1.05, text: res(200, JSON.stringify({ id: 123, status: 'shipped', total: 42.5, items: [{}, {}] })) },
    { dir: 'c', ts: 2, text: req('POST /v1/orders', JSON.stringify({ sku: 'A1', qty: 2 }), 'Idempotency-Key: k1\r\n') },
    { dir: 's', ts: 2.1, text: res(201, JSON.stringify({ id: 124 })) },
  ], PRIV));
  assert.strictEqual(a.stats.restExchanges, 2);
  assert.deepStrictEqual(codes(a), []);
  assert.strictEqual(a.scenario.primary, 'rest');
  assert.ok(a.indicators.some((i) => i.key === 'rest' && i.state === 'on'));
  assert.ok(a.aux[0].detail.explain.join(' ').includes('GET /v1/orders/123'), a.aux[0].detail.explain.join(' '));
  assert.ok(/status="shipped"/.test(a.aux[0].detail.explain.join(' ')));
  assert.ok(find(a, /REST traffic observed/));
  assert.strictEqual(a.aux[0].detail.endpoint, 'GET /v1/orders/{id}');
});

t('401, 403, 404, 405, 415, 422 and 500 each get their own finding, with the server message', () => {
  const a = analyzeCapture(conversation([
    { dir: 'c', ts: 1, text: req('GET /a') }, { dir: 's', ts: 1.01, text: res(401, '{"error":"unauthorized"}', 'WWW-Authenticate: Bearer error="invalid_token"\r\n') },
    { dir: 'c', ts: 2, text: req('GET /b') }, { dir: 's', ts: 2.01, text: res(403, '{"message":"scope orders:read required"}') },
    { dir: 'c', ts: 3, text: req('GET /c') }, { dir: 's', ts: 3.01, text: res(404, '{"title":"Not Found","detail":"no such order"}') },
    { dir: 'c', ts: 4, text: req('DELETE /d') }, { dir: 's', ts: 4.01, text: res(405, '{}', 'Allow: GET, POST\r\n') },
    { dir: 'c', ts: 5, text: req('POST /e', 'x=1') }, { dir: 's', ts: 5.01, text: res(415, '{}') },
    { dir: 'c', ts: 6, text: req('POST /f', '{"qty":"two"}') }, { dir: 's', ts: 6.01, text: res(422, JSON.stringify({ errors: [{ field: 'qty', message: 'must be a number' }] })) },
    { dir: 'c', ts: 7, text: req('GET /g') }, { dir: 's', ts: 7.01, text: res(500, '{"error":{"message":"NullPointerException"}}') },
  ], PRIV));
  const c = codes(a);
  for (const w of ['rest-401', 'rest-403', 'rest-404', 'rest-405', 'rest-415', 'rest-4xx-validation', 'rest-5xx']) assert.ok(c.includes(w), 'missing ' + w + ' in ' + c.join());
  assert.ok(/qty: must be a number/.test(find(a, /rejected the data/).detail));
  assert.ok(/scope orders:read required/.test(find(a, /not permitted/).detail));
  assert.ok(/NullPointerException/.test(find(a, /Server or gateway error/).detail));
  assert.ok(/GET, POST/.test(find(a, /Method not allowed/).detail));
  assert.ok(a.advice.some((x) => /authentication required/.test(x.title)), 'advice rendered');
});

t('redirected POST, HTML instead of JSON, slow call, unanswered call', () => {
  const a = analyzeCapture(conversation([
    { dir: 'c', ts: 1, text: req('POST /old', '{"a":1}') }, { dir: 's', ts: 1.01, text: res(301, '', 'Location: https://api.example.com/new\r\n') },
    { dir: 'c', ts: 2, text: req('GET /me', null, 'Accept: application/json\r\n') }, { dir: 's', ts: 2.02, text: res(200, '<html><title>Sign in</title></html>', '', 'text/html') },
    { dir: 'c', ts: 3, text: req('GET /slow') }, { dir: 's', ts: 9, text: res(200, '{}') },
    { dir: 'c', ts: 10, text: req('GET /hang') },
  ], PRIV));
  const c = codes(a);
  for (const w of ['rest-redirect-method', 'rest-html-for-api', 'rest-slow', 'rest-no-response']) assert.ok(c.includes(w), 'missing ' + w + ' in ' + c.join());
});

t('an unsafe POST retried after a 503 without an Idempotency-Key is flagged; with one it is not', () => {
  const body = JSON.stringify({ amount: 10 });
  const bad = analyzeCapture(conversation([
    { dir: 'c', ts: 1, text: req('POST /pay', body) }, { dir: 's', ts: 1.1, text: res(503, '{}') },
    { dir: 'c', ts: 2, text: req('POST /pay', body) }, { dir: 's', ts: 2.1, text: res(200, '{}') },
  ], PRIV));
  assert.ok(codes(bad).includes('rest-retry-unsafe'), codes(bad).join());
  const ok = analyzeCapture(conversation([
    { dir: 'c', ts: 1, text: req('POST /pay', body, 'Idempotency-Key: abc\r\n') }, { dir: 's', ts: 1.1, text: res(503, '{}') },
    { dir: 'c', ts: 2, text: req('POST /pay', body, 'Idempotency-Key: abc\r\n') }, { dir: 's', ts: 2.1, text: res(200, '{}') },
  ], PRIV));
  assert.ok(!codes(ok).includes('rest-retry-unsafe'));
});

t('rate-limit, deprecation and a mostly-failing endpoint are surfaced', () => {
  const m = [];
  for (let i = 0; i < 4; i++) {
    m.push({ dir: 'c', ts: 1 + i, text: req('GET /v1/items/' + (100 + i)) });
    m.push({ dir: 's', ts: 1.1 + i, text: res(i === 3 ? 200 : 404, '{}', i === 3 ? 'Deprecation: true\r\nSunset: Wed, 01 Jan 2031 00:00:00 GMT\r\nX-RateLimit-Limit: 100\r\nX-RateLimit-Remaining: 3\r\n' : '') });
  }
  const a = analyzeCapture(conversation(m, PRIV));
  const c = codes(a);
  assert.ok(c.includes('rest-deprecated') && c.includes('rest-rate-limit-low'), c.join());
  assert.ok(find(a, /Endpoint mostly failing: GET \/v1\/items\/\{id\}/), a.findings.map((f) => f.title).join(' | '));
});

t('credentials: redacted everywhere; cleartext to a public host is flagged, to a private one is not', () => {
  const m = (srv) => analyzeCapture(conversation([
    { dir: 'c', ts: 1, text: req('POST /login', JSON.stringify({ user: 'bob', password: 'hunter2-SECRET' }), 'Authorization: Bearer abc.def.SECRETTOKEN\r\n') },
    { dir: 's', ts: 1.1, text: res(200, JSON.stringify({ access_token: 'tok-SECRET-999', ok: true })) },
  ], srv));
  const pub = m('203.0.113.20');
  const dump = JSON.stringify(pub);
  assert.ok(!/SECRETTOKEN|hunter2-SECRET|tok-SECRET-999/.test(dump), 'secret leaked');
  assert.ok(codes(pub).includes('rest-cleartext-credentials'));
  assert.ok(!codes(m(PRIV)).includes('rest-cleartext-credentials'));
});

t('form-encoded bodies and URL query secrets are redacted too', () => {
  const a = analyzeCapture(conversation([
    { dir: 'c', ts: 1, text: req('POST /oauth2/token', 'grant_type=client_credentials&client_id=app&client_secret=FORM-SECRET-1', 'Accept: application/json\r\n').replace('application/json\r\nContent-Length', 'application/x-www-form-urlencoded\r\nContent-Length') },
    { dir: 's', ts: 1.1, text: res(200, JSON.stringify({ access_token: 'RESP-TOKEN-2' })) },
    { dir: 'c', ts: 2, text: req('GET /v1/me?access_token=QUERY-TOKEN-3&x=1') },
    { dir: 's', ts: 2.1, text: res(200, '{}') },
  ], PRIV));
  assert.ok(!/FORM-SECRET-1|RESP-TOKEN-2|QUERY-TOKEN-3/.test(JSON.stringify(a)), 'secret leaked');
  assert.ok(/client_secret=REDACTED/.test(JSON.stringify(a)));
});

t('MCP traffic is left to the MCP analyser (no REST rows for it)', () => {
  const body = JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' });
  const a = analyzeCapture(conversation([
    { dir: 'c', ts: 1, text: req('POST /mcp', body) },
    { dir: 's', ts: 1.1, text: res(200, JSON.stringify({ jsonrpc: '2.0', id: 1, result: { tools: [] } })) },
  ], PRIV));
  assert.strictEqual(a.stats.restExchanges, 0);
  assert.ok(a.stats.mcpExchanges > 0);
});

t('pages, images and scripts in a pcap are not API exchanges', () => {
  assert.throws(() => analyzeCapture(conversation([
    { dir: 'c', ts: 1, text: req('GET /index.html') }, { dir: 's', ts: 1.1, text: res(200, '<html></html>', '', 'text/html') },
    { dir: 'c', ts: 2, text: req('GET /logo.png') }, { dir: 's', ts: 2.1, text: res(200, 'x', '', 'image/png') },
  ], PRIV)), /no SIP, H\.323, MCP/);
});

t('HAR export: status, timing and URL scheme are read; browser noise is dropped', () => {
  const entry = (url, method, status, ct, body, reqBody, time, hdrs) => ({
    startedDateTime: '2026-01-01T10:00:00.000Z', time: time || 50,
    request: { method, url, headers: hdrs || [], postData: reqBody ? { text: reqBody, mimeType: 'application/json' } : undefined },
    response: { status, statusText: 'X', headers: [{ name: 'Content-Type', value: ct }], content: { mimeType: ct, text: body } },
  });
  const har = { log: { version: '1.2', entries: [
    entry('https://api.example.com/v1/users/7', 'GET', 200, 'application/json', '{"id":7,"name":"Ada"}', null, 80, [{ name: 'Authorization', value: 'Bearer SECRETTOKEN' }]),
    entry('https://api.example.com/v1/users', 'POST', 422, 'application/problem+json', '{"title":"Invalid","detail":"email is required"}', '{"name":"x"}', 120),
    entry('https://site.example.com/app.js', 'GET', 200, 'application/javascript', 'var a=1', null),
    entry('https://site.example.com/logo.png', 'GET', 200, 'image/png', '', null),
    entry('http://api.example.com/v1/ping', 'GET', 200, 'application/json', '{}', null, 10, [{ name: 'X-Api-Key', value: 'k-SECRET' }]),
  ] } };
  const a = analyzeCapture(Buffer.from(JSON.stringify(har)));
  assert.strictEqual(a.stats.format, 'rest-har');
  assert.strictEqual(a.stats.restExchanges, 3);
  assert.ok(codes(a).includes('rest-4xx-validation') && /email is required/.test(find(a, /rejected the data/).detail));
  assert.ok(codes(a).includes('rest-cleartext-credentials'), codes(a).join());
  assert.ok(!/SECRETTOKEN|k-SECRET/.test(JSON.stringify(a)));
  assert.strictEqual(a.aux[0].detail.latencyMs, 80);
  assert.ok(a.stats.warnings.some((w) => /2 of 5 entries skipped/.test(w)), a.stats.warnings.join(';'));
});

t('chat: a REST capture gets the REST persona and REST tools, not SIP or MCP ones', () => {
  const a = analyzeCapture(conversation([
    { dir: 'c', ts: 1, text: req('GET /a') }, { dir: 's', ts: 1.01, text: res(404, '{"detail":"nope"}') },
    { dir: 'c', ts: 2, text: req('GET /b') }, { dir: 's', ts: 2.01, text: res(200, '{}') },
  ], PRIV));
  assert.strictEqual(agent.captureKind(a), 'rest');
  const tools = agent._buildTools(a, null);
  const names = tools.map((x) => x.def.function.name);
  assert.ok(names.includes('list_rest_exchanges') && names.includes('get_rest_exchange'), names.join());
  assert.ok(!names.includes('list_mcp_exchanges') && !names.includes('search_messages'), names.join());
  const list = tools.find((x) => x.def.function.name === 'list_rest_exchanges').run({ status: '4xx' });
  assert.strictEqual(list.matched, 1);
  const one = tools.find((x) => x.def.function.name === 'get_rest_exchange').run({ id: list.exchanges[0].id });
  assert.ok(one.issues.some((i) => i.code === 'rest-404') && one.issues[0].citations.length);
  assert.ok(/REST|HTTP APIs/.test(agent._buildAgentSystem(a)));
  assert.ok(!/SIP\/SBC\/H\.323 engineer/.test(agent._buildAgentSystem(a)));
});

console.log('\nREST: ' + pass + '/' + (pass + fail) + ' passed');
process.exit(fail ? 1 : 0);
