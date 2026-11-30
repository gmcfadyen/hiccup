'use strict';

/**
 * lib/resttrace.js — read and diagnose REST / HTTP-API traffic between two machines.
 *
 * The same idea as lib/mcptrace.js, for ordinary APIs: decode each request/response,
 * pair them, apply deterministic rules (status, auth, content negotiation, redirects,
 * retries, latency, error bodies, deprecation, clear-text credentials), explain each
 * exchange in plain English, and say what to change. No LLM.
 *
 * Inputs (all end in the same Exchange[] model as MCP):
 *   1. pcap/pcapng with PLAINTEXT HTTP/1.x between the two hosts (lib/httpx.js)
 *   2. HAR export (browser devtools, Postman, Charles, Fiddler, mitmproxy)
 * Traffic that carries JSON-RPC 2.0 or an Mcp-Session-Id belongs to lib/mcptrace.js and
 * is skipped here. TLS is not decrypted (docs/DECRYPTION.md); HTTP/2 is not decoded.
 *
 * Exports:
 *   extractRest(packets, ctx) -> { aux: [AuxMessage 'rest'], findings: [Finding] }
 *   sniffRestText(buffer) -> boolean       parseRestText(text) -> { format, warnings, packets:[], restExchanges }
 *
 * aux rows use the SAME detail shape as MCP exchanges ({kind:'exchange', http, rpc:[messages],
 * issues, explain, latencyMs}) so the Contents pane and chat tools read both.
 *
 * Never throws; every cap explicit. Zero runtime dependencies. CommonJS.
 */

const httpx = require('./httpx');
const { redactValue, redactHeaders, safeJson } = httpx;

const MAX_EXCHANGES = 3000;
const MAX_RAW = 4000;
const SLOW_MS = 3000;
const VERY_SLOW_MS = 15000;
const RETRY_WINDOW_S = 60;

const RFC = (n, section, title) => ({ source: 'RFC ' + n, section: section || null, title,
  url: 'https://www.rfc-editor.org/rfc/rfc' + n + (section ? '#section-' + section : '') });
const CITES = {
  status: RFC(9110, '15', 'HTTP Semantics: Status Codes'),
  auth: RFC(9110, '11', 'HTTP Semantics: Authentication'),
  bearer: RFC(6750, null, 'OAuth 2.0 Bearer Token Usage'),
  conneg: RFC(9110, '12', 'HTTP Semantics: Content Negotiation'),
  redirect: RFC(9110, '15.4', 'Redirection 3xx'),
  methods: RFC(9110, '9', 'HTTP Semantics: Methods (safe, idempotent)'),
  problem: RFC(9457, null, 'Problem Details for HTTP APIs'),
  rate: RFC(6585, '4', '429 Too Many Requests'),
  deprecation: RFC(9745, null, 'The Deprecation HTTP Response Header Field'),
  sunset: RFC(8594, null, 'The Sunset HTTP Header Field'),
  retry: RFC(9110, '10.2.3', 'Retry-After'),
  cors: { source: 'Fetch Standard', section: 'CORS protocol', title: 'CORS preflight', url: 'https://fetch.spec.whatwg.org/#http-cors-protocol' },
};

// ------------------------------------------------------------------ issue table
// All REST diagnostic knowledge. Each issue: severity, title, why, fixes[{summary,steps}], cites.
const ISSUES = {
  'rest-401': { severity: 'crit', title: 'API rejected the request: authentication required (401)',
    why: 'The server has no valid credential for this call, so nothing behind it ran.',
    fixes: [{ summary: 'Send a valid credential on every call.', steps: [
      'Add the header the API expects (usually `Authorization: Bearer <token>` or an API-key header) — including on the first request.',
      'If the response says `invalid_token` / `expired`, refresh or re-issue the token and retry once; do not loop.',
      'Check a proxy or API gateway is not stripping the Authorization header.'] }], cites: [CITES.auth, CITES.bearer] },
  'rest-403': { severity: 'crit', title: 'API refused the call: not permitted (403)',
    why: 'The credential was understood but lacks permission (scope, role, tenant, IP allow-list, or a WAF rule).',
    fixes: [{ summary: 'Grant or request the right permission.', steps: [
      'Compare the token\'s scopes/role with what this endpoint requires.',
      'If the body names an IP, origin or WAF rule, fix that allow-list rather than the token.'] }], cites: [CITES.status, CITES.auth] },
  'rest-404': { severity: 'warn', title: 'Resource or route not found (404)',
    why: 'Either the path is wrong (typo, missing version prefix, trailing slash, gateway rewrite) or the specific record does not exist.',
    fixes: [{ summary: 'Tell apart "wrong URL" from "no such record".', steps: [
      'If other ids on the same route return 200, the record is missing or already deleted; if every id 404s, the route/base path is wrong.',
      'Check the API version prefix (`/v1/`) and any gateway path rewrite.'] }], cites: [CITES.status] },
  'rest-405': { severity: 'crit', title: 'Method not allowed on this endpoint (405)',
    why: 'The route exists but not for this HTTP method, so the call did nothing.',
    fixes: [{ summary: 'Use a method the endpoint allows.', steps: [
      'The `Allow` response header lists the supported methods.',
      'A 405 right after a redirect often means a POST was turned into a GET — use the final URL.'] }], cites: [CITES.methods, CITES.status] },
  'rest-406': { severity: 'warn', title: 'Server cannot produce the requested representation (406)',
    why: 'The Accept header asks for a media type the endpoint does not serve.',
    fixes: [{ summary: 'Request a supported type.', steps: ['Use `Accept: application/json` (or the type the API documents).'] }], cites: [CITES.conneg] },
  'rest-415': { severity: 'crit', title: 'Server rejected the request body type (415)',
    why: 'The Content-Type of the body is not one the endpoint accepts, so the body was never read.',
    fixes: [{ summary: 'Send the documented Content-Type.', steps: [
      'JSON APIs need `Content-Type: application/json`; HTTP libraries sometimes default to form encoding or text/plain.'] }], cites: [CITES.conneg] },
  'rest-409': { severity: 'warn', title: 'Request conflicts with the current state (409)',
    why: 'The resource is in a state that does not allow this change (duplicate create, stale version, already processed).',
    fixes: [{ summary: 'Re-read the resource, then decide.', steps: [
      'GET the current state; if it already reflects your change, treat as success (idempotent).',
      'For optimistic locking, resend with the fresh ETag / version.'] }], cites: [CITES.status] },
  'rest-4xx-validation': { severity: 'warn', title: 'API rejected the data sent (400/422 validation)',
    why: 'The request reached the handler but the payload failed validation, so nothing was saved.',
    fixes: [{ summary: 'Fix the fields the error names.', steps: [
      'The error body below normally lists the offending field(s) and rule.',
      'Compare types and required fields with the API schema (OpenAPI) — string vs number, date format, missing required field.'] }], cites: [CITES.status, CITES.problem] },
  'rest-413': { severity: 'warn', title: 'Request body too large (413)',
    why: 'A server or gateway limit was exceeded before the request was processed.',
    fixes: [{ summary: 'Shrink or chunk the upload, or raise the limit.', steps: [
      'Check `client_max_body_size` (nginx) / gateway body limits; use multipart or paginated uploads.'] }], cites: [CITES.status] },
  'rest-429': { severity: 'warn', title: 'Client is being rate limited (429)',
    why: 'Calls above the allowed rate are rejected until the window resets.',
    fixes: [{ summary: 'Back off and honour Retry-After.', steps: [
      'Wait the `Retry-After` seconds, then retry with exponential backoff and jitter.',
      'Batch calls or cache reads; ask for a higher quota if the volume is legitimate.'] }], cites: [CITES.rate, CITES.retry] },
  'rest-5xx': { severity: 'crit', title: 'Server or gateway error (HTTP 5xx)',
    why: 'The request was valid enough to reach the service but it (or something in front of it) failed. The client cannot fix this by changing the request.',
    fixes: [{ summary: 'Find the failure on the server side.', steps: [
      '500: unhandled exception in the handler — find the stack trace for this timestamp and replay the exact request.',
      '502/503: upstream down, restarting, or failing health checks behind the proxy.',
      '504: upstream slower than the gateway timeout — raise it or make the call asynchronous (202 + status URL).'] }], cites: [CITES.status] },
  'rest-redirect-method': { severity: 'crit', title: 'Write request was redirected',
    why: 'Many clients turn a redirected POST/PUT into a GET (301/302) or drop the body, so the change is silently not made.',
    fixes: [{ summary: 'Call the final URL directly.', steps: [
      'Use https (not http) and the exact path/trailing slash the Location header gives; 307/308 preserve the method, 301/302 may not.'] }], cites: [CITES.redirect] },
  'rest-no-response': { severity: 'warn', title: 'Request never got a response',
    why: 'The client waits until its own timeout. The connection was cut, the server hung, or the capture ends first.',
    fixes: [{ summary: 'Find where the response was lost.', steps: [
      'If the server log has the request, the handler hung; if not, look at proxies, firewalls and idle timeouts on the path.',
      'Set explicit client timeouts, and retry only idempotent calls (or use an Idempotency-Key).'] }], cites: [CITES.methods] },
  'rest-slow': { severity: 'notice', title: 'Slow API response',
    why: 'Long waits stall the caller and trip timeouts upstream.',
    fixes: [{ summary: 'Profile the slow endpoint.', steps: [
      'Check database queries / downstream calls for this route; add pagination or caching.',
      'For long jobs return 202 Accepted with a status URL instead of holding the connection.'] }], cites: [CITES.status] },
  'rest-html-for-api': { severity: 'crit', title: 'HTML came back where the API should return data',
    why: 'An error page, login page or proxy splash answered instead of the API — usually a gateway, SSO redirect or CDN in the path, or the wrong host.',
    fixes: [{ summary: 'Find what is answering instead of the API.', steps: [
      'Read the HTML title: "Sign in", "Access denied" or a CDN error identify the component.',
      'Send `Accept: application/json` and check the base URL/host; allow the API path through the gateway.'] }], cites: [CITES.conneg] },
  'rest-bad-json': { severity: 'warn', title: 'Body claims to be JSON but is not valid JSON',
    why: 'The receiver cannot parse it — truncated output, a stray log line, a BOM, or double-encoding.',
    fixes: [{ summary: 'Fix the producer or find the truncation.', steps: [
      'Compare Content-Length with the bytes received; look for a proxy that cuts or rewrites bodies.'] }], cites: [CITES.conneg] },
  'rest-body-no-type': { severity: 'notice', title: 'Request body sent without a Content-Type',
    why: 'Servers must guess how to read the body; many reject it or parse it as the wrong type.',
    fixes: [{ summary: 'Always set Content-Type with a body.', steps: ['`Content-Type: application/json` for JSON.'] }], cites: [CITES.conneg] },
  'rest-retry-unsafe': { severity: 'warn', title: 'Non-idempotent request repeated without an Idempotency-Key',
    why: 'The same POST was sent again after a failure or timeout. If the first attempt actually succeeded, the action happened twice (double charge, duplicate record).',
    fixes: [{ summary: 'Make retries safe.', steps: [
      'Send a unique `Idempotency-Key` header per logical operation and reuse it on retries (if the API supports it).',
      'Otherwise GET the resource state before retrying.'] }], cites: [CITES.methods] },
  'rest-cleartext-credentials': { severity: 'warn', title: 'Credentials sent over unencrypted HTTP',
    why: 'An Authorization header or API key travels in clear text, so anyone on the path can read and reuse it.',
    fixes: [{ summary: 'Use HTTPS end to end.', steps: [
      'Switch the client to https and make the server redirect/refuse plain http; rotate any credential seen here.'] }], cites: [CITES.auth] },
  'rest-deprecated': { severity: 'notice', title: 'API reports this endpoint is deprecated',
    why: 'A Deprecation/Sunset header says the endpoint will stop working; calls will fail after the sunset date.',
    fixes: [{ summary: 'Migrate before the sunset date.', steps: ['Follow the `Link: rel="successor-version"` or the API changelog.'] }], cites: [CITES.deprecation, CITES.sunset] },
  'rest-rate-limit-low': { severity: 'notice', title: 'Rate-limit budget nearly exhausted',
    why: 'X-RateLimit headers show the quota is about to run out; the next calls will be 429.',
    fixes: [{ summary: 'Slow down before the window resets.', steps: ['Throttle on the client using `X-RateLimit-Remaining` / `Reset`.'] }], cites: [CITES.rate] },
  'rest-preflight-failed': { severity: 'notice', title: 'CORS preflight (OPTIONS) was not accepted',
    why: 'A browser will block the real call if the preflight is not 2xx with the right Access-Control-* headers.',
    fixes: [{ summary: 'Answer OPTIONS with the CORS headers.', steps: [
      'Return 204 with `Access-Control-Allow-Origin`, `-Methods` and `-Headers` covering the real request.'] }], cites: [CITES.cors] },
  'rest-truncated': { severity: 'notice', title: 'Response body was cut short',
    why: 'Fewer bytes arrived than the response promised (or the capture ended mid-body), so the data cannot be trusted.',
    fixes: [{ summary: 'Check the capture and the connection.', steps: ['Re-capture from before the request; look for resets or timeouts on this flow.'] }], cites: [CITES.status] },
};

// ------------------------------------------------------------------ helpers
const clip = (s, n) => { s = String(s == null ? '' : s); return s.length > n ? s.slice(0, n) + '…' : s; };
const JSON_CT = /json/i;
const STATIC_CT = { test: (ct) => [/^(?:image|font|audio|video)\//i, /^text\/css/i, /javascript|ecmascript|wasm/i].some((r) => r.test(ct)) };

/** Non-JSON bodies (form posts, query strings, plain text): blank the value of secret-named key=value pairs. */
function redactText(text) {
  return String(text == null ? '' : text).replace(
    /((?:^|[&\s?;,"'])[\w.-]*(?:token|secret|password|passwd|api[-_]?key|authorization|credential|code_verifier)[\w.-]*=)[^&\s"']*/gi,
    '$1REDACTED');
}

function isMcp(reqText, resText, reqH, resH) {
  return /"jsonrpc"\s*:\s*"2\.0"/.test(reqText) || /"jsonrpc"\s*:\s*"2\.0"/.test(resText)
    || !!(reqH['mcp-session-id'] || resH['mcp-session-id']);
}

/** Keep API-looking HAR/pcap exchanges; drop pages, images, fonts, scripts. */
function looksApi(status, method, reqCt, resCt, hasReqBody, accept) {
  if (!status) return true;                          // a request that was never answered is itself a finding
  if (STATIC_CT.test(resCt || '')) return false;
  if (/json/i.test(accept || '')) return true;      // client asked for data: whatever came back is the story
  if (JSON_CT.test(resCt || '') || JSON_CT.test(reqCt || '') || /xml|x-www-form|problem|ndjson|csv/i.test(resCt || '')) return true;
  if (hasReqBody || (method && !/^GET|HEAD$/i.test(method))) return true;
  if (status && status >= 400) return true;
  return !/text\/html/i.test(resCt || '') && !!resCt;
}

function endpointOf(path) {
  const p = String(path || '/').split('?')[0].split('#')[0];
  return p.split('/').map((seg) => {
    if (!seg) return seg;
    if (/^\d+$/.test(seg) || /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(seg)
      || /^[0-9a-f]{16,}$/i.test(seg) || /^[A-Za-z0-9_-]{20,}$/.test(seg)) return '{id}';
    return seg;
  }).join('/') || '/';
}

/** One human sentence out of a JSON error body (problem+json, {error:{message}}, {message}, errors[]). */
function errorMessage(body, ct) {
  const text = body && body.length ? body.toString('utf8') : '';
  if (!text.trim()) return '';
  const j = safeJson(text);
  if (j && typeof j === 'object') {
    const pick = (o) => (o && typeof o === 'object')
      ? (o.detail || o.message || o.error_description || o.title || o.msg || (typeof o.error === 'string' ? o.error : null)
        || (o.error && typeof o.error === 'object' ? pick(o.error) : null)) : null;
    let m = pick(j);
    if (Array.isArray(j.errors) && j.errors.length) {
      const fields = j.errors.slice(0, 3).map((e) => typeof e === 'string' ? e : (e.field || e.path || e.pointer || '') + (e.message || e.detail || e.title ? ': ' + (e.message || e.detail || e.title) : '')).join('; ');
      m = m ? m + ' — ' + fields : fields;
    }
    if (m) return clip(m, 300);
  }
  return /html/i.test(ct || '') ? '' : clip(text.replace(/\s+/g, ' '), 200);
}

function htmlTitle(text) {
  const m = /<title[^>]*>([^<]{1,120})/i.exec(text || '');
  return m ? m[1].trim() : '';
}

// ----------------------------------------------------------- plain-English explain
function scalar(v) {
  if (v === null) return 'null';
  if (typeof v === 'string') return JSON.stringify(clip(v, 40));
  if (typeof v === 'object') return Array.isArray(v) ? '[' + v.length + ' items]' : '{…}';
  return String(v);
}
const MONEY = /^(price|total|amount|balance|cost|fee|subtotal|tax)(_?(eur|usd|gbp|cents))?$/i;
function describeObject(o, max) {
  const keys = Object.keys(o);
  const shown = keys.slice(0, max).map((k) => k + '=' + (MONEY.test(k) && typeof o[k] === 'number' ? o[k] : scalar(o[k])));
  return shown.join(', ') + (keys.length > max ? ' (+' + (keys.length - max) + ' more fields)' : '');
}
function describeJson(v) {
  if (Array.isArray(v)) {
    if (!v.length) return 'an empty list';
    const first = v[0] && typeof v[0] === 'object' && !Array.isArray(v[0])
      ? ', each with ' + Object.keys(v[0]).slice(0, 6).join(', ') + (Object.keys(v[0]).length > 6 ? '…' : '') : '';
    return 'a list of ' + v.length + ' item' + (v.length === 1 ? '' : 's') + first;
  }
  if (v && typeof v === 'object') {
    const keys = Object.keys(v);
    const listKey = keys.find((k) => Array.isArray(v[k]) && /^(data|items|results|records|content|entries|rows)$/i.test(k));
    const META = /^(total|count|page|pages|per_?page|page_?size|limit|offset|cursor|next|prev|previous|next_?page|next_?cursor|has_?more|links|meta|_links)$/i;
    if (listKey && keys.filter((k) => k !== listKey && !META.test(k)).length <= 1) {
      return 'a page with ' + v[listKey].length + ' ' + listKey + (v.total != null ? ' of ' + v.total : '')
        + (v.next || v.next_page || v.nextCursor || v.next_cursor || (v.links && v.links.next) ? ' (more pages available)' : '');
    }
    return 'an object: ' + describeObject(v, 6);
  }
  return scalar(v);
}

function explainRest(row, reqJson, resJson, errMsg) {
  const h = row.detail.http || {};
  const lines = [];
  const q = String(h.path || '').split('?')[1];
  lines.push('Client calls ' + h.method + ' ' + String(h.path || '').split('?')[0]
    + (q ? ' with query ' + clip(q, 90) : '') + (reqJson !== undefined ? ', sending ' + describeJson(reqJson) + '.' : '.'));
  if (!h.status) lines.push('No response was captured for this request.');
  else if (h.status >= 400) lines.push('Server refused with ' + h.status + (h.reason ? ' ' + h.reason : '') + (errMsg ? ': ' + errMsg : '') + '.');
  else if (h.status >= 300) lines.push('Server redirected (' + h.status + ') to ' + clip(h.location || 'another URL', 100) + '.');
  else if (h.status === 204) lines.push('Server confirmed with 204 No Content (nothing returned).');
  else if (h.status === 202) lines.push('Server accepted the work (202) but has not finished it yet.');
  else lines.push('Server answered ' + h.status + (h.method === 'POST' && h.status === 201 ? ' Created' : '') + (resJson !== undefined ? ' with ' + describeJson(resJson) + '.' : '.'));
  return lines;
}

// ----------------------------------------------------------------- analysis
const sevRank = { crit: 0, warn: 1, notice: 2, info: 3 };

function analyzeRest(exchanges, warnings) {
  const aux = [];
  const occ = new Map();
  const note = (row, code, evidence, extraSev) => {
    const def = ISSUES[code]; if (!def) return;
    const iss = { code, severity: extraSev || def.severity, title: def.title, evidence: clip(evidence, 400), why: def.why, fixes: def.fixes, cites: def.cites };
    row.detail.issues.push(iss);
    if (!occ.has(code)) occ.set(code, []);
    occ.get(code).push({ evidence: iss.evidence, severity: iss.severity });
  };

  const list = exchanges.slice(0, MAX_EXCHANGES);
  if (exchanges.length > MAX_EXCHANGES) warnings.push('rest: only the first ' + MAX_EXCHANGES + ' exchanges were analysed');
  const byEndpoint = new Map();
  const statusMix = {};
  const hosts = new Set(); const clients = new Set();
  const recent = []; // for retry detection: {key, ts, failed, row}
  const lats = [];
  let lastTs = 0;

  for (const ex of list) {
    const http = ex.http; const reqH = http.reqHeaders || {}; const resH = http.resHeaders || {};
    http.path = redactText(http.path);                 // ?access_token=… in a URL must not reach summaries
    const status = http.status; const m = String(http.method || '').toUpperCase();
    const reqCt = reqH['content-type'] || ''; const resCt = resH['content-type'] || '';
    const reqText = ex.reqBody && ex.reqBody.length ? ex.reqBody.toString('utf8') : '';
    const resText = ex.resBody && ex.resBody.length ? ex.resBody.toString('utf8') : '';
    const reqJson = JSON_CT.test(reqCt) || /^\s*[\[{]/.test(reqText) ? safeJson(reqText) : null;
    const resJson = JSON_CT.test(resCt) || /^\s*[\[{]/.test(resText) ? safeJson(resText) : null;
    if (Number.isFinite(ex.ts)) lastTs = Math.max(lastTs, ex.endTs || ex.ts);
    const endpoint = m + ' ' + endpointOf(http.path);
    const latencyMs = ex.endTs && ex.ts ? Math.round((ex.endTs - ex.ts) * 1000) : null;
    hosts.add(ex.server || reqH.host || 'server'); clients.add(ex.client || 'client');

    const row = {
      id: null, protocol: 'rest', ts: ex.ts, src: ex.client || 'client', sport: 0, dst: ex.server || reqH.host || 'server', dport: 0,
      transport: 'http', summary: '', raw: null, legIds: [], callIds: [],
      detail: { kind: 'exchange', http: null, rpc: [], issues: [], explain: [], endpoint, latencyMs },
    };
    row.dport = Number.parseInt(String(ex.server || '').split(':').pop(), 10) || 0;
    const rHdr = redactHeaders(reqH); const sHdr = redactHeaders(resH);
    row.detail.http = { method: m, path: http.path, status, reason: http.reason, location: resH.location || null,
      contentType: resCt || null, requestHeaders: rHdr, responseHeaders: sHdr, sse: /event-stream/.test(resCt) };

    const rawOf = (text, json) => clip(json !== null && json !== undefined ? JSON.stringify(redactValue(json, 0)) : redactText(text), MAX_RAW);
    if (reqText) row.detail.rpc.push({ dir: 'c2s', kind: 'request', summary: m + ' body (' + (reqCt || 'no content-type') + ')', raw: rawOf(reqText, reqJson) });
    if (resText) row.detail.rpc.push({ dir: 's2c', kind: 'response', summary: (status || '') + ' body (' + (resCt || 'no content-type') + ')', raw: rawOf(resText, resJson) });

    statusMix[status ? Math.floor(status / 100) + 'xx' : 'none'] = (statusMix[status ? Math.floor(status / 100) + 'xx' : 'none'] || 0) + 1;
    const err = status >= 400 ? errorMessage(ex.resBody, resCt) : '';

    // ---- rules
    const where = m + ' ' + clip(http.path, 80);
    if (!status) {
      note(row, 'rest-no-response', where + ' — no response in this capture');
    } else {
      if (status === 401) note(row, 'rest-401', where + ' → 401' + (resH['www-authenticate'] ? ' · ' + clip(resH['www-authenticate'], 140) : ' · no WWW-Authenticate') + (err ? ' · ' + err : ''));
      else if (status === 403) note(row, 'rest-403', where + ' → 403' + (err ? ' · ' + err : ''));
      else if (status === 404) note(row, 'rest-404', where + ' → 404' + (err ? ' · ' + err : ''));
      else if (status === 405) note(row, 'rest-405', where + ' → 405 · Allow: ' + (resH.allow || 'not given'));
      else if (status === 406) note(row, 'rest-406', 'Accept sent: ' + (reqH.accept || '(none)'));
      else if (status === 409) note(row, 'rest-409', where + ' → 409' + (err ? ' · ' + err : ''));
      else if (status === 413) note(row, 'rest-413', where + ' → 413');
      else if (status === 415) note(row, 'rest-415', 'Content-Type sent: ' + (reqCt || '(none)'));
      else if (status === 400 || status === 422) note(row, 'rest-4xx-validation', where + ' → ' + status + (err ? ' · ' + err : ''));
      else if (status === 429) note(row, 'rest-429', 'Retry-After: ' + (resH['retry-after'] || 'not given'));
      else if (status >= 500) note(row, 'rest-5xx', where + ' → ' + status + (http.reason ? ' ' + http.reason : '') + (err ? ' · ' + err : ''));
      else if ([301, 302, 303, 307, 308].includes(status) && /^(POST|PUT|PATCH|DELETE)$/.test(m)) {
        note(row, 'rest-redirect-method', where + ' → ' + status + ' Location: ' + (resH.location || '?'));
      }
      if (status >= 200 && status < 300 && /text\/html/i.test(resCt) && status !== 204) {
        note(row, 'rest-html-for-api', where + ' → ' + status + ' text/html · "' + htmlTitle(resText) + '"');
      } else if (status >= 400 && /text\/html/i.test(resCt) && /json/i.test(reqH.accept || '')) {
        note(row, 'rest-html-for-api', where + ' → ' + status + ' HTML page' + (htmlTitle(resText) ? ' "' + htmlTitle(resText) + '"' : '') + ' (client asked for JSON)');
      }
      if (JSON_CT.test(resCt) && resText && resJson === null && status !== 204) note(row, 'rest-bad-json', where + ' → ' + clip(resText, 100));
      if (m === 'OPTIONS' && (status < 200 || status >= 300)) note(row, 'rest-preflight-failed', where + ' → ' + status);
      if (resH.deprecation || resH.sunset) note(row, 'rest-deprecated', 'Deprecation: ' + (resH.deprecation || '-') + (resH.sunset ? ' · Sunset: ' + resH.sunset : ''));
      const rem = Number.parseInt(resH['x-ratelimit-remaining'] || resH['ratelimit-remaining'], 10);
      const lim = Number.parseInt(resH['x-ratelimit-limit'] || resH['ratelimit-limit'], 10);
      if (Number.isFinite(rem) && status < 429 && (rem === 0 || (Number.isFinite(lim) && lim > 0 && rem / lim < 0.1))) {
        note(row, 'rest-rate-limit-low', rem + (Number.isFinite(lim) ? ' of ' + lim : '') + ' calls remaining');
      }
      if (latencyMs !== null && latencyMs >= SLOW_MS) note(row, 'rest-slow', where + ' took ' + latencyMs + ' ms', latencyMs >= VERY_SLOW_MS ? 'warn' : undefined);
      const declared = Number.parseInt(resH['content-length'], 10);
      if (Number.isFinite(declared) && ex.resBody && ex.resBody.length < declared && ex.flow !== 'har') {
        note(row, 'rest-truncated', where + ' — ' + ex.resBody.length + ' of ' + declared + ' bytes');
      }
    }
    if (reqText && !reqCt && !/^(GET|HEAD|DELETE)$/.test(m)) note(row, 'rest-body-no-type', where);
    if (reqH.authorization || reqH['x-api-key'] || reqH['api-key']) {
      const priv = /^(10\.|127\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|::1|localhost)/;
      const clear = ex.flow === 'har' ? /^http:/i.test(String(http.url || '')) && !priv.test(String(ex.server || ''))
        : !priv.test(String(ex.server || ''));
      if (clear) note(row, 'rest-cleartext-credentials', where + ' · to ' + (ex.server || 'server'));
    }

    // retry of an unsafe request after a failure
    if (/^(POST|PATCH)$/.test(m)) {
      const key = m + ' ' + http.path + ' ' + (ex.reqBody ? ex.reqBody.length : 0) + ' ' + (reqText ? reqText.slice(0, 200) : '');
      const prev = recent.find((r) => r.key === key && ex.ts - r.ts <= RETRY_WINDOW_S && r.failed);
      if (prev && !reqH['idempotency-key']) note(row, 'rest-retry-unsafe', where + ' repeated ' + Math.round((ex.ts - prev.ts) * 1000) + ' ms after a ' + (prev.failed === 'none' ? 'timeout' : prev.failed));
      recent.push({ key, ts: ex.ts, failed: !status ? 'none' : (status >= 500 ? String(status) : null) });
    }

    // endpoint stats
    const e = byEndpoint.get(endpoint) || { n: 0, fail: 0, lat: [], statuses: {} };
    e.n++; if (!status || status >= 400) e.fail++; if (latencyMs !== null) e.lat.push(latencyMs);
    e.statuses[status || 'none'] = (e.statuses[status || 'none'] || 0) + 1;
    byEndpoint.set(endpoint, e);
    if (latencyMs !== null) lats.push(latencyMs);

    row.detail.explain = explainRest(row, reqJson === null ? undefined : redactValue(reqJson, 0), resJson === null ? undefined : redactValue(resJson, 0), err);
    row.summary = m + ' ' + clip(http.path, 70) + ' → ' + (status || '(no response)') + (latencyMs !== null ? ' (' + latencyMs + ' ms)' : '')
      + (row.detail.issues.length ? '  ⚠ ' + row.detail.issues.map((i) => i.code).join(', ') : '');
    row.raw = row.detail.rpc[0] ? row.detail.rpc[0].raw : null;
    aux.push(row);
  }

  // ---- findings: one per code, evidence listed
  const findings = [];
  for (const [code, o] of occ) {
    const def = ISSUES[code];
    const sev = o.reduce((a, x) => (sevRank[x.severity] < sevRank[a] ? x.severity : a), o[0].severity);
    const lead = def.fixes[0];
    findings.push({
      id: null, severity: sev, category: 'rest', title: def.title + (o.length > 1 ? ' (×' + o.length + ')' : ''),
      detail: o.slice(0, 3).map((x) => x.evidence).join(' | ') + ' — ' + def.why + (lead ? ' Fix: ' + lead.summary + (lead.steps[0] ? ' ' + lead.steps[0] : '') : ''),
      msgIds: [], legIds: [], callIds: [],
    });
  }
  // endpoints that mostly fail
  for (const [ep, e] of byEndpoint) {
    if (e.n >= 3 && e.fail / e.n >= 0.5) {
      findings.push({ id: null, severity: 'warn', category: 'rest', title: 'Endpoint mostly failing: ' + ep,
        detail: e.fail + ' of ' + e.n + ' calls to ' + ep + ' failed (' + Object.keys(e.statuses).map((k) => k + '×' + e.statuses[k]).join(', ') + '). A route that fails this consistently is a systematic problem (auth, wrong URL, server bug) rather than a one-off.',
        msgIds: [], legIds: [], callIds: [] });
    }
  }
  findings.sort((a, b) => sevRank[a.severity] - sevRank[b.severity]);

  if (list.length) {
    const sorted = lats.slice().sort((a, b) => a - b);
    const pct = (p) => sorted.length ? sorted[Math.min(sorted.length - 1, Math.floor(sorted.length * p))] : null;
    const top = Array.from(byEndpoint.entries()).sort((a, b) => b[1].n - a[1].n).slice(0, 4).map(([k, v]) => k + ' ×' + v.n).join(', ');
    findings.push({
      id: null, severity: 'info', category: 'rest', title: 'REST traffic observed (' + Array.from(clients).slice(0, 2).join(', ') + ' → ' + Array.from(hosts).slice(0, 2).join(', ') + ')',
      detail: list.length + ' request' + (list.length === 1 ? '' : 's') + ' to ' + byEndpoint.size + ' endpoint' + (byEndpoint.size === 1 ? '' : 's')
        + ' — status mix ' + Object.keys(statusMix).sort((a, b) => a.localeCompare(b)).map((k) => k + '×' + statusMix[k]).join(', ')
        + (pct(0.5) !== null ? '; latency p50 ' + pct(0.5) + ' ms, p95 ' + pct(0.95) + ' ms' : '') + '. Busiest: ' + top + '.',
      msgIds: [], legIds: [], callIds: [],
    });
  }
  return { aux, findings };
}

// -------------------------------------------------------------- front ends
function sniffRestText(buffer) {
  const buf = Buffer.isBuffer(buffer) ? buffer : Buffer.from(String(buffer == null ? '' : buffer), 'utf8');
  if (!buf.length) return false;
  const head = buf.toString('utf8', 0, Math.min(buf.length, 4096));
  return /^\s*\{/.test(head) && /"log"\s*:\s*\{/.test(head) && /"entries"\s*:/.test(buf.toString('utf8', 0, Math.min(buf.length, 400000)));
}

function keepHarEntry(p) {
  if (isMcp(p.reqText, p.resText, p.reqH, p.resH)) return false;
  return looksApi(p.rs.status, p.rq.method, p.reqH['content-type'], p.resH['content-type'], !!p.reqText, p.reqH.accept);
}

function parseRestText(text) {
  const warnings = [];
  const har = safeJson(String(text || ''));
  if (!har || !har.log || !Array.isArray(har.log.entries)) {
    return { format: 'rest-har', warnings: ['HAR: not valid JSON or no log.entries'], packets: [], restExchanges: [] };
  }
  const total = har.log.entries.length;
  const ex = httpx.harExchanges(har, keepHarEntry);
  if (total && ex.length < total) warnings.push('HAR: ' + (total - ex.length) + ' of ' + total + ' entries skipped (pages, images, scripts or MCP traffic)');
  if (!ex.length) warnings.push('HAR: no API (REST) requests found among its entries');
  return { format: 'rest-har', warnings, packets: [], restExchanges: ex };
}

/**
 * @param {Array<object>} packets Packet[] from pcap.js
 * @param {{restExchanges?: Array, warnings?: Array}} ctx
 */
function extractRest(packets, ctx) {
  const warnings = (ctx && ctx.warnings) || [];
  try {
    let exchanges = (ctx && ctx.restExchanges) || null;
    if (!exchanges) {
      exchanges = httpx.exchangesFromPackets(packets || []).exchanges.filter((e) => {
        const rq = e.reqBody && e.reqBody.length ? e.reqBody.toString('utf8') : '';
        const rs = e.resBody && e.resBody.length ? e.resBody.toString('utf8') : '';
        if (isMcp(rq, rs, e.http.reqHeaders, e.http.resHeaders)) return false;
        if (/^event: endpoint/m.test(rs)) return false;
        return looksApi(e.http.status, e.http.method, e.http.reqHeaders['content-type'], e.http.resHeaders['content-type'], !!rq, e.http.reqHeaders.accept);
      });
    }
    if (!exchanges.length) return { aux: [], findings: [] };
    return analyzeRest(exchanges, warnings);
  } catch (e) {
    warnings.push('rest failed: ' + (e && e.message ? e.message : e));
    return { aux: [], findings: [] };
  }
}

module.exports = { extractRest, sniffRestText, parseRestText, ISSUES, _endpointOf: endpointOf };
