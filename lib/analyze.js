'use strict';
// analyze.js — orchestration: sniff → parse → extract → group → correlate → diff
// → retrans → redact → merge. Owns the AnalysisJSON contract in ARCHITECTURE.md.

const { parsePcap } = require('./pcap');
const { parseTextLog, sniffText } = require('./textlog');
const { extractSipMessages, groupSipLegs, getHeader } = require('./sip');
const { extractH323Messages, groupH323Legs } = require('./h323');
const { correlateLegs } = require('./correlate');
const { diffLegs } = require('./diff');
const { analyzeRetransmissions } = require('./retrans');

// Wave-2 modules are optional at load time: a capture must still analyse if one of
// them is missing or broken. optional() returns null instead of throwing, and every
// call site below degrades to "that section is absent" rather than failing the upload.
function optional(name) {
  try {
    return require(name);
  } catch (e) {
    if (e && e.code === 'MODULE_NOT_FOUND' && String(e.message).includes(name.replace('./', ''))) return null;
    console.warn(`[analyze] optional module ${name} failed to load: ${e.message}`);
    return null;
  }
}
const rtpMod = optional('./rtp');
const isupMod = optional('./isup');
const dnsMod = optional('./dns');
const diameterMod = optional('./diameter');
const iceMod = optional('./ice');
const tlsMod = optional('./tls');
const mcpMod = optional('./mcptrace');
const restMod = optional('./resttrace');
const detectMod = optional('./detect');
const advisorMod = optional('./advisor');

/** Run an optional module step; never let it break the analysis. */
function step(label, warnings, fn, fallback) {
  try {
    const out = fn();
    return out === undefined || out === null ? fallback : out;
  } catch (e) {
    warnings.push(`${label} failed: ${e && e.message ? e.message : e}`);
    return fallback;
  }
}

const PCAP_MAGICS = [0xa1b2c3d4, 0xd4c3b2a1, 0xa1b23c4d, 0x4d3cb2a1];
const PCAPNG_MAGIC = 0x0a0d0d0a;

function userError(message) {
  const e = new Error(message);
  e.userMessage = message;
  return e;
}

/** Sniff the buffer and parse it into Packet[] with a format label. */
function parseInput(buffer) {
  if (!Buffer.isBuffer(buffer) || buffer.length < 4) {
    throw userError('This file is empty or too small to be a capture.');
  }
  const magic = buffer.readUInt32BE(0);
  if (PCAP_MAGICS.includes(magic) || PCAP_MAGICS.includes(buffer.readUInt32LE(0))) {
    return parsePcap(buffer);
  }
  if (magic === PCAPNG_MAGIC || buffer.readUInt32LE(0) === PCAPNG_MAGIC) {
    return parsePcap(buffer);
  }
  if (sniffText(buffer)) {
    return parseTextLog(buffer.toString('utf8'));
  }
  // MCP (JSON-RPC over HTTP): a HAR export or a JSON-RPC transcript / client log.
  if (mcpMod && mcpMod.sniffMcpText(buffer)) {
    return mcpMod.parseMcpText(buffer.toString('utf8'));
  }
  // REST / HTTP-API traffic: a HAR export (MCP's HAR was claimed above).
  if (restMod && restMod.sniffRestText(buffer)) {
    return restMod.parseRestText(buffer.toString('utf8'));
  }
  throw userError('Not a recognized capture: expected pcap, pcapng, a SIP text/SBC log export, an MCP HAR / JSON-RPC log, or a REST (HTTP API) HAR.');
}

/** Digest credentials must never survive into stored analysis or LLM prompts. */
function redactSipMessage(msg) {
  const CRED_HEADER = /^(authorization|proxy-authorization)$/i;
  const redactParams = (v) => v
    .replace(/(response\s*=\s*")[^"]*(")/gi, '$1REDACTED$2')
    .replace(/(cnonce\s*=\s*")[^"]*(")/gi, '$1REDACTED$2');
  for (const h of msg.headers || []) {
    if (CRED_HEADER.test(h.name) || /response\s*=|cnonce\s*=/i.test(h.value)) {
      const before = h.value;
      const after = redactParams(before);
      if (after !== before) {
        h.value = after;
        if (typeof msg.raw === 'string') msg.raw = msg.raw.split(before).join(after);
      }
    }
  }
  // Belt and braces on the raw text in case a credential lived outside headers[].
  if (typeof msg.raw === 'string' && /response\s*=\s*"/i.test(msg.raw)) {
    msg.raw = redactParams(msg.raw);
  }
}

function maskDigits(s) {
  return s.replace(/(\+?\d{4})\d{2,}(\d{2})/g, (_, a, b) => a + '…' + b);
}

/** Mask the user part of any sip:/sips:/tel: URI inside a string. */
function maskUrisIn(s) {
  if (typeof s !== 'string' || !s) return s;
  return s.replace(/\b(sips?|tel):(\+?[\d][\d\-.()\s]{5,})/gi,
    (_, scheme, num) => scheme + ':' + maskDigits(num));
}

/**
 * Optional caller/callee masking for shared environments.
 *
 * Covers BOTH the raw text and the PARSED fields. That distinction matters:
 * this function originally masked only `raw`, `fromUser`/`toUser` and a
 * header-name allow-list, which left the derived URI fields
 * (requestUri/fromUri/toUri/contact) carrying full numbers. Those fields are
 * what the UI actually renders and what leg grouping copies into
 * legs[].from/to, so masking without them left the numbers on screen anyway.
 * Masking must run BEFORE groupSipLegs() so legs inherit the masked values.
 *
 * Best-effort by nature: a number can appear in a free-text header nobody
 * anticipated. Anything with a sip:/tel: URI shape is caught generically
 * rather than by header name, so an unfamiliar header still gets masked.
 */
function redactNumbersInMessage(msg) {
  for (const h of msg.headers || []) {
    if (typeof h.value !== 'string') continue;
    if (/^(from|to|p-asserted-identity|p-preferred-identity|remote-party-id|contact|history-info|diversion|refer-to|referred-by|f|t|m|c)$/i.test(h.name)) {
      h.value = maskDigits(h.value);
    } else {
      // Any other header that carries a URI still gets its number masked.
      h.value = maskUrisIn(h.value);
    }
  }

  if (typeof msg.raw === 'string') msg.raw = maskUrisIn(msg.raw);

  // Parsed fields the UI renders directly.
  for (const k of ['requestUri', 'fromUri', 'toUri', 'contact']) {
    if (typeof msg[k] === 'string') msg[k] = maskUrisIn(msg[k]);
  }
  for (const k of ['fromUser', 'toUser']) {
    if (msg[k] && /^\+?[\d\-.()\s]{7,}$/.test(msg[k])) msg[k] = maskDigits(msg[k]);
  }
}

/**
 * Second pass over derived leg fields.
 *
 * Legs are grouped from already-masked messages, so in principle they inherit
 * masked values — but only for the fields grouping happens to copy. This is
 * the belt to that braces: cheap, and it means a future change to leg
 * construction cannot silently reintroduce a full number.
 */
function redactNumbersInLeg(leg) {
  for (const k of ['from', 'to']) {
    if (typeof leg[k] === 'string') leg[k] = maskUrisIn(leg[k]);
  }
  for (const k of ['fromUser', 'toUser']) {
    if (leg[k] && /^\+?[\d\-.()\s]{7,}$/.test(leg[k])) leg[k] = maskDigits(leg[k]);
  }
}

/**
 * Analyze one uploaded capture (pcap/pcapng buffer or SBC/SIP text file).
 * @param {Buffer} buffer raw uploaded bytes
 * @param {{redactNumbers?: boolean}} [opts]
 * @returns {object} AnalysisJSON per ARCHITECTURE.md
 */
function analyzeCapture(buffer, opts = {}) {
  const parsed = parseInput(buffer);
  const packets = parsed.packets || [];
  const warnings = (parsed.warnings || []).slice();

  const sipMessages = extractSipMessages(packets);
  const h323Messages = extractH323Messages(packets);
  // MCP (JSON-RPC over HTTP/SSE) is read from plaintext HTTP in a pcap, or from a HAR /
  // transcript that parseInput already turned into exchanges. Warnings are shared.
  const mcpCtx = { warnings, mcpExchanges: parsed.mcpExchanges || null };
  const mcpOut = mcpMod
    ? step('mcp', warnings, () => mcpMod.extractMcp(packets, mcpCtx), { aux: [], findings: [] })
    : { aux: [], findings: [] };
  // REST (plain HTTP APIs) takes whatever HTTP exchanges MCP did not claim.
  const restOut = restMod
    ? step('rest', warnings, () => restMod.extractRest(packets, { warnings, restExchanges: parsed.restExchanges || null }), { aux: [], findings: [] })
    : { aux: [], findings: [] };
  if (sipMessages.length === 0 && h323Messages.length === 0 && (mcpOut.aux || []).length === 0 && (restOut.aux || []).length === 0) {
    // A capture of SIP-over-TLS (e.g. Teams Direct Routing on 5061) has no
    // readable SIP, but the clear TLS handshake still tells a story — let it
    // through so lib/tls.js and the advisor can report on it.
    let hasTls = false;
    if (tlsMod) {
      try { hasTls = tlsMod.extractTls(packets).aux.length > 0; } catch (e) { hasTls = false; }
    }
    if (!hasTls) throw userError('Parsed the file, but found no SIP, H.323, MCP (JSON-RPC) or REST (HTTP API) traffic in it.');
  }

  // Redact before any module can quote a credential into derived text.
  for (const m of sipMessages) redactSipMessage(m);
  if (opts.redactNumbers) {
    for (const m of sipMessages) redactNumbersInMessage(m);
  }

  // SIP-I/SIP-T: decode multipart bodies + encapsulated ISUP before anything reads
  // SDP, so a SIP-I INVITE's SDP is available to correlation and the diff engine.
  const isupOut = isupMod
    ? step('isup', warnings, () => isupMod.extractIsup(sipMessages), { findings: [] })
    : { findings: [] };

  const sipLegs = groupSipLegs(sipMessages);
  const h323Legs = groupH323Legs(h323Messages);
  const legs = sipLegs.concat(h323Legs);

  // Legs are built from already-masked messages, but grouping derives its own
  // from/to/fromUser/toUser fields — so mask those explicitly rather than
  // assuming they inherited it. See redactNumbersInLeg().
  if (opts.redactNumbers) {
    for (const l of legs) redactNumbersInLeg(l);
  }

  const messages = sipMessages.concat(h323Messages)
    .sort((a, b) => (a.ts - b.ts) || String(a.id).localeCompare(String(b.id)));
  const msgById = new Map(messages.map(m => [m.id, m]));
  const legById = new Map(legs.map(l => [l.id, l]));

  const correlation = correlateLegs(legs, messages);
  const calls = correlation.calls || [];

  for (const call of calls) {
    call.diffs = [];
    const ids = call.legIds || [];
    for (let i = 0; i + 1 < ids.length; i++) {
      const a = legById.get(ids[i]);
      const b = legById.get(ids[i + 1]);
      if (a && b && a.protocol === 'sip' && b.protocol === 'sip') {
        try {
          call.diffs.push({ a: a.id, b: b.id, diff: diffLegs(a, b, messages) });
        } catch (e) {
          warnings.push(`diff failed for ${a.id}/${b.id}: ${e.message}`);
        }
      }
    }
  }

  const retrans = analyzeRetransmissions(messages, legs);

  // Media + aux protocols. ctx is shared read-only context; modules may append
  // warnings. Each is independently optional.
  const ctx = { messages, legs, calls, warnings };
  const mediaOut = rtpMod
    ? step('media', warnings, () => rtpMod.analyzeMedia(packets, ctx), { streams: [], rtcp: [], findings: [] })
    : { streams: [], rtcp: [], findings: [] };
  const dnsOut = dnsMod
    ? step('dns', warnings, () => dnsMod.extractDns(packets), { aux: [], findings: [] })
    : { aux: [], findings: [] };
  const diameterOut = diameterMod
    ? step('diameter', warnings, () => diameterMod.extractDiameter(packets, ctx), { aux: [], findings: [] })
    : { aux: [], findings: [] };
  const iceOut = iceMod
    ? step('ice', warnings, () => iceMod.extractIce(packets), { aux: [], findings: [] })
    : { aux: [], findings: [] };

  const tlsOut = tlsMod
    ? step('tls', warnings, () => tlsMod.extractTls(packets), { aux: [], findings: [] })
    : { aux: [], findings: [] };

  const aux = []
    .concat(dnsOut.aux || [], diameterOut.aux || [], iceOut.aux || [], tlsOut.aux || [], mcpOut.aux || [], restOut.aux || [])
    .sort((a, b) => (a.ts - b.ts));
  aux.forEach((x, i) => { if (!x.id) x.id = 'x' + (i + 1); });
  const media = { streams: mediaOut.streams || [], rtcp: mediaOut.rtcp || [] };

  // Merge findings: modules first, then cross-references cleaned up.
  const findings = [];
  const collect = (list, fallbackCategory) => {
    for (const f of list || []) {
      findings.push({
        id: null,
        severity: f.severity || 'info',
        category: f.category || fallbackCategory,
        title: f.title || '(untitled finding)',
        detail: f.detail || '',
        msgIds: (f.msgIds || []).filter(id => msgById.has(id)),
        legIds: (f.legIds || []).filter(id => legById.has(id)),
        callIds: f.callIds || [],
      });
    }
  };
  collect(correlation.findings, 'correlation');
  for (const call of calls) for (const d of call.diffs || []) collect(d.diff && d.diff.findings, 'diff');
  collect(retrans.findings, 'retrans');
  collect(isupOut.findings, 'sip-i');
  collect(mediaOut.findings, 'media');
  collect(dnsOut.findings, 'dns');
  collect(diameterOut.findings, 'diameter');
  collect(iceOut.findings, 'ice');
  collect(tlsOut.findings, 'tls');
  collect(mcpOut.findings, 'mcp');
  collect(restOut.findings, 'rest');
  if (warnings.length) {
    collect([{
      severity: 'info', category: 'parse',
      title: `${warnings.length} parser warning${warnings.length === 1 ? '' : 's'}`,
      detail: warnings.slice(0, 20).join('; '),
    }], 'parse');
  }
  const sevRank = { crit: 0, warn: 1, notice: 2, info: 3 };
  findings.sort((a, b) => (sevRank[a.severity] ?? 9) - (sevRank[b.severity] ?? 9));
  findings.forEach((f, i) => { f.id = 'f' + (i + 1); });

  const tsList = messages.concat(mcpOut.aux || [], restOut.aux || []).map(m => m.ts).filter(t => Number.isFinite(t));
  const transports = { udp: 0, tcp: 0 };
  for (const m of messages) {
    if (m.transport === 'udp') transports.udp++;
    else if (m.transport === 'tcp') transports.tcp++;
  }

  const analysis = {
    version: 1,
    generatedAt: new Date().toISOString(),
    stats: {
      format: parsed.format,
      packets: packets.length,
      sipMessages: sipMessages.length,
      h323Messages: h323Messages.length,
      legs: legs.length,
      calls: calls.length,
      pairedCalls: calls.filter(c => c.state === 'paired').length,
      mediaStreams: media.streams.length,
      auxMessages: aux.length,
      mcpExchanges: (mcpOut.aux || []).length,
      restExchanges: (restOut.aux || []).length,
      timespan: tsList.length
        ? { start: tsList.reduce((a, b) => Math.min(a, b), Infinity), end: tsList.reduce((a, b) => Math.max(a, b), -Infinity) }
        : { start: null, end: null },
      transports,
      warnings,
    },
    messages,
    legs,
    calls,
    retrans,
    media,
    aux,
    indicators: [],
    scenario: null,
    advice: [],
    findings,
  };

  // These three read the assembled analysis, so they run last.
  if (detectMod) {
    analysis.indicators = step('indicators', warnings, () => detectMod.detectIndicators(analysis), []) || [];
    analysis.scenario = step('scenario', warnings, () => detectMod.detectScenario(analysis), null);
  }
  // An MCP trace (AI tool-protocol traffic, no voice signalling): the voice
  // scenario classifier can only say "unknown — read it as a SIP trace", and no
  // lamp would light. Say what the capture actually is instead.
  const mcpExchanges = aux.filter((x) => x && x.protocol === 'mcp').length;
  if (mcpExchanges) {
    const mcpBad = findings.filter((f) => f && f.category === 'mcp' && (f.severity === 'crit' || f.severity === 'warn')).length;
    analysis.indicators = (analysis.indicators || []).filter((i) => i && i.key !== 'mcp').concat([{
      key: 'mcp', label: 'MCP', state: mcpBad ? 'issue' : 'on',
      detail: mcpExchanges + ' MCP exchange' + (mcpExchanges === 1 ? '' : 's') +
        ' — the Model Context Protocol: JSON-RPC between an AI client and a tool server' +
        (mcpBad ? '; ' + mcpBad + ' problem finding' + (mcpBad === 1 ? '' : 's') : '') + '.',
      evidenceMsgIds: [], evidenceCallIds: [],
    }]);
    if (!messages.length) {
      analysis.scenario = {
        primary: 'mcp',
        confidence: 0.95,
        signals: [{ name: 'mcp-only', detail: mcpExchanges + ' MCP exchanges and no SIP or H.323', weight: 0.95 }],
        detail: 'An MCP (Model Context Protocol) trace: JSON-RPC 2.0 between an AI client and a tool ' +
          'server over HTTP, with no voice signalling. Read it at three layers — HTTP (status, auth, ' +
          'Mcp-Session-Id), the session lifecycle (initialize, protocol version, expiry) and JSON-RPC ' +
          'itself (error objects versus tool results marked isError). Start with the findings, then ' +
          'select an exchange to see what it does in plain English.',
        alternatives: [],
      };
    }
  }
  // A REST / HTTP-API trace with no voice signalling and no MCP: same treatment.
  const restExchanges = aux.filter((x) => x && x.protocol === 'rest').length;
  if (restExchanges) {
    const restBad = findings.filter((f) => f && f.category === 'rest' && (f.severity === 'crit' || f.severity === 'warn')).length;
    analysis.indicators = (analysis.indicators || []).filter((i) => i && i.key !== 'rest').concat([{
      key: 'rest', label: 'REST', state: restBad ? 'issue' : 'on',
      detail: restExchanges + ' REST exchange' + (restExchanges === 1 ? '' : 's') +
        ' — HTTP API calls between two hosts' + (restBad ? '; ' + restBad + ' problem finding' + (restBad === 1 ? '' : 's') : '') + '.',
      evidenceMsgIds: [], evidenceCallIds: [],
    }]);
    if (!messages.length && !mcpExchanges) {
      analysis.scenario = {
        primary: 'rest',
        confidence: 0.95,
        signals: [{ name: 'rest-only', detail: restExchanges + ' REST exchanges and no SIP, H.323 or MCP', weight: 0.95 }],
        detail: 'A REST (HTTP API) trace: requests and responses between a client and a server, with no voice ' +
          'signalling. Read it in layers — transport/redirects, authentication, request validity (method, ' +
          'content type, body), and the server\'s answer (status, error body, latency). Start with the ' +
          'findings, then select an exchange to see what it does in plain English.',
        alternatives: [],
      };
    }
  }
  if (advisorMod) {
    const adviceOut = step('advice', warnings, () => advisorMod.buildAdvice(analysis, opts.adviceOpts || {}), { advice: [] });
    analysis.advice = (adviceOut && adviceOut.advice) || [];
  }

  return analysis;
}

module.exports = { analyzeCapture, parseInput };
