// SSRF guard for user-supplied model endpoint URLs (custom routes).
// Resolve once, check every address, then connect only to the checked address.
// Never follows redirects. Error messages carry no URL path, key or body.
import dns from 'node:dns';
import http from 'node:http';
import https from 'node:https';
import os from 'node:os';
import tls from 'node:tls';
import {BlockList, isIP} from 'node:net';
import {SERVICE_NAMES} from './model-route-core.mjs';

export class GuardError extends Error {
  constructor(code, message) { super(message || code); this.name = 'GuardError'; this.code = code; }
}

// Limits hit after the guard allowed the call: too_large, idle_timeout, first_byte_timeout, connect_timeout, timeout.
export class TransportError extends Error {
  constructor(code, message) { super(message || code); this.name = 'TransportError'; this.code = code; }
}

const ALWAYS_V4 = [['0.0.0.0', 8], ['127.0.0.0', 8], ['169.254.0.0', 16], ['100.100.100.200', 32], ['224.0.0.0', 4], ['240.0.0.0', 4], ['255.255.255.255', 32]];
// `::/96` (IPv4-compatible, includes `::` and `::1`) is loopback-equivalent or meaningless in both modes.
const ALWAYS_V6 = [['::', 96], ['fe80::', 10], ['ff00::', 8], ['fd00:ec2::254', 128], ['2001::', 32], ['2002::', 16]];
const HOSTED_V4 = [['10.0.0.0', 8], ['172.16.0.0', 12], ['192.168.0.0', 16], ['100.64.0.0', 10], ['192.0.0.0', 24], ['198.18.0.0', 15]];
const HOSTED_V6 = [['::ffff:0:0:0', 96], ['100::', 64], ['64:ff9b:1::', 48], ['fc00::', 7]];

function addSubnets(list, entries, type) { for (const [net, bits] of entries) list.addSubnet(net, bits, type); }

// Adds an IP or CIDR; throws on anything else so a bad deny list fails closed.
function addEntry(list, text) {
  const [ip, bits] = text.replace(/%[^/]*/, '').split('/'), family = isIP(ip);
  if (!family) throw Error('Invalid IP or CIDR in guard list');
  const type = family === 6 ? 'ipv6' : 'ipv4';
  if (bits === undefined) list.addAddress(ip, type);
  else if (/^\d{1,3}$/.test(bits)) list.addSubnet(ip, Number(bits), type); // out-of-range prefixes throw here too
  else throw Error('Invalid IP or CIDR in guard list');
}

// Expands an IPv6 address to 8 numeric groups (handles `::` and a dotted IPv4 tail via URL normalization).
function groups6(address) {
  let text;
  try { text = new URL(`http://[${address}]/`).hostname.slice(1, -1); } catch { return null; }
  const [head, tail] = text.includes('::') ? text.split('::') : [text, null];
  const left = head ? head.split(':') : [], right = tail ? tail.split(':') : [];
  const groups = [...left, ...Array(tail === null ? 0 : 8 - left.length - right.length).fill('0'), ...right].map(part => parseInt(part, 16));
  return groups.length === 8 && groups.every(n => n >= 0 && n <= 0xffff) ? groups : null;
}

// IPv4-mapped (::ffff:a.b.c.d) and NAT64 (64:ff9b::/96) carry an IPv4 address; Node's BlockList
// can't be trusted with mapped ranges, so decode them and check as IPv4.
function embeddedIPv4(groups) {
  const zero = (from, to) => groups.slice(from, to).every(n => n === 0);
  const mapped = zero(0, 5) && groups[5] === 0xffff, nat64 = groups[0] === 0x64 && groups[1] === 0xff9b && zero(2, 6);
  return mapped || nat64 ? [groups[6] >> 8, groups[6] & 255, groups[7] >> 8, groups[7] & 255].join('.') : null;
}

// Returns [address, 'ipv4'|'ipv6'] in the form the block lists should see, or null if unparseable.
function normalize(address) {
  const family = isIP(address);
  if (family === 4) return [address, 'ipv4'];
  if (family !== 6) return null;
  const groups = groups6(address);
  if (!groups) return null;
  const v4 = embeddedIPv4(groups);
  return v4 ? [v4, 'ipv4'] : [groups.map(n => n.toString(16)).join(':'), 'ipv6'];
}

function parseTarget(target) {
  let url;
  try { url = new URL(target); } catch { throw new GuardError('invalid_url', 'Invalid endpoint URL'); }
  if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password || !url.hostname) throw new GuardError('invalid_url', 'Invalid endpoint URL');
  return url;
}

const bareHost = url => url.hostname.replace(/^\[(.*)\]$/, '$1');

// `native`: the caller runs directly on the user's PC (desktop Sidecar), not in a container. Loopback,
// private and own-interface addresses are then allowed, except on `deniedPorts` (the workspace's
// published ports, e.g. the engine/access proxy) where loopback and own-interface addresses are refused.
export function createEgressGuard({allowPrivate = false, native = false, deniedPorts = [], denyHosts = '', proxy = null, lookup = dns.promises.lookup,
  interfaces = os.networkInterfaces, extraAllow = [], tlsOptions = {}, connectMs = 10_000} = {}) {
  // extraAllow and tlsOptions ({ca}) exist for tests only; production never sets them.
  const denied = new Set((Array.isArray(deniedPorts) ? deniedPorts : []).map(Number).filter(port => Number.isInteger(port) && port > 0 && port < 65536));
  const always = new BlockList(), hosted = new BlockList(), own = new BlockList();
  addSubnets(always, ALWAYS_V4, 'ipv4');
  addSubnets(always, ALWAYS_V6, 'ipv6');
  always.addAddress('127.0.0.11', 'ipv4');
  addSubnets(hosted, HOSTED_V4, 'ipv4');
  addSubnets(hosted, HOSTED_V6, 'ipv6');
  for (const entry of String(denyHosts || '').split(',').map(s => s.trim()).filter(Boolean)) addEntry(hosted, entry);
  for (const list of Object.values(interfaces() || {})) for (const nic of list || []) if (nic?.cidr) addEntry(own, nic.cidr);
  const allowed = new Set(extraAllow.map(normalize).filter(Boolean).map(([ip]) => ip));
  let proxyUrl = null;
  if (proxy) {
    proxyUrl = new URL(proxy);
    if (proxyUrl.protocol !== 'http:') throw Error('Egress proxy must be an http:// URL');
  }

  async function hostGateway() {
    try {
      const list = await lookup('host.docker.internal', {all: true});
      return new Set((Array.isArray(list) ? list : [list]).map(entry => normalize(entry.address)).filter(Boolean).map(([ip]) => ip));
    } catch { return new Set(); }
  }

  async function isBlocked(address, port) {
    const norm = normalize(address);
    if (!norm) return true;
    const [ip, type] = norm;
    if (allowed.has(ip)) return false;
    if (native) {
      const loopback = type === 'ipv4' ? ip.startsWith('127.') : ip === '0:0:0:0:0:0:0:1';
      if (loopback) return denied.has(port);
      if (always.check(ip, type)) return true;
      return own.check(ip, type) ? denied.has(port) : false;
    }
    if (always.check(ip, type)) return true;
    if (!allowPrivate) return hosted.check(ip, type) || own.check(ip, type);
    return own.check(ip, type) && !(await hostGateway()).has(ip);
  }

  async function resolveUrl(url) {
    const host = bareHost(url).toLowerCase().replace(/\.$/, '');
    if (SERVICE_NAMES.includes(host)) throw new GuardError('blocked', 'Endpoint host is not allowed');
    let records;
    if (isIP(host)) records = [{address: host, family: isIP(host)}];
    else {
      try { records = await lookup(host, {all: true, verbatim: true}); } catch { throw new GuardError('dns', `Could not resolve ${host}`); }
      records = Array.isArray(records) ? records : [records];
      if (!records.length) throw new GuardError('dns', `Could not resolve ${host}`);
    }
    // Every record must pass: one private answer refuses the whole name.
    const port = Number(url.port) || (url.protocol === 'https:' ? 443 : 80);
    for (const record of records) if (await isBlocked(record.address, port)) throw new GuardError('blocked', `Endpoint ${host} resolves to a blocked address`);
    const {address} = records[0];
    return {url, address, family: isIP(address)};
  }

  const resolve = async target => resolveUrl(parseTarget(target));

  // CONNECT to the checked IP through the proxy, then TLS to the endpoint with SNI = hostname.
  // On timeout or failure everything opened so far is destroyed.
  function tunnel(url, pinned) {
    return new Promise((done, fail) => {
      let connect, raw, secure, settled = false;
      const failWith = error => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        for (const handle of [secure, raw, connect]) handle?.destroy();
        fail(error);
      };
      // Before the proxy answers it's a proxy problem; after, the target (TLS) is stalling.
      const timer = setTimeout(() => failWith(raw ? new TransportError('connect_timeout', 'Endpoint TLS connect timed out') : new GuardError('proxy', 'Proxy connect timed out')), connectMs);
      const port = Number(url.port) || 443, authority = `${pinned.family === 6 ? `[${pinned.address}]` : pinned.address}:${port}`;
      const headers = {host: authority};
      if (proxyUrl.username) headers['proxy-authorization'] = `Basic ${Buffer.from(`${decodeURIComponent(proxyUrl.username)}:${decodeURIComponent(proxyUrl.password)}`).toString('base64')}`;
      connect = http.request({host: bareHost(proxyUrl), port: Number(proxyUrl.port) || 80, method: 'CONNECT', path: authority, headers, agent: false});
      connect.once('connect', (res, socket, head) => {
        raw = socket;
        raw.on('error', () => {}); // surfaced through `secure`
        if (res.statusCode !== 200) { failWith(new GuardError('proxy', `Proxy refused the tunnel (${res.statusCode})`)); return; }
        if (head?.length) socket.unshift(head);
        const hostname = bareHost(url);
        secure = tls.connect({...tlsOptions, socket, host: hostname, servername: isIP(hostname) ? undefined : hostname, ALPNProtocols: ['http/1.1']});
        secure.on('error', failWith); // after success this is a no-op; the request's own listener reports it
        secure.once('secureConnect', () => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          done(secure);
        });
      });
      connect.on('error', error => failWith(new GuardError('proxy', `Proxy connection failed: ${error.code || error.message}`)));
      connect.end();
    });
  }

  async function request(target, {method = 'POST', headers = {}, body = null, firstByteMs = 300_000, idleMs = 120_000, maxBytes = 32 * 1024 * 1024} = {}) {
    const url = parseTarget(target);
    if (proxyUrl && url.protocol !== 'https:') throw new GuardError('proxy', 'Only https endpoints can be used through the egress proxy');
    const pinned = await resolveUrl(url);
    const hostname = bareHost(url), https_ = url.protocol === 'https:';
    const outHeaders = Object.fromEntries(Object.entries(headers).filter(([name]) => name.toLowerCase() !== 'host'));
    outHeaders.host = url.host;
    const timers = [];
    const clearTimers = () => { for (const timer of timers) clearTimeout(timer); timers.length = 0; };

    const tunnelSocket = proxyUrl ? await tunnel(url, pinned) : null;

    return new Promise((done, fail) => {
      let settled = false;
      const settle = (fn, value) => { if (!settled) { settled = true; clearTimers(); fn(value); } };
      const options = {method, path: url.pathname + url.search, headers: outHeaders};
      let req;
      // No `agent` here: with any agent (even `agent: false`) Node ignores createConnection and dials (and resolves) again.
      if (tunnelSocket) req = https.request({...options, host: hostname, port: Number(url.port) || 443, createConnection: () => tunnelSocket});
      else {
        // Pinned lookup: the socket can only ever connect to the address checked above.
        const pin = (host, opts, cb) => (opts?.all ? cb(null, [{address: pinned.address, family: pinned.family}]) : cb(null, pinned.address, pinned.family));
        // agent: false = a fresh socket, never a pooled one from another guard or pin.
        req = (https_ ? https : http).request({...options, agent: false, hostname, port: Number(url.port) || (https_ ? 443 : 80), lookup: pin,
          ...(https_ ? {...tlsOptions, ...(isIP(hostname) ? {} : {servername: hostname})} : {})});
        timers.push(setTimeout(() => req.destroy(new TransportError('connect_timeout', 'Endpoint connect timed out')), connectMs));
        req.once('socket', socket => socket.once(https_ ? 'secureConnect' : 'connect', () => clearTimeout(timers[0])));
      }
      if (firstByteMs) timers.push(setTimeout(() => req.destroy(new TransportError('first_byte_timeout', 'Endpoint sent no response in time')), firstByteMs));
      req.on('error', error => settle(fail, error)); // `on`, not `once`: a late socket error must never go unhandled.
      req.once('response', res => {
        let bytes = 0;
        const push = res.push.bind(res);
        // The http parser feeds body bytes through push(); cut the stream once it passes the cap.
        res.push = (chunk, encoding) => {
          if (chunk && (bytes += chunk.length) > maxBytes) { res.destroy(new TransportError('too_large', 'Endpoint response too large')); return false; }
          return push(chunk, encoding);
        };
        const socket = res.socket, onIdle = () => res.destroy(new TransportError('idle_timeout', 'Endpoint stream went idle'));
        socket.setTimeout(idleMs, onIdle);
        res.once('close', () => { socket.setTimeout(0); socket.removeListener('timeout', onIdle); });
        settle(done, res);
      });
      req.end(body ?? undefined);
    });
  }

  async function fetch(target, {method = 'GET', headers = {}, body = null, timeoutMs = 30_000, maxBytes = 32 * 1024 * 1024} = {}) {
    const deadline = Date.now() + timeoutMs;
    const res = await request(target, {method, headers, body, firstByteMs: timeoutMs, idleMs: timeoutMs, maxBytes});
    const timer = setTimeout(() => res.destroy(new TransportError('timeout', 'Endpoint request timed out')), Math.max(0, deadline - Date.now()));
    try {
      const chunks = [];
      for await (const chunk of res) chunks.push(chunk);
      return {status: res.statusCode, body: Buffer.concat(chunks)};
    } finally { clearTimeout(timer); }
  }

  return {resolve, request, fetch};
}
