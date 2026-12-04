// Workspace model-route settings: save, test and remove the user's own provider
// API key. Keys are encrypted at rest and never returned or logged.
import {existsSync, readFileSync} from 'node:fs';
import {join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {
  loadRegistry, loadFilter, modelAllowed, validateKey, validateModelId, readMasterKey, normalizeKey,
  encryptKey, decryptKey, modelIds, SOURCES, STATS_FILE,
  readRoutes, writeRoutes, newRouteId, publicRoutes, MAX_ROUTES, ROUTE_ID,
  CUSTOM_ID, MAX_CUSTOM_ROUTES, validateCustomUrl, validateCustomKey, loadCustomSwitch, customHost,
} from './model-route-core.mjs';
import {createEgressGuard} from './egress-guard.mjs';

const here = fileURLToPath(new URL('.', import.meta.url));
class RouteError extends Error { constructor(status, code, message) { super(message); this.status = status; this.code = code; } }
const fail = (code, message, status = 400) => { throw new RouteError(status, code, message); };
// One answer for every failure to reach a custom endpoint (refused, timeout, DNS, blocked address),
// so the API can't be used to map which internal hosts exist.
const unreachable = () => fail('endpoint_unreachable', 'The endpoint couldn\'t be reached.', 502);
const CUSTOM_LIMIT = 10, CUSTOM_WINDOW_MS = 600_000, CUSTOM_TIMEOUT_MS = 20000;

export function createModelRouteHandler(config, json, deps = {}) {
  const fetchImpl = deps.fetch || globalThis.fetch;
  const now = deps.now || Date.now;
  let guard = deps.guard || null;
  const customHits = [];
  const providersFile = config.modelProvidersFile || join(here, 'model-providers.json');
  const filterFile = config.modelFilterFile || join(here, 'model-filter.json');

  async function readBody(req) {
    const chunks = []; let bytes = 0;
    for await (const chunk of req) { bytes += chunk.length; if (bytes > 8192) fail('request_too_large', 'Request too large', 413); chunks.push(chunk); }
    let value;
    try { value = bytes ? JSON.parse(Buffer.concat(chunks).toString('utf8')) : {}; } catch { fail('invalid_request', 'Invalid request'); }
    if (!value || typeof value !== 'object' || Array.isArray(value)) fail('invalid_request', 'Invalid request');
    return value;
  }
  function provider(registry, id) {
    const entry = registry.get(id);
    if (!entry?.enabled) fail('unknown_provider', 'Choose a provider from the list.');
    return entry;
  }
  function checkKey(entry, key) {
    const result = validateKey(entry, key);
    if (!result.ok) fail(result.code, result.code === 'subscription_token' ? 'API keys only. Subscriptions can\'t be used.' : 'This does not look like an API key for that provider.');
  }
  function checkModel(filter, entry, model) {
    if (!validateModelId(model)) fail('invalid_model', 'Enter a valid model name.');
    if (!modelAllowed(filter, entry.id, model)) fail('model_not_allowed', 'Ghost Wire doesn\'t allow this model.');
  }
  async function testCall(entry, model, key) {
    let response;
    try {
      response = await fetchImpl(entry.base_url + '/chat/completions', {method: 'POST', redirect: 'error', signal: AbortSignal.timeout(20000),
        headers: {authorization: 'Bearer ' + key, 'content-type': 'application/json'},
        body: JSON.stringify({model, messages: [{role: 'user', content: 'Reply with OK.'}], stream: false})});
    } catch { fail('provider_unavailable', 'The provider couldn\'t be reached. Try again.', 502); }
    await response.body?.cancel().catch(() => {});
    if (response.ok) return;
    if (response.status === 401 || response.status === 403) fail('key_rejected', 'The provider rejected this key.');
    if (response.status === 429) fail('quota', 'Your provider account is out of quota.');
    if ([400, 404, 422].includes(response.status)) fail('model_unavailable', 'This model isn\'t available for your key.');
    fail('provider_unavailable', 'The provider couldn\'t be reached. Try again.', 502);
  }
  async function listModels(entry, key, filter) {
    try {
      const headers = entry.models_auth === 'anthropic' ? {'x-api-key': key, 'anthropic-version': '2023-06-01'} : {authorization: 'Bearer ' + key};
      const response = await fetchImpl(entry.base_url + '/models', {headers, redirect: 'error', signal: AbortSignal.timeout(15000)});
      if (!response.ok) { await response.body?.cancel().catch(() => {}); return {models: [], listing: 'unavailable'}; }
      const chunks = []; let bytes = 0;
      for await (const chunk of response.body) {
        bytes += chunk.length;
        if (bytes > 5 * 1024 * 1024) { await response.body.cancel().catch(() => {}); return {models: [], listing: 'unavailable'}; }
        chunks.push(chunk);
      }
      const raw = JSON.parse(Buffer.concat(chunks).toString('utf8')), list = Array.isArray(raw) ? raw : raw?.data || [];
      const context = new Map(list.map(item => [item?.id, Number(item?.context_length ?? item?.context_window) || undefined]));
      return {models: modelIds(raw).filter(id => modelAllowed(filter, entry.id, id, context.get(id)))};
    } catch { return {models: [], listing: 'unavailable'}; }
  }
  function readStats(dir) {
    try { return JSON.parse(readFileSync(join(dir, STATS_FILE), 'utf8')); } catch { return null; }
  }
  function unreadable(keyFile, route) {
    if (!route?.key_enc) return false;
    try { decryptKey(readMasterKey(keyFile), route.key_enc); return false; } catch { return true; }
  }
  // Legacy single-route view: the default route (or, when Ghost Wire is the default, the first saved key).
  function view(dir, keyFile) {
    const store = readRoutes(dir);
    const chosen = store.routes.find(route => route.id === store.default_id), shown = chosen || store.routes[0];
    const source = !chosen ? 'ghostwire' : chosen.fallback ? 'user-then-ghostwire' : 'user';
    return {configured: Boolean(shown), source, provider: shown?.provider || null, model: shown?.model || null,
      key_last4: shown?.key_last4 || null, key_unreadable: unreadable(keyFile, shown), stats: readStats(dir), mode: config.workspaceMode || 'premium'};
  }
  function routesView(dir, keyFile) {
    const store = readRoutes(dir), result = publicRoutes(store);
    result.routes = result.routes.map(route => ({...route, key_unreadable: unreadable(keyFile, store.routes.find(r => r.id === route.id))}));
    return {...result, stats: readStats(dir), mode: config.workspaceMode || 'premium'};
  }
  const cleanLabel = (value, fallback) => (typeof value === 'string' && value.trim() ? value.trim().slice(0, 60) : fallback);
  // Test (when needed) then encrypt; returns the stored fields.
  async function prepareKey(registry, filter, keyFile, {provider: providerId, model, key}, existing) {
    const entry = provider(registry, providerId); checkModel(filter, entry, model);
    const master = readMasterKey(keyFile);
    let plain = key, keyEnc;
    if (plain === undefined && existing?.key_enc && existing.provider === entry.id) {
      try { plain = decryptKey(master, existing.key_enc); keyEnc = existing.key_enc; } catch { plain = undefined; }
    }
    checkKey(entry, plain);
    if (!keyEnc || existing.model !== model) await testCall(entry, model, plain);
    return {entry, key_enc: keyEnc || encryptKey(master, plain), key_last4: plain.slice(-4)};
  }
  // ---- custom endpoints: every check runs before any outbound call ----
  function customEnabled() {
    try { return loadCustomSwitch(providersFile); } catch { return false; }
  }
  function customGate() {
    if (!customEnabled()) fail('custom_disabled', 'Custom endpoints are turned off.', 403);
    if (config.modelRouteCustom !== true) fail('custom_unavailable', 'This workspace needs an update before custom endpoints work.', 503);
  }
  function customUrl(value) {
    const result = validateCustomUrl(value, {allowPrivate: config.customAllowPrivate === true, native: native()});
    if (result.ok) return result;
    if (result.code === 'not_public') fail('not_public', 'Hosted workspaces can only use public https endpoints.');
    fail('invalid_url', 'Enter a valid endpoint URL.');
  }
  function customKey(key) {
    const result = validateCustomKey(key);
    if (!result.ok) fail(result.code, result.code === 'subscription_token' ? 'API keys only. Subscriptions can\'t be used.' : 'This does not look like an API key.');
  }
  const customEntry = {id: CUSTOM_ID};
  // Desktop Sidecar: this handler runs on the user's PC, so it dials the typed host directly
  // but must never reach the workspace's own published ports (engine/access, plus any configured).
  const native = () => config.customNative === true && config.customAllowPrivate === true;
  function deniedLocalPorts() {
    const ports = Array.isArray(config.customDeniedLocalPorts) ? [...config.customDeniedLocalPorts] : [];
    try { const engine = new URL(config.engineUrl); ports.push(Number(engine.port) || (engine.protocol === 'https:' ? 443 : 80)); } catch {}
    return ports;
  }
  // Sliding window over every custom outbound call made through this workspace's handler.
  function customRateLimit() {
    const time = now();
    while (customHits.length && customHits[0] <= time - CUSTOM_WINDOW_MS) customHits.shift();
    if (customHits.length >= CUSTOM_LIMIT) fail('rate_limited', 'Too many endpoint checks. Wait a few minutes and try again.', 429);
    customHits.push(time);
  }
  async function guardedFetch(url, options) {
    try {
      guard ||= createEgressGuard({allowPrivate: config.customAllowPrivate === true, native: native(), deniedPorts: native() ? deniedLocalPorts() : [],
        denyHosts: config.customDenyHosts || '', proxy: config.customProxy || null});
      return await guard.fetch(url, {timeoutMs: CUSTOM_TIMEOUT_MS, ...options});
    } catch (error) {
      if (error?.name === 'TransportError' && error.code === 'too_large') return {status: 0, tooLarge: true};
      unreachable();
    }
  }
  const customAuth = key => (key ? {authorization: 'Bearer ' + key} : {});
  async function customTest(target, model, key) {
    customRateLimit();
    const response = await guardedFetch(target + '/chat/completions', {method: 'POST', maxBytes: 1024 * 1024,
      headers: {...customAuth(key), 'content-type': 'application/json'},
      body: JSON.stringify({model, messages: [{role: 'user', content: 'Reply with OK.'}], stream: false})});
    if (response.tooLarge) unreachable();
    if (response.status >= 200 && response.status < 300) return;
    if (response.status === 401 || response.status === 403) fail('key_rejected', 'The endpoint rejected this key.');
    if (response.status === 429) fail('quota', 'Your provider account is out of quota.');
    if ([400, 404, 422].includes(response.status)) fail('model_unavailable', 'This model isn\'t available for your key.');
    unreachable();
  }
  async function customModels(target, key, filter) {
    customRateLimit();
    const response = await guardedFetch(target + '/models', {headers: customAuth(key), maxBytes: 2 * 1024 * 1024});
    if (response.status === 401 || response.status === 403) fail('key_rejected', 'The endpoint rejected this key.');
    if (response.tooLarge || response.status < 200 || response.status >= 300) return {models: [], listing: 'unavailable'};
    try {
      const raw = JSON.parse(response.body.toString('utf8')), list = Array.isArray(raw) ? raw : raw?.data || [];
      const context = new Map((Array.isArray(list) ? list : []).map(item => [item?.id, Number(item?.context_length ?? item?.context_window) || undefined]));
      return {models: modelIds(raw).filter(id => modelAllowed(filter, CUSTOM_ID, id, context.get(id)))};
    } catch { return {models: [], listing: 'unavailable'}; }
  }
  const originOf = value => { try { return new URL(value).origin; } catch { return null; } };
  const customCount = store => store.routes.filter(route => route.provider === CUSTOM_ID).length;
  const tooMany = () => fail('too_many_routes', 'You can save up to ' + MAX_ROUTES + ' keys. Remove one first.', 409);

  return async (req, res) => {
    const path = req.url.split('?')[0];
    if (path !== '/engine/model-route' && !path.startsWith('/engine/model-route/')) return false;
    try {
      if (!config.hostedWorkspace || req.headers['x-ghostwire-mode'] !== (config.workspaceMode || 'premium')) fail('forbidden', 'Workspace access is unavailable', 403);
      const dir = config.modelRouteDir, keyFile = config.modelRouteKeyFile;
      if (!dir || !keyFile || !existsSync(dir) || !existsSync(keyFile)) fail('model_route_unavailable', 'Your workspace needs an update before you can add your own key.', 503);
      const sub = path.slice('/engine/model-route'.length), method = req.method;
      const body = ['POST', 'PUT'].includes(method) ? await readBody(req) : {};
      if (Object.hasOwn(body, 'key')) body.key = normalizeKey(body.key);
      if (Object.hasOwn(body, 'base_url')) fail('base_url_not_allowed', 'Custom provider URLs are not allowed.');
      const registry = loadRegistry(providersFile), filter = loadFilter(filterFile);
      if (method === 'GET' && sub === '/providers') return json(res, 200, {providers: [...registry.values()].filter(p => p.enabled).map(p => ({id: p.id, name: p.name})),
        custom: {enabled: customEnabled() && config.modelRouteCustom === true, allow_private: config.customAllowPrivate === true, native: native()}}), true;
      const custom = body.provider === CUSTOM_ID, customKeyOf = value => (value === undefined ? '' : value);
      if (custom && method === 'POST' && sub === '/models') {
        customGate(); const {target} = customUrl(body.custom?.base_url); const key = customKeyOf(body.key); customKey(key);
        return json(res, 200, await customModels(target, key, filter)), true;
      }
      if (custom && method === 'POST' && sub === '/test') {
        customGate(); const {target} = customUrl(body.custom?.base_url); const key = customKeyOf(body.key); customKey(key); checkModel(filter, customEntry, body.model);
        await customTest(target, body.model, key);
        return json(res, 200, {ok: true}), true;
      }
      if (method === 'POST' && sub === '/models') {
        const entry = provider(registry, body.provider); checkKey(entry, body.key);
        return json(res, 200, await listModels(entry, body.key, filter)), true;
      }
      if (method === 'POST' && sub === '/test') {
        const entry = provider(registry, body.provider); checkModel(filter, entry, body.model); checkKey(entry, body.key);
        await testCall(entry, body.model, body.key);
        return json(res, 200, {ok: true}), true;
      }
      if (sub === '/routes' || sub.startsWith('/routes/') || sub === '/default') {
        const store = readRoutes(dir);
        const id = sub.startsWith('/routes/') ? sub.slice('/routes/'.length) : null;
        if (sub === '/routes' && method === 'GET') return json(res, 200, routesView(dir, keyFile)), true;
        if (sub === '/routes' && method === 'POST') {
          if (custom) customGate();
          if (store.routes.length >= MAX_ROUTES) tooMany();
          if (custom) {
            const {url, target} = customUrl(body.custom?.base_url); const key = customKeyOf(body.key); customKey(key); checkModel(filter, customEntry, body.model);
            if (customCount(store) >= MAX_CUSTOM_ROUTES) fail('too_many_custom', 'You can save up to ' + MAX_CUSTOM_ROUTES + ' custom endpoints. Remove one first.', 409);
            const master = readMasterKey(keyFile);
            await customTest(target, body.model, key);
            const route = {id: newRouteId(), label: cleanLabel(body.label, customHost(url) + ' · ' + body.model), provider: CUSTOM_ID, model: body.model, custom: {base_url: url},
              key_enc: encryptKey(master, key), key_last4: key.slice(-4), fallback: body.fallback !== false, updated_at: Date.now()};
            store.routes.push(route);
            if (store.routes.length === 1) store.default_id = route.id;
            writeRoutes(dir, store);
            return json(res, 200, {route: publicRoutes({default_id: store.default_id, routes: [route]}).routes[0], default_id: store.default_id}), true;
          }
          const prepared = await prepareKey(registry, filter, keyFile, body, null);
          const route = {id: newRouteId(), label: cleanLabel(body.label, prepared.entry.name + ' · ' + body.model), provider: prepared.entry.id, model: body.model,
            key_enc: prepared.key_enc, key_last4: prepared.key_last4, fallback: body.fallback !== false, updated_at: Date.now()};
          store.routes.push(route);
          if (store.routes.length === 1) store.default_id = route.id;
          writeRoutes(dir, store);
          return json(res, 200, {route: publicRoutes({default_id: store.default_id, routes: [route]}).routes[0], default_id: store.default_id}), true;
        }
        if (id !== null) {
          if (!ROUTE_ID.test(id)) fail('not_found', 'Not found', 404);
          const index = store.routes.findIndex(route => route.id === id);
          if (index < 0) fail('not_found', 'That key was not found.', 404);
          if (method === 'DELETE') {
            store.routes.splice(index, 1);
            if (store.default_id === id) store.default_id = 'ghostwire';
            writeRoutes(dir, store);
            return json(res, 200, routesView(dir, keyFile)), true;
          }
          if (method === 'PUT') {
            const current = store.routes[index];
            const next = {...current, label: cleanLabel(body.label, current.label), fallback: typeof body.fallback === 'boolean' ? body.fallback : current.fallback};
            if (current.provider === CUSTOM_ID) {
              customGate();
              // The stored URL is re-validated too: its rules (and the call target) depend on this workspace's mode.
              const {url, target} = customUrl(body.custom?.base_url !== undefined ? body.custom.base_url : current.custom?.base_url);
              const model = body.model ?? current.model;
              if (url !== current.custom?.base_url || body.key !== undefined || model !== current.model) {
                // The stored key only ever goes back to the origin it was saved for (scheme, host, port).
                if (body.key === undefined && originOf(url) !== originOf(current.custom?.base_url)) fail('key_required', 'Enter the API key again for the new endpoint.');
                const master = readMasterKey(keyFile);
                let key = body.key;
                if (key === undefined) { try { key = decryptKey(master, current.key_enc); } catch { key = undefined; } }
                customKey(key); checkModel(filter, customEntry, model);
                await customTest(target, model, key);
                Object.assign(next, {model, custom: {base_url: url}, key_enc: body.key === undefined ? current.key_enc : encryptKey(master, key), key_last4: key.slice(-4)});
              }
            } else if (body.key !== undefined || (body.model !== undefined && body.model !== current.model)) {
              const prepared = await prepareKey(registry, filter, keyFile, {provider: current.provider, model: body.model ?? current.model, key: body.key}, current);
              Object.assign(next, {model: body.model ?? current.model, key_enc: prepared.key_enc, key_last4: prepared.key_last4});
            }
            next.updated_at = Date.now();
            store.routes[index] = next;
            writeRoutes(dir, store);
            return json(res, 200, routesView(dir, keyFile)), true;
          }
        }
        if (sub === '/default' && method === 'PUT') {
          if (body.id !== 'ghostwire' && !store.routes.some(route => route.id === body.id)) fail('not_found', 'That key was not found.', 404);
          store.default_id = body.id;
          writeRoutes(dir, store);
          return json(res, 200, routesView(dir, keyFile)), true;
        }
        fail('not_found', 'Not found', 405);
      }
      if (sub !== '') fail('not_found', 'Not found', 404);
      if (method === 'GET') return json(res, 200, view(dir, keyFile)), true;
      const store = readRoutes(dir);
      const chosen = store.routes.find(route => route.id === store.default_id);
      if (method === 'DELETE') {
        const target = chosen || store.routes[0];
        if (target) store.routes = store.routes.filter(route => route !== target);
        store.default_id = 'ghostwire';
        writeRoutes(dir, store);
        return json(res, 200, {configured: false, source: 'ghostwire'}), true;
      }
      if (method !== 'PUT') fail('not_found', 'Not found', 405);
      if (!SOURCES.includes(body.source)) fail('invalid_source', 'Choose a model source.');
      if (body.source === 'ghostwire') {
        store.default_id = 'ghostwire';
        writeRoutes(dir, store);
        return json(res, 200, view(dir, keyFile)), true;
      }
      // Legacy save: update the default (or the key for the same provider), else add a new default.
      const existing = chosen || store.routes.find(route => route.provider === body.provider) || null;
      if (!existing && store.routes.length >= MAX_ROUTES) tooMany();
      const sameProvider = existing && existing.provider === body.provider ? existing : null;
      const prepared = await prepareKey(registry, filter, keyFile, body, sameProvider);
      const route = {id: existing?.id || newRouteId(), label: sameProvider ? existing.label : prepared.entry.name + ' · ' + body.model,
        provider: prepared.entry.id, model: body.model, key_enc: prepared.key_enc, key_last4: prepared.key_last4, fallback: body.source === 'user-then-ghostwire', updated_at: Date.now()};
      store.routes = existing ? store.routes.map(r => (r.id === existing.id ? route : r)) : [...store.routes, route];
      store.default_id = route.id;
      writeRoutes(dir, store);
      return json(res, 200, view(dir, keyFile)), true;
    } catch (error) {
      if (error instanceof RouteError) json(res, error.status, {error: error.message, code: error.code});
      else json(res, 503, {error: 'Model settings are unavailable. Try again.', code: 'unavailable'});
      return true;
    }
  };
}
