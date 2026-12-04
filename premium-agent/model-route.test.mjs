import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import {mkdtempSync, mkdirSync, writeFileSync, readFileSync, existsSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {randomBytes} from 'node:crypto';
import {once} from 'node:events';
import {createModelRouteHandler} from './model-route.mjs';
import {createPremiumAgent} from './server.mjs';
import {ROUTE_FILE, STATS_FILE, readMasterKey, decryptKey} from './model-route-core.mjs';

const OPENAI_KEY = 'sk-proj-' + 'a'.repeat(40), ANTHROPIC_KEY = 'sk-ant-api03-' + 'b'.repeat(40);
const json = (res, code, data) => { res.writeHead(code, {'content-type': 'application/json'}); res.end(JSON.stringify(data)); };

async function setup({reply = () => new Response('{}', {status: 200}), withDir = true, mode = 'api', extra = {}, deps = {}} = {}) {
  const root = mkdtempSync(join(tmpdir(), 'route-gw-'));
  const modelRouteDir = join(root, 'model-route'), modelRouteKeyFile = join(root, 'model-route.key');
  if (withDir) { mkdirSync(modelRouteDir); writeFileSync(modelRouteKeyFile, randomBytes(32).toString('base64')); }
  const calls = [];
  const fetch = async (url, init = {}) => { calls.push({url: String(url), init}); return reply(String(url), init); };
  const handler = createModelRouteHandler({hostedWorkspace: true, workspaceMode: mode, ...(withDir ? {modelRouteDir, modelRouteKeyFile} : {}), ...extra}, json, {fetch, ...deps});
  const server = http.createServer(async (req, res) => { if (!(await handler(req, res))) json(res, 418, {unhandled: true}); });
  server.listen(0, '127.0.0.1'); await once(server, 'listening');
  const base = `http://127.0.0.1:${server.address().port}`;
  const call = (method, path, body, headers = {}) => fetch_(base + '/engine/model-route' + path, method, body, {'x-ghostwire-mode': mode, ...headers});
  return {server, base, call, calls, modelRouteDir, modelRouteKeyFile, close: () => server.close()};
}
const fetch_ = (url, method, body, headers) => globalThis.fetch(url, {method, headers: {'content-type': 'application/json', ...headers}, body: body === undefined ? undefined : typeof body === 'string' ? body : JSON.stringify(body)});
const save = (s, body) => s.call('PUT', '', {source: 'user-then-ghostwire', provider: 'openai', model: 'gpt-5', key: OPENAI_KEY, ...body});

test('requires the workspace mode header and ignores other paths', async t => {
  const s = await setup(); t.after(s.close);
  assert.equal((await s.call('GET', '', undefined, {'x-ghostwire-mode': 'premium'})).status, 403);
  const other = await fetch_(s.base + '/engine/tasks', 'GET', undefined, {'x-ghostwire-mode': 'api'});
  assert.equal(other.status, 418);
});

test('missing route dir returns 503 model_route_unavailable', async t => {
  const s = await setup({withDir: false}); t.after(s.close);
  const response = await s.call('GET', '');
  assert.equal(response.status, 503);
  assert.equal((await response.json()).code, 'model_route_unavailable');
});

test('lists enabled providers without secrets', async t => {
  const s = await setup(); t.after(s.close);
  const {providers} = await (await s.call('GET', '/providers')).json();
  assert.equal(providers.length, 9);
  assert.deepEqual(Object.keys(providers[0]).sort(), ['id', 'name']);
});

test('rejects custom URLs, unknown providers, bad or filtered models and subscription tokens', async t => {
  const s = await setup(); t.after(s.close);
  const cases = [
    [{base_url: 'https://evil.example'}, 'base_url_not_allowed'],
    [{provider: 'nope'}, 'unknown_provider'],
    [{model: 'bad model'}, 'invalid_model'],
    [{model: 'text-embedding-3-large'}, 'model_not_allowed'],
    [{provider: 'anthropic', model: 'claude-opus-4-8', key: 'sk-ant-oat01-' + 'c'.repeat(40)}, 'subscription_token'],
    [{key: 'short'}, 'invalid_key_format'],
    [{source: 'everything'}, 'invalid_source'],
  ];
  for (const [body, code] of cases) {
    const response = await save(s, body);
    assert.equal(response.status, 400, code);
    assert.equal((await response.json()).code, code);
  }
  assert.equal(s.calls.length, 0);
  assert.equal(existsSync(join(s.modelRouteDir, ROUTE_FILE)), false);
});

test('saves a tested key encrypted and never returns it', async t => {
  const s = await setup(); t.after(s.close);
  const response = await save(s);
  assert.equal(response.status, 200);
  const text = await response.text();
  assert.ok(!text.includes(OPENAI_KEY));
  const body = JSON.parse(text);
  assert.equal(body.configured, true);
  assert.equal(body.key_last4, 'aaaa');
  assert.equal(body.source, 'user-then-ghostwire');
  assert.equal(s.calls[0].url, 'https://api.openai.com/v1/chat/completions');
  assert.equal(s.calls[0].init.headers.authorization, 'Bearer ' + OPENAI_KEY);
  assert.equal(JSON.parse(s.calls[0].init.body).model, 'gpt-5');
  const file = readFileSync(join(s.modelRouteDir, ROUTE_FILE), 'utf8');
  assert.ok(!file.includes(OPENAI_KEY));
  assert.equal(decryptKey(readMasterKey(s.modelRouteKeyFile), JSON.parse(file).key_enc), OPENAI_KEY);
  const fetched = await (await s.call('GET', '')).text();
  assert.ok(!fetched.includes(OPENAI_KEY) && !fetched.includes('key_enc'));
});

for (const [status, code, http_] of [[401, 'key_rejected', 400], [403, 'key_rejected', 400], [404, 'model_unavailable', 400], [429, 'quota', 400], [500, 'provider_unavailable', 502]]) {
  test(`provider ${status} maps to ${code} and saves nothing`, async t => {
    const s = await setup({reply: () => new Response('{}', {status})}); t.after(s.close);
    const response = await save(s);
    assert.equal(response.status, http_);
    assert.equal((await response.json()).code, code);
    assert.equal(existsSync(join(s.modelRouteDir, ROUTE_FILE)), false);
  });
}

test('network failure maps to provider_unavailable', async t => {
  const s = await setup({reply: () => { throw Error('down'); }}); t.after(s.close);
  const response = await save(s);
  assert.equal(response.status, 502);
  assert.equal((await response.json()).code, 'provider_unavailable');
});

test('changing only the source reuses the stored key without a test call', async t => {
  const s = await setup(); t.after(s.close);
  await save(s);
  const before = JSON.parse(readFileSync(join(s.modelRouteDir, ROUTE_FILE), 'utf8')).key_enc;
  const response = await s.call('PUT', '', {source: 'user', provider: 'openai', model: 'gpt-5'});
  assert.equal(response.status, 200);
  assert.equal(s.calls.length, 1);
  const stored = JSON.parse(readFileSync(join(s.modelRouteDir, ROUTE_FILE), 'utf8'));
  assert.equal(stored.source, 'user');
  assert.equal(stored.key_enc, before);
});

test('switching to Ghost Wire keeps the saved key for later', async t => {
  const s = await setup(); t.after(s.close);
  await save(s);
  const body = await (await s.call('PUT', '', {source: 'ghostwire'})).json();
  assert.equal(body.source, 'ghostwire');
  assert.equal(body.key_last4, 'aaaa');
});

test('saving a user source without any key is refused', async t => {
  const s = await setup(); t.after(s.close);
  const response = await s.call('PUT', '', {source: 'user', provider: 'openai', model: 'gpt-5'});
  assert.equal((await response.json()).code, 'invalid_key_format');
});

test('model listing is filtered and uses provider auth headers', async t => {
  const s = await setup({reply: url => url.endsWith('/models') ? Response.json({data: [{id: 'gpt-5'}, {id: 'text-embedding-3-small'}, {id: 'gpt-4o'}]}) : new Response('{}')}); t.after(s.close);
  const {models} = await (await s.call('POST', '/models', {provider: 'openai', key: OPENAI_KEY})).json();
  assert.deepEqual(models, ['gpt-4o', 'gpt-5']);
  assert.equal(s.calls[0].url, 'https://api.openai.com/v1/models');
  await s.call('POST', '/models', {provider: 'anthropic', key: ANTHROPIC_KEY});
  assert.equal(s.calls[1].url, 'https://api.anthropic.com/v1/models');
  assert.equal(s.calls[1].init.headers['x-api-key'], ANTHROPIC_KEY);
  assert.equal(s.calls[1].init.headers['anthropic-version'], '2023-06-01');
});

test('model listing failure is reported as unavailable', async t => {
  const s = await setup({reply: () => new Response('{}', {status: 500})}); t.after(s.close);
  assert.deepEqual(await (await s.call('POST', '/models', {provider: 'openai', key: OPENAI_KEY})).json(), {models: [], listing: 'unavailable'});
});

test('test endpoint checks without saving', async t => {
  const s = await setup(); t.after(s.close);
  assert.deepEqual(await (await s.call('POST', '/test', {provider: 'openai', model: 'gpt-5', key: OPENAI_KEY})).json(), {ok: true});
  assert.equal(existsSync(join(s.modelRouteDir, ROUTE_FILE)), false);
});

test('unreadable stored key is reported', async t => {
  const s = await setup(); t.after(s.close);
  await save(s);
  writeFileSync(s.modelRouteKeyFile, randomBytes(32).toString('base64'));
  assert.equal((await (await s.call('GET', '')).json()).key_unreadable, true);
});

test('GET includes broker stats', async t => {
  const s = await setup(); t.after(s.close);
  writeFileSync(join(s.modelRouteDir, STATS_FILE), JSON.stringify({hours: {'1': {user: 2, fallback: 1, error: 0}}, last_route: 'user', last_error_class: null}));
  assert.equal((await (await s.call('GET', '')).json()).stats.last_route, 'user');
});

test('DELETE removes the saved route', async t => {
  const s = await setup(); t.after(s.close);
  await save(s);
  assert.deepEqual(await (await s.call('DELETE', '')).json(), {configured: false, source: 'ghostwire'});
  assert.equal(existsSync(join(s.modelRouteDir, ROUTE_FILE)), false);
  assert.equal((await (await s.call('GET', '')).json()).configured, false);
});

test('oversized bodies are refused', async t => {
  const s = await setup(); t.after(s.close);
  assert.equal((await s.call('PUT', '', 'x'.repeat(9000))).status, 413);
});

test('gateway serves model-route before the engine proxy', async t => {
  const root = mkdtempSync(join(tmpdir(), 'route-agent-'));
  const agent = createPremiumAgent({secret: 'k'.repeat(40), testUserId: 9, engineUrl: 'http://127.0.0.1:9/', database: join(root, 'o.db'), hostedWorkspace: true, workspaceMode: 'api'});
  agent.listen(0, '127.0.0.1'); await once(agent, 'listening'); t.after(() => agent.close());
  const response = await fetch_(`http://127.0.0.1:${agent.address().port}/engine/model-route`, 'GET', undefined, {authorization: 'Bearer ' + 'k'.repeat(40), 'x-ghostwire-user': '9', 'x-ghostwire-mode': 'api'});
  assert.equal(response.status, 503);
  assert.equal((await response.json()).code, 'model_route_unavailable');
});

test('non-object JSON bodies are refused as invalid requests', async t => {
  const s = await setup(); t.after(s.close);
  for (const body of ['null', '42', '"text"', '[1]']) {
    const response = await s.call('PUT', '', body);
    assert.equal(response.status, 400, body);
    assert.equal((await response.json()).code, 'invalid_request');
  }
});

test('model listing stops reading an oversized response', {timeout: 5000}, async t => {
  let sent = 0;
  const endless = () => new Response(new ReadableStream({pull(controller) { sent += 65536; controller.enqueue(new Uint8Array(65536).fill(32)); }}));
  const s = await setup({reply: url => url.endsWith('/models') ? endless() : new Response('{}')}); t.after(s.close);
  const body = await (await s.call('POST', '/models', {provider: 'openai', key: OPENAI_KEY})).json();
  assert.deepEqual(body, {models: [], listing: 'unavailable'});
  assert.ok(sent < 8 * 1024 * 1024);
});

// ---- several saved keys (/routes) ----------------------------------------------------
import {readRoutes} from './model-route-core.mjs';
const GEMINI_KEY = 'AQ.' + 'g'.repeat(40);
const addRoute = (s, body) => s.call('POST', '/routes', {provider: 'openai', model: 'gpt-5', key: OPENAI_KEY, fallback: true, ...body});

test('routes: add tests the key, stores it encrypted and never returns it; first route becomes default', async t => {
  const s = await setup(); t.after(s.close);
  const response = await addRoute(s, {label: 'Work OpenAI'});
  assert.equal(response.status, 200);
  const created = await response.json();
  assert.match(created.route.id, /^[a-z2-7]{8}$/);
  assert.equal(s.calls.filter(c => c.url.endsWith('/chat/completions')).length, 1);
  const list = await (await s.call('GET', '/routes')).json();
  assert.equal(list.default_id, created.route.id);
  assert.deepEqual(list.routes.map(r => [r.label, r.provider, r.model, r.key_last4, r.fallback]), [['Work OpenAI', 'openai', 'gpt-5', 'aaaa', true]]);
  assert.ok(!JSON.stringify(list).includes(OPENAI_KEY));
  const stored = readRoutes(s.modelRouteDir).routes[0];
  assert.equal(decryptKey(readMasterKey(s.modelRouteKeyFile), stored.key_enc), OPENAI_KEY);
});

test('routes: a second route does not steal the default; label defaults to provider and model', async t => {
  const s = await setup(); t.after(s.close);
  const first = (await (await addRoute(s)).json()).route;
  const second = (await (await addRoute(s, {provider: 'gemini', model: 'gemini-3.5-flash-lite', key: GEMINI_KEY, label: undefined})).json()).route;
  const list = await (await s.call('GET', '/routes')).json();
  assert.equal(list.default_id, first.id);
  assert.equal(list.routes.find(r => r.id === second.id).label, 'Google Gemini · gemini-3.5-flash-lite');
});

test('routes: a rejected key is not saved', async t => {
  const s = await setup({reply: url => new Response('{}', {status: url.endsWith('/chat/completions') ? 401 : 200})}); t.after(s.close);
  const response = await addRoute(s);
  assert.equal((await response.json()).code, 'key_rejected');
  assert.equal((await (await s.call('GET', '/routes')).json()).routes.length, 0);
});

test('routes: update re-tests only when key or model change; label and fallback do not', async t => {
  const s = await setup(); t.after(s.close);
  const {route} = await (await addRoute(s)).json();
  const before = s.calls.length;
  await s.call('PUT', '/routes/' + route.id, {label: 'Renamed', fallback: false});
  assert.equal(s.calls.length, before, 'no provider call for label/fallback');
  await s.call('PUT', '/routes/' + route.id, {model: 'gpt-5-mini'});
  assert.equal(s.calls.length, before + 1, 'model change tests with the stored key');
  assert.equal(s.calls.at(-1).init.headers.authorization, 'Bearer ' + OPENAI_KEY);
  const list = await (await s.call('GET', '/routes')).json();
  assert.deepEqual([list.routes[0].label, list.routes[0].model, list.routes[0].fallback], ['Renamed', 'gpt-5-mini', false]);
  assert.equal((await s.call('PUT', '/routes/zzzzzzzz', {label: 'x'})).status, 404);
});

test('routes: set default, and deleting the default falls back to Ghost Wire', async t => {
  const s = await setup(); t.after(s.close);
  const a = (await (await addRoute(s)).json()).route;
  const b = (await (await addRoute(s, {provider: 'gemini', model: 'gemini-3.5-flash-lite', key: GEMINI_KEY})).json()).route;
  assert.equal((await s.call('PUT', '/default', {id: b.id})).status, 200);
  assert.equal((await (await s.call('GET', '/routes')).json()).default_id, b.id);
  assert.equal((await s.call('PUT', '/default', {id: 'zzzzzzzz'})).status, 404);
  await s.call('DELETE', '/routes/' + b.id);
  const list = await (await s.call('GET', '/routes')).json();
  assert.equal(list.default_id, 'ghostwire');
  assert.deepEqual(list.routes.map(r => r.id), [a.id]);
  assert.equal((await s.call('PUT', '/default', {id: 'ghostwire'})).status, 200);
});

test('routes: at most 12 saved keys', async t => {
  const s = await setup(); t.after(s.close);
  for (let i = 0; i < 12; i++) assert.equal((await addRoute(s, {label: 'k' + i})).status, 200);
  const response = await addRoute(s, {label: 'one too many'});
  assert.equal(response.status, 409);
  assert.equal((await response.json()).code, 'too_many_routes');
});

test('legacy single-route endpoints act on the default route', async t => {
  const s = await setup(); t.after(s.close);
  await addRoute(s, {label: 'A'});
  await addRoute(s, {provider: 'gemini', model: 'gemini-3.5-flash-lite', key: GEMINI_KEY, label: 'B'});
  const view = await (await s.call('GET', '')).json();
  assert.deepEqual([view.configured, view.provider, view.model], [true, 'openai', 'gpt-5']);
  await save(s, {source: 'ghostwire'});
  assert.equal((await (await s.call('GET', '/routes')).json()).default_id, 'ghostwire');
  assert.equal((await (await s.call('GET', '/routes')).json()).routes.length, 2, 'switching to Ghost Wire keeps saved keys');
});

// ---- custom endpoints ------------------------------------------------------------------
import {GuardError} from './egress-guard.mjs';
const CUSTOM_KEY = 'ck-' + 'z'.repeat(30);
const CUSTOM_URL = 'https://llm.example.com/v1';
function providersFile(enabled) {
  const dir = mkdtempSync(join(tmpdir(), 'route-providers-')), file = join(dir, 'model-providers.json');
  const raw = JSON.parse(readFileSync(new URL('./model-providers.json', import.meta.url), 'utf8'));
  if (enabled === 'missing') delete raw.custom; else raw.custom = {enabled};
  writeFileSync(file, JSON.stringify(raw));
  return file;
}
function fakeGuard(reply = () => ({status: 200, body: Buffer.from('{}')})) {
  const guard = {calls: [], fetch: async (url, opts = {}) => { guard.calls.push({url, opts}); return reply(url, opts); }};
  return guard;
}
async function customSetup({switchOn = true, modelRouteCustom = true, allowPrivate = false, guard = fakeGuard(), clock = {t: 1_000_000}} = {}) {
  const s = await setup({extra: {modelProvidersFile: providersFile(switchOn), modelRouteCustom, customAllowPrivate: allowPrivate}, deps: {guard, now: () => clock.t}});
  return {...s, guard, clock};
}
const customBody = body => ({provider: 'custom', custom: {base_url: CUSTOM_URL}, model: 'qwen3-32b', key: CUSTOM_KEY, ...body});
const UNREACHABLE = JSON.stringify({error: "The endpoint couldn't be reached.", code: 'endpoint_unreachable'});

test('custom: top-level base_url still refused', async t => {
  const s = await customSetup(); t.after(s.close);
  const response = await s.call('POST', '/test', {provider: 'openai', base_url: 'https://x', model: 'gpt-5', key: OPENAI_KEY});
  assert.equal(response.status, 400);
  assert.equal((await response.json()).code, 'base_url_not_allowed');
  const custom = await s.call('POST', '/test', {...customBody(), base_url: 'https://x'});
  assert.equal((await custom.json()).code, 'base_url_not_allowed');
  assert.equal(s.guard.calls.length, 0);
});

test('custom: refused when switch off', async t => {
  for (const switchOn of [false, 'missing']) {
    const s = await customSetup({switchOn}); t.after(s.close);
    for (const [method, path] of [['POST', '/test'], ['POST', '/models'], ['POST', '/routes']]) {
      const response = await s.call(method, path, customBody());
      assert.equal(response.status, 403);
      assert.deepEqual(await response.json(), {error: 'Custom endpoints are turned off.', code: 'custom_disabled'});
    }
    assert.equal(s.guard.calls.length, 0);
  }
});

test('custom: refused without guard mount', async t => {
  const s = await customSetup({modelRouteCustom: false}); t.after(s.close);
  const response = await s.call('POST', '/test', customBody());
  assert.equal(response.status, 503);
  assert.deepEqual(await response.json(), {error: 'This workspace needs an update before custom endpoints work.', code: 'custom_unavailable'});
  assert.equal(s.guard.calls.length, 0);
});

test('custom: hosted refuses http/private URL text', async t => {
  const s = await customSetup(); t.after(s.close);
  for (const url of ['http://llm.example.com/v1', 'https://10.0.0.5/v1', 'https://localhost/v1', 'https://llm.example.com:8443/v1', 'https://box.internal/v1']) {
    const response = await s.call('POST', '/test', customBody({custom: {base_url: url}}));
    assert.equal(response.status, 400, url);
    assert.deepEqual(await response.json(), {error: 'Hosted workspaces can only use public https endpoints.', code: 'not_public'});
  }
  const bad = await s.call('POST', '/test', customBody({custom: {base_url: 'not a url'}}));
  assert.deepEqual(await bad.json(), {error: 'Enter a valid endpoint URL.', code: 'invalid_url'});
  assert.equal(s.guard.calls.length, 0);
});

test('custom: key and model are checked before any call', async t => {
  const s = await customSetup(); t.after(s.close);
  assert.equal((await (await s.call('POST', '/test', customBody({key: 'short'}))).json()).code, 'invalid_key_format');
  assert.equal((await (await s.call('POST', '/test', customBody({model: 'bad model'}))).json()).code, 'invalid_model');
  assert.equal(s.guard.calls.length, 0);
});

test('custom: generic error for every network failure', async t => {
  const errors = [new GuardError('blocked'), new GuardError('dns'), Error('ECONNREFUSED'), Error('timeout')];
  let i = 0;
  const s = await customSetup({guard: fakeGuard(() => { throw errors[i++]; })}); t.after(s.close);
  for (const _ of errors) {
    const response = await s.call('POST', '/test', customBody());
    assert.equal(response.status, 502);
    assert.equal(await response.text(), UNREACHABLE);
  }
  const models = await s.call('POST', '/models', customBody());
  assert.equal(models.status, 502);
  assert.equal(await models.text(), UNREACHABLE);
});

test('custom: test call shape and status mapping', async t => {
  let status = 200;
  const s = await customSetup({guard: fakeGuard(() => ({status, body: Buffer.from('{}')}))}); t.after(s.close);
  assert.deepEqual(await (await s.call('POST', '/test', customBody())).json(), {ok: true});
  const call = s.guard.calls[0];
  assert.equal(call.url, CUSTOM_URL + '/chat/completions');
  assert.equal(call.opts.method, 'POST');
  assert.equal(call.opts.timeoutMs, 20000);
  assert.equal(call.opts.maxBytes, 1024 * 1024);
  assert.equal(call.opts.headers.authorization, 'Bearer ' + CUSTOM_KEY);
  assert.equal(JSON.parse(call.opts.body).model, 'qwen3-32b');
  for (const [code, httpStatus, expected] of [[401, 400, 'key_rejected'], [403, 400, 'key_rejected'], [404, 400, 'model_unavailable'], [422, 400, 'model_unavailable'], [429, 400, 'quota'], [500, 502, 'endpoint_unreachable'], [302, 502, 'endpoint_unreachable']]) {
    status = code;
    const response = await s.call('POST', '/test', customBody());
    assert.equal(response.status, httpStatus, String(code));
    const body = await response.json();
    assert.equal(body.code, expected, String(code));
    if (expected === 'key_rejected') assert.equal(body.error, 'The endpoint rejected this key.');
  }
});

test('custom: models listing', async t => {
  let reply = () => ({status: 200, body: Buffer.from(JSON.stringify({data: [{id: 'qwen3-32b'}, {id: 'text-embed-1'}]}))});
  const s = await customSetup({guard: fakeGuard((...args) => reply(...args))}); t.after(s.close);
  assert.deepEqual(await (await s.call('POST', '/models', {provider: 'custom', custom: {base_url: CUSTOM_URL}, key: CUSTOM_KEY})).json(), {models: ['qwen3-32b']});
  assert.equal(s.guard.calls[0].url, CUSTOM_URL + '/models');
  assert.equal(s.guard.calls[0].opts.maxBytes, 2 * 1024 * 1024);
  assert.equal(s.guard.calls[0].opts.timeoutMs, 20000);
  assert.equal(s.guard.calls[0].opts.headers.authorization, 'Bearer ' + CUSTOM_KEY);
  reply = () => ({status: 200, body: Buffer.from('<html>nope</html>')});
  assert.deepEqual(await (await s.call('POST', '/models', {provider: 'custom', custom: {base_url: CUSTOM_URL}})).json(), {models: [], listing: 'unavailable'});
  assert.equal(s.guard.calls[1].opts.headers.authorization, undefined);
  reply = () => { const error = Error('too large'); error.name = 'TransportError'; error.code = 'too_large'; throw error; };
  assert.deepEqual(await (await s.call('POST', '/models', {provider: 'custom', custom: {base_url: CUSTOM_URL}})).json(), {models: [], listing: 'unavailable'});
});

test('custom: save stores route', async t => {
  const s = await customSetup(); t.after(s.close);
  const response = await s.call('POST', '/routes', customBody({label: 'My box'}));
  assert.equal(response.status, 200);
  const text = await response.text();
  assert.ok(!text.includes(CUSTOM_KEY) && !text.includes('/v1'));
  const {route} = JSON.parse(text);
  assert.equal(route.custom_host, 'llm.example.com');
  assert.equal(route.custom, undefined);
  assert.equal(route.provider, 'custom');
  const stored = readRoutes(s.modelRouteDir).routes[0];
  assert.equal(stored.provider, 'custom');
  assert.equal(stored.custom.base_url, CUSTOM_URL);
  assert.equal(stored.key_last4, CUSTOM_KEY.slice(-4));
  assert.equal(decryptKey(readMasterKey(s.modelRouteKeyFile), stored.key_enc), CUSTOM_KEY);
  assert.equal(s.guard.calls.length, 1);
  const list = await (await s.call('GET', '/routes')).text();
  assert.ok(!list.includes('/v1') && !list.includes(CUSTOM_KEY));
});

test('custom: save with empty key', async t => {
  const s = await customSetup(); t.after(s.close);
  const response = await s.call('POST', '/routes', customBody({key: ''}));
  assert.equal(response.status, 200);
  assert.equal((await response.json()).route.key_last4, '');
  assert.equal(s.guard.calls[0].opts.headers.authorization, undefined);
  const stored = readRoutes(s.modelRouteDir).routes[0];
  assert.equal(decryptKey(readMasterKey(s.modelRouteKeyFile), stored.key_enc), '');
});

test('custom: fifth custom route refused', async t => {
  const s = await customSetup(); t.after(s.close);
  for (let i = 0; i < 4; i++) assert.equal((await s.call('POST', '/routes', customBody({label: 'c' + i}))).status, 200);
  const calls = s.guard.calls.length;
  const response = await s.call('POST', '/routes', customBody({label: 'c5'}));
  assert.equal(response.status, 409);
  assert.deepEqual(await response.json(), {error: 'You can save up to 4 custom endpoints. Remove one first.', code: 'too_many_custom'});
  assert.equal(s.guard.calls.length, calls);
  assert.equal((await addRoute(s)).status, 200, 'registry routes still fit');
});

test('custom: PUT custom route', async t => {
  const s = await customSetup(); t.after(s.close);
  const {route} = await (await s.call('POST', '/routes', customBody())).json();
  const put = body => s.call('PUT', '/routes/' + route.id, body);
  let calls = s.guard.calls.length;
  assert.equal((await put({label: 'Renamed', fallback: false})).status, 200);
  assert.equal(s.guard.calls.length, calls, 'label/fallback do not test');
  assert.equal((await put({label: 'Same', custom: {base_url: CUSTOM_URL + '/'}})).status, 200);
  assert.equal(s.guard.calls.length, calls, 'the same URL does not re-test');
  // Same origin, new path: the stored key may be reused.
  assert.equal((await put({custom: {base_url: 'https://llm.example.com/v2'}})).status, 200);
  assert.equal(s.guard.calls.length, ++calls);
  assert.equal(s.guard.calls.at(-1).url, 'https://llm.example.com/v2/chat/completions');
  assert.equal(s.guard.calls.at(-1).opts.headers.authorization, 'Bearer ' + CUSTOM_KEY);
  // New origin without a key: the stored key is never sent to another host.
  const keyless = await put({custom: {base_url: 'https://other.example.com/api/v1'}});
  assert.equal(keyless.status, 400);
  assert.deepEqual(await keyless.json(), {error: 'Enter the API key again for the new endpoint.', code: 'key_required'});
  assert.equal(s.guard.calls.length, calls);
  assert.equal(readRoutes(s.modelRouteDir).routes[0].custom.base_url, 'https://llm.example.com/v2');
  assert.equal((await put({custom: {base_url: 'https://other.example.com/api/v1'}, key: CUSTOM_KEY})).status, 200);
  assert.equal(s.guard.calls.length, ++calls);
  assert.equal(s.guard.calls.at(-1).url, 'https://other.example.com/api/v1/chat/completions');
  assert.equal(s.guard.calls.at(-1).opts.headers.authorization, 'Bearer ' + CUSTOM_KEY);
  assert.equal(readRoutes(s.modelRouteDir).routes[0].custom.base_url, 'https://other.example.com/api/v1');
  const newKey = 'nk-' + 'y'.repeat(30);
  assert.equal((await put({key: newKey})).status, 200);
  assert.equal(s.guard.calls.length, ++calls);
  assert.equal(s.guard.calls.at(-1).url, 'https://other.example.com/api/v1/chat/completions');
  let stored = readRoutes(s.modelRouteDir).routes[0];
  assert.equal(stored.custom.base_url, 'https://other.example.com/api/v1');
  assert.equal(stored.key_last4, 'yyyy');
  assert.equal((await put({key: ''})).status, 200);
  assert.equal(s.guard.calls.at(-1).opts.headers.authorization, undefined);
  stored = readRoutes(s.modelRouteDir).routes[0];
  assert.equal(stored.key_last4, '');
  assert.equal(decryptKey(readMasterKey(s.modelRouteKeyFile), stored.key_enc), '');
  calls = s.guard.calls.length;
  const bad = await put({custom: {base_url: 'http://192.168.1.10:8080/v1'}});
  assert.equal(bad.status, 400);
  assert.equal((await bad.json()).code, 'not_public');
  assert.equal(s.guard.calls.length, calls);
  assert.equal(readRoutes(s.modelRouteDir).routes[0].custom.base_url, 'https://other.example.com/api/v1');
  const listed = (await (await s.call('GET', '/routes')).json()).routes[0];
  assert.deepEqual([listed.label, listed.fallback, listed.custom_host], ['Same', false, 'other.example.com']);
});

test('custom: PUT re-test failure keeps the stored route', async t => {
  let status = 200;
  const s = await customSetup({guard: fakeGuard(() => ({status, body: Buffer.from('{}')}))}); t.after(s.close);
  const {route} = await (await s.call('POST', '/routes', customBody())).json();
  status = 401;
  const response = await s.call('PUT', '/routes/' + route.id, {custom: {base_url: 'https://other.example.com/v1'}, key: CUSTOM_KEY});
  assert.equal((await response.json()).code, 'key_rejected');
  assert.equal(readRoutes(s.modelRouteDir).routes[0].custom.base_url, CUSTOM_URL);
});

test('custom: rate limit', async t => {
  const s = await customSetup(); t.after(s.close);
  for (let i = 0; i < 10; i++) assert.equal((await s.call('POST', '/test', customBody({custom: {base_url: `https://h${i}.example.com/v1`}}))).status, 200, 'call ' + i);
  const limited = await s.call('POST', '/models', customBody({custom: {base_url: 'https://other.example.com/v1'}}));
  assert.equal(limited.status, 429);
  assert.deepEqual(await limited.json(), {error: 'Too many endpoint checks. Wait a few minutes and try again.', code: 'rate_limited'});
  assert.equal((await s.call('POST', '/routes', customBody())).status, 429);
  assert.equal(s.guard.calls.length, 10);
  assert.equal((await s.call('POST', '/test', {provider: 'openai', model: 'gpt-5', key: OPENAI_KEY})).status, 200, 'registry providers are not limited');
  s.clock.t += 600_001;
  assert.equal((await s.call('POST', '/test', customBody())).status, 200);
});

test('custom: providers reports custom', async t => {
  const s = await customSetup(); t.after(s.close);
  const body = await (await s.call('GET', '/providers')).json();
  assert.deepEqual(body.custom, {enabled: true, allow_private: false, native: false});
  assert.ok(!body.providers.some(p => p.id === 'custom'));
  const off = await customSetup({modelRouteCustom: false, allowPrivate: true}); t.after(off.close);
  assert.deepEqual((await (await off.call('GET', '/providers')).json()).custom, {enabled: false, allow_private: true, native: false});
  const none = await customSetup({switchOn: 'missing'}); t.after(none.close);
  assert.deepEqual((await (await none.call('GET', '/providers')).json()).custom, {enabled: false, allow_private: false, native: false});
});

test('custom: own PC allows private URLs and calls the rewritten target', async t => {
  const s = await customSetup({allowPrivate: true}); t.after(s.close);
  assert.equal((await s.call('POST', '/routes', customBody({custom: {base_url: 'http://localhost:11434/v1'}, key: ''}))).status, 200);
  assert.equal(s.guard.calls[0].url, 'http://host.docker.internal:11434/v1/chat/completions');
  assert.equal(readRoutes(s.modelRouteDir).routes[0].custom.base_url, 'http://localhost:11434/v1');
});

test('custom: native desktop Sidecar reaches localhost directly but never its published ports', async t => {
  const listen = async handler => {
    const server = http.createServer(handler); server.listen(0, '127.0.0.1'); await once(server, 'listening');
    t.after(() => { server.closeAllConnections(); server.close(); });
    return server.address().port;
  };
  const seen = [];
  const llm = await listen((req, res) => { seen.push(req.url); json(res, 200, {choices: [{message: {content: 'OK'}}]}); });
  const engine = await listen((req, res) => { seen.push('engine' + req.url); json(res, 200, {}); });
  const extraPort = await listen((req, res) => { seen.push('extra' + req.url); json(res, 200, {}); });
  const s = await setup({extra: {modelProvidersFile: providersFile(true), modelRouteCustom: true, customAllowPrivate: true, customNative: true,
    engineUrl: `http://127.0.0.1:${engine}`, customDeniedLocalPorts: [extraPort]}});
  t.after(s.close);
  const providers = await (await s.call('GET', '/providers')).json();
  assert.deepEqual(providers.custom, {enabled: true, allow_private: true, native: true});
  const test_ = base_url => s.call('POST', '/test', {provider: 'custom', custom: {base_url}, model: 'qwen3-32b', key: ''});
  assert.equal((await test_(`http://127.0.0.1:${llm}/v1`)).status, 200);
  assert.deepEqual(seen, ['/v1/chat/completions']);
  for (const port of [engine, extraPort]) {
    const response = await test_(`http://127.0.0.1:${port}/v1`);
    assert.equal(response.status, 502);
    assert.equal(await response.text(), UNREACHABLE);
  }
  assert.deepEqual(seen, ['/v1/chat/completions'], 'published ports were never contacted');
});

test('custom: PUT to a new scheme or port needs the key again; an explicit empty key is allowed', async t => {
  const s = await customSetup({allowPrivate: true}); t.after(s.close);
  const {route} = await (await s.call('POST', '/routes', customBody({custom: {base_url: 'http://192.168.1.10:8080/v1'}}))).json();
  const put = body => s.call('PUT', '/routes/' + route.id, body);
  const calls = s.guard.calls.length;
  for (const base_url of ['http://192.168.1.10:8081/v1', 'https://192.168.1.10:8080/v1', 'http://192.168.1.11:8080/v1']) {
    const response = await put({custom: {base_url}});
    assert.equal(response.status, 400, base_url);
    assert.equal((await response.json()).code, 'key_required');
  }
  assert.equal(s.guard.calls.length, calls);
  assert.equal((await put({custom: {base_url: 'http://192.168.1.10:8081/v1'}, key: ''})).status, 200);
  assert.equal(s.guard.calls.at(-1).url, 'http://192.168.1.10:8081/v1/chat/completions');
  assert.equal(s.guard.calls.at(-1).opts.headers.authorization, undefined);
  assert.equal(readRoutes(s.modelRouteDir).routes[0].key_last4, '');
});
