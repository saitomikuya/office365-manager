import { after, test } from 'node:test'
import assert from 'node:assert/strict'
import { createServer } from 'vite'

// Load the production TS/TSX modules using the same JSX transform as the app.
// Middleware mode has no listening socket. All API calls use an in-memory fetch.
const vite = await createServer({
  server: { middlewareMode: true, hmr: false, watch: null },
  optimizeDeps: { noDiscovery: true, include: [] },
})
after(() => vite.close())
const load = path => vite.ssrLoadModule('/src/' + path)
const { parseSelectOptions, rankSelectOptions } = await load('ui/Field.tsx')
const { UsageLocationSelect } = await load('components/UsageLocationSelect.tsx')
const { api, uncertainWrite } = await load('api/client.ts')
const { reviewAction } = await load('pages/tasks/TaskControls.tsx')

test('every region identifier wins over names, aliases and the automatic option', () => {
  const options = parseSelectOptions(UsageLocationSelect({ value: '' }).props.children)
  const codes = options.map(o => o.value).filter(Boolean)
  assert.equal(new Set(codes).size, 249)
  const best = term => rankSelectOptions(options, term)[0]?.value
  for (const code of codes) assert.equal(best('  ' + code.toLowerCase() + ' '), code)
  for (const [term, code] of Object.entries({ auto: '', 自动: '', UAE: 'AE', PRC: 'CN', 英国: 'GB', jianada: 'CA' })) {
    assert.equal(best(term), code)
  }
  assert.equal(best('does-not-exist'), undefined)
  const unknown = parseSelectOptions(UsageLocationSelect({ value: 'ZZ', allowEmpty: false }).props.children)
  assert.equal(rankSelectOptions(unknown, 'zz')[0].value, 'ZZ')
})

test('unresolved tasks never trigger a retry and pending work resumes first', () => {
  const base = { status: 'completed', confirmed_fail_count: 0, pending_review: 2, unprocessed_count: 0 }
  assert.equal(reviewAction(base), null)
  const mixed = { ...base, confirmed_fail_count: 1 }
  assert.equal(reviewAction(mixed), 'retry')
  assert.equal(reviewAction({ ...mixed, status: 'failed', unprocessed_count: 1 }), 'resume')
  assert.equal(reviewAction({ ...mixed, status: 'stopping' }), null)
  assert.equal(reviewAction({ ...mixed, requires_new_task: true }), null)
})

test('a 429 stops subsequent reads of this organization only', async t => {
  const paths = []
  t.mock.method(globalThis, 'fetch', async url => {
    paths.push(url)
    return url.includes('/alpha/')
      ? Response.json({ detail: '请稍后再试' }, { status: 429, headers: { 'Retry-After': '90' } })
      : Response.json({ items: [] })
  })
  await assert.rejects(api.listUsers('alpha', {}), e => e.status === 429 && e.retryAfter === 90)
  await assert.rejects(api.listUsers('alpha', {}), e => e.status === 429 && e.retryAfter > 85)
  assert.deepEqual(await api.listUsers('beta', {}), { items: [] })
  assert.equal(paths.length, 2)
})

test('a truncated write response stays uncertain and is never replayed', async t => {
  const sent = t.mock.method(globalThis, 'fetch', async () => new Response('{"status":'))
  await assert.rejects(api.startTask(7), e => uncertainWrite(e) && e.message.includes('勿重复提交'))
  assert.equal(sent.mock.callCount(), 1)
})

test('the same task cannot be submitted twice during a slow response', async t => {
  let finish
  const sent = t.mock.method(globalThis, 'fetch', () => new Promise(done => { finish = done }))
  const first = api.startTask(8)
  await assert.rejects(api.startTask(8), e => e.status === 409)
  finish(Response.json({ ok: true }))
  assert.deepEqual(await first, { ok: true })
  assert.equal(sent.mock.callCount(), 1)
})
