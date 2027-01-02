import { after, test } from 'node:test'
import assert from 'node:assert/strict'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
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
const { positionSelect } = await load('ui/selectPosition.ts')
const { UsageLocationSelect } = await load('components/UsageLocationSelect.tsx')
const { api, uncertainWrite, setUnauthorizedHandler } = await load('api/client.ts')
const { reviewAction } = await load('pages/tasks/TaskControls.tsx')
const { getEffectiveUsers, getEffectiveCheckedAt, needsAttention } = await load('components/OrganizationList.tsx')
const { OrgPermissionResultCard } = await load('components/OrgModals.tsx')

test('a select uses the space above the trigger after a keyboard resize', () => {
  const anchor = { left: 100, width: 180, top: 315, bottom: 355 }
  const viewport = { offsetLeft: 0, offsetTop: 0, width: 390, height: 810 }
  const content = { width: 200, height: 500 }
  assert.deepEqual(positionSelect(anchor, viewport, content, true),
    { left: 100, top: 361, minWidth: 255, maxWidth: 360, maxHeight: 280 })
  const short = positionSelect(anchor, { ...viewport, height: 430 }, content, true)
  assert.equal(short.top + short.maxHeight, anchor.top - 6)
  const few = positionSelect(anchor, { ...viewport, height: 430 }, { width: 200, height: 46 }, false)
  assert.equal(few.top, anchor.bottom + 6)
  assert.equal(few.minWidth, anchor.width)
})

test('zoomed, panned and offscreen selects stay within the visible viewport', () => {
  for (const width of [200, 320, 390, 1280]) for (const height of [90, 220, 430, 800]) {
    const viewport = { offsetLeft: 30, offsetTop: 122, width, height }
    for (const top of [-50, 160, 250, 530, 916]) for (const left of [-45, 220, 500, 1120]) {
      const anchor = { top, bottom: top + 40, left, width: 470 }
      for (const content of [{ width: 750, height: 500 }, { width: 170, height: 85 }]) {
        const result = positionSelect(anchor, viewport, content, true)
        const usedWidth = Math.min(result.maxWidth, Math.max(result.minWidth, content.width))
        assert.ok(result.left >= viewport.offsetLeft + 8)
        assert.ok(result.left + usedWidth <= viewport.offsetLeft + width - 8)
        assert.ok(result.top >= viewport.offsetTop + 8)
        assert.ok(result.top + Math.min(result.maxHeight, content.height) <= viewport.offsetTop + height - 8)
        assert.ok(result.maxHeight >= Math.min(height - 16, 120))
        assert.ok(result.minWidth <= result.maxWidth)
      }
    }
  }
})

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

test('an expired response from before login cannot end the new session', async t => {
  let expire, notices = 0
  t.after(setUnauthorizedHandler(() => { notices++ }))
  const old = Response.json({ detail: 'expired' }, { status: 401 })
  t.mock.method(globalThis, 'fetch', async url => {
    if (url === '/api/settings') return new Promise(resolve => { expire = () => resolve(old) })
    if (url === '/api/auth/login') return Response.json({ username: 'admin' })
    return Response.json({ detail: 'expired' }, { status: 401 })
  })
  const late = api.getSettings()
  assert.equal((await api.login('admin', 'demo')).username, 'admin')
  expire()
  await assert.rejects(late, e => e.status === 401)
  assert.equal(old.bodyUsed, true)
  assert.equal(notices, 0)
  await assert.rejects(api.me(), e => e.status === 401)
  assert.equal(notices, 1)
})

test('concurrent 401s notify once, even with an interrupted response body', async t => {
  let notices = 0
  const bodies = []
  t.after(setUnauthorizedHandler(() => { notices++ }))
  const sent = t.mock.method(globalThis, 'fetch', async () => {
    const body = new ReadableStream({ start(c) { c.error(new Error('lost connection')) } })
    const resp = new Response(body, { status: 401 })
    bodies.push(resp)
    return resp
  })
  const results = await Promise.allSettled([api.me(), api.getSettings(), api.startTask(10)])
  assert.ok(results.every(item => item.status === 'rejected' && item.reason.status === 401))
  assert.ok(bodies.every(response => response.bodyUsed))
  assert.equal(sent.mock.callCount(), 3)
  assert.equal(notices, 1)
})

test('failed sign-in preserves its error and does not invalidate an active session', async t => {
  let notices = 0
  t.after(setUnauthorizedHandler(() => { notices++ }))
  t.mock.method(globalThis, 'fetch', async () => Response.json({ detail: '登录未通过' }, { status: 401 }))
  await assert.rejects(api.login('admin', 'demo'), e => e.status === 401 && e.message === '登录未通过')
  assert.equal(notices, 0)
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

test('stale snapshots retain last known users without flagging healthy orgs as needing attention', () => {
  const healthyOrg = { api_status: 'ok', permission_status: 'full' }
  const staleOverview = {
    id: 'org-1',
    checked_at: '2027-01-02T10:56:00Z',
    stale: true,
    total_users: null,
    last_known: { total_users: { value: 43, at: '2027-01-02T10:46:00Z' } },
    incomplete: ['用户数'],
    alerts: 0,
    pending: 0,
    renewal_days: 10,
  }
  assert.equal(getEffectiveUsers(staleOverview), 43)
  assert.equal(getEffectiveCheckedAt(staleOverview), '2027-01-02T10:56:00Z')
  assert.equal(needsAttention(healthyOrg, staleOverview), false)
  assert.equal(needsAttention(healthyOrg, { ...staleOverview, alerts: 1 }), true)
  assert.equal(needsAttention({ ...healthyOrg, permission_status: 'partial' }, staleOverview), true)
  assert.equal(needsAttention({ ...healthyOrg, api_status: 'error' }, staleOverview), true)
})

test('permission result card shows only connectivity and permissions without subscriptions', () => {
  const html = renderToStaticMarkup(
    createElement(OrgPermissionResultCard, {
      isSingle: true,
      isExpanded: true,
      res: {
        org_id: 'org-1',
        org_name: 'Demo Org',
        ok: true,
        status: 'full',
        latency_ms: 120,
        error: null,
        missing_required: [],
        directory_roles_unknown: false,
        directory_roles_error: null,
        has_active_core_licenses: true,
        active_core_licenses: [
          {
            sku_id: '1',
            sku_part_number: 'STANDARDWOFFPACK_STUDENT',
            product_name: '面向学生的 Office 365 A1',
            capability_status: 'Enabled',
            status_label: '活动',
            total: 100,
            used: 7,
            available: 93,
          },
        ],
        app_permissions: [
          { name: 'User.ReadWrite.All', label: '用户读写', required: true, granted: true },
        ],
        directory_roles: [
          { name: 'User Administrator', label: '用户管理员', required: true, granted: true, unknown: false },
        ],
      },
    }),
  )
  assert.ok(html.includes('授权完整'))
  assert.ok(html.includes('Graph 应用程序权限 (5)'))
  assert.ok(html.includes('Entra ID 目录角色 (2)'))
  assert.ok(!html.includes('活跃订阅'))
  assert.ok(!html.includes('正式订阅'))
  assert.ok(!html.includes('面向学生的 Office 365 A1'))
})
