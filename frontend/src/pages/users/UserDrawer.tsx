import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { KeyRound, LogOut, Search, Trash2, UserCheck, UserX } from 'lucide-react'
import { useUnsaved } from '../../context/LeaveGuard'
import { useOrg } from '../../context/OrgContext'
import { api, uncertainWrite } from '../../api/client'
import type { RoleSummary, SkuInfo, UserDetail, UserRow } from '../../api/types'
import { CollapsibleSection } from '../../components/CollapsibleSection'
import { UsageLocationSelect } from '../../components/UsageLocationSelect'
import { useToast } from '../../components/Toast'
import { markUsersDeleted, markUsersPatched } from '../../lib/optimistic'
import { Badge, Button, Checkbox, ConfirmDialog, CopyButton, DetailSkeleton, Drawer, Field, InlineProgress, Input, Tabs, UserAvatar, Notice } from '../../ui'
import { formatDateTime, formatSeatSummary, isFreeOrViralSku } from '../../utils/format'

type TabKey = 'overview' | 'licenses' | 'roles'

function sameSet(a: string[], b: string[]): boolean {
  if (a.length !== b.length) return false
  const s = new Set(a)
  return b.every((x) => s.has(x))
}

export function UserDrawer({
  open,
  orgId,
  userId,
  initialUser,
  skus,
  allRoles,
  ensureAllRoles,
  onClose,
  onChanged,
  onResetPassword,
  refreshNonce,
}: {
  open: boolean
  orgId: string
  userId: string | null
  initialUser?: UserRow | null
  skus: SkuInfo[]
  allRoles: RoleSummary[]
  ensureAllRoles: () => void
  onClose: () => void
  onChanged: (kind: 'profile' | 'roles' | 'licenses' | 'delete') => void
  onResetPassword: (user: UserDetail) => void
  refreshNonce?: number
}) {
  const { showToast } = useToast()
  const seqRef = useRef(0)
  const onCloseRef = useRef(onClose)
  onCloseRef.current = onClose
  const showToastRef = useRef(showToast)
  showToastRef.current = showToast
  const ensureAllRolesRef = useRef(ensureAllRoles)
  ensureAllRolesRef.current = ensureAllRoles

  const { activeOrg } = useOrg()
  const [conflict, setConflict] = useState('')
  const [changeReview, setChangeReview] = useState(false)
  const [tab, setTab] = useState<TabKey>('overview')
  const [loading, setLoading] = useState(false)
  const [detail, setDetail] = useState<UserDetail | null>(null)
  const [saving, setSaving] = useState(false)

  const [profile, setProfile] = useState({ display_name: '', given_name: '', surname: '', usage_location: '' })
  const [selectedSkuIds, setSelectedSkuIds] = useState<string[]>([])
  const [selectedRoleIds, setSelectedRoleIds] = useState<string[]>([])
  const [licSearch, setLicSearch] = useState('')
  const [roleSearch, setRoleSearch] = useState('')

  // Confirmations
  const [pendingAction, setPendingAction] = useState<null | { type: 'close' } | { type: 'tab'; next: TabKey }>(null)
  const [revokeOpen, setRevokeOpen] = useState(false)
  const [enableOpen, setEnableOpen] = useState(false)
  const [disableOpen, setDisableOpen] = useState(false)
  const [disableRevoke, setDisableRevoke] = useState(true)
  const [deleteOpen, setDeleteOpen] = useState(false)

  const loadDetail = useCallback(
    async (uid: string, keepTab = false, seed?: UserRow | null) => {
      const seq = ++seqRef.current
      if (!keepTab) {
        setTab('overview')
        setLicSearch('')
        setRoleSearch('')
        if (seed && seed.id === uid) {
          // 0ms instant preview from table row while full detail fetches in background
          setDetail({
            ...seed,
            user_type: 'Member',
            last_password_change_at: null,
            licenses: seed.licenses.map((l) => ({ ...l, sku_part_number: l.sku_id })),
          })
          setProfile({
            display_name: seed.display_name || '',
            given_name: seed.given_name || '',
            surname: seed.surname || '',
            usage_location: seed.usage_location || '',
          })
          setSelectedSkuIds(seed.licenses.map((l) => l.sku_id))
          setSelectedRoleIds(seed.roles.map((r) => r.id))
        } else {
          setDetail(null)
        }
      }
      setLoading(true)
      setConflict('')
      try {
        const d = await api.getUserDetail(orgId, uid)
        if (seq !== seqRef.current) return
        setDetail(d)
        setProfile({
          display_name: d.display_name || '',
          given_name: d.given_name || '',
          surname: d.surname || '',
          usage_location: d.usage_location || '',
        })
        setSelectedSkuIds(d.licenses.map((l) => l.sku_id))
        setSelectedRoleIds(d.roles.map((r) => r.id))
      } catch (err: any) {
        if (seq !== seqRef.current) return
        showToastRef.current(err.message || '加载用户失败', 'error')
        onCloseRef.current()
      } finally {
        if (seq === seqRef.current) setLoading(false)
      }
    },
    [orgId],
  )

  useEffect(() => {
    if (open && userId) void loadDetail(userId, false, initialUser)
    return () => {
      ++seqRef.current
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, userId, loadDetail])

  useEffect(() => {
    if (refreshNonce && open && userId) void loadDetail(userId, true)
  }, [refreshNonce, open, userId, loadDetail])

  const initialSkuIds = useMemo(() => detail?.licenses.map((l) => l.sku_id) || [], [detail])
  const initialRoleIds = useMemo(() => detail?.roles.map((r) => r.id) || [], [detail])

  const dirtyOverview = Boolean(
    detail &&
      (profile.display_name !== (detail.display_name || '') ||
        profile.given_name !== (detail.given_name || '') ||
        profile.surname !== (detail.surname || '') ||
        profile.usage_location !== (detail.usage_location || '')),
  )
  const dirtyLicenses = Boolean(detail && !sameSet(selectedSkuIds, initialSkuIds))
  const dirtyRoles = Boolean(detail && !sameSet(selectedRoleIds, initialRoleIds))
  const isDirty = tab === 'overview' ? dirtyOverview : tab === 'licenses' ? dirtyLicenses : dirtyRoles

  useUnsaved(open && isDirty)

  const roleName = (id: string) => allRoles.find(r => r.id === id)?.display_name || detail?.roles.find(r => r.id === id)?.display_name || id
  const skuName = (id: string) => skus.find(s => s.sku_id === id)?.product_name || detail?.licenses.find(l => l.sku_id === id)?.product_name || id
  const roleChange = tab === 'roles'
  const currentIds = roleChange ? initialRoleIds : initialSkuIds
  const wanted = roleChange ? selectedRoleIds : selectedSkuIds
  const nameOf = roleChange ? roleName : skuName
  const adding = wanted.filter(id => !currentIds.includes(id)).map(nameOf)
  const removing = currentIds.filter(id => !wanted.includes(id)).map(nameOf)

  const licDiff = useMemo(() => {
    const added = selectedSkuIds.filter((id) => !initialSkuIds.includes(id)).length
    const removed = initialSkuIds.filter((id) => !selectedSkuIds.includes(id)).length
    return { added, removed }
  }, [selectedSkuIds, initialSkuIds])

  const discardCurrent = () => {
    if (!detail) return
    if (tab === 'overview') {
      setProfile({
        display_name: detail.display_name || '',
        given_name: detail.given_name || '',
        surname: detail.surname || '',
        usage_location: detail.usage_location || '',
      })
    } else if (tab === 'licenses') {
      setSelectedSkuIds(initialSkuIds)
    } else {
      setSelectedRoleIds(initialRoleIds)
    }
  }

  const reportConflict = async (err: any) => {
    if (!detail) return
    setConflict(err.message)
    if (err.status !== 409) return
    try {
      const latest = await api.getUserDetail(orgId, detail.id)
      const changes: string[] = []
      if (tab === 'overview') {
        const names = { display_name: '显示名称', given_name: '名', surname: '姓', usage_location: '地区', account_enabled: '启用状态' }
        for (const key of Object.keys(names) as (keyof typeof names)[]) {
          if (latest[key] !== detail[key]) {
            const show = (v: string | boolean | null) => v == null ? '未核实' : typeof v === 'boolean' ? (v ? '启用' : '禁用') : v || '空'
            changes.push(names[key] + ' ' + show(detail[key]) + ' → ' + show(latest[key]))
          }
        }
      } else if (!(roleChange ? latest.roles_unknown : latest.licenses_unknown)) {
        const fresh = roleChange ? latest.roles.map(r => r.id) : latest.licenses.map(l => l.sku_id)
        for (const id of fresh) if (!currentIds.includes(id)) changes.push('已新增 ' + nameOf(id))
        for (const id of currentIds) if (!fresh.includes(id)) changes.push('已移除 ' + nameOf(id))
      }
      setConflict([err.message, ...changes].join(' · '))
    } catch { /* Retain the server conflict when the second read is unavailable. */ }
  }

  const handleSave = async () => {
    if (!detail || loading || saving) return
    setSaving(true)
    try {
      if (tab === 'overview') {
        const names = { display_name: 'displayName', given_name: 'givenName', surname: 'surname', usage_location: 'usageLocation' }
        const patch: Record<string, string> = {}
        const original: Record<string, string> = {}
        for (const key of Object.keys(names) as (keyof typeof profile)[]) {
          if (profile[key] === detail[key]) continue
          patch[key] = profile[key].trim()
          original[names[key]] = detail[key] || ''
        }
        await api.updateUser(orgId, detail.id, { ...patch, original })
        markUsersPatched(orgId, [detail.id], patch)
        showToast('已保存资料', 'success')
      } else if (tab === 'licenses') {
        await api.updateUserLicenses(orgId, detail.id, selectedSkuIds, initialSkuIds)
        const addLicenses = selectedSkuIds
          .filter((id) => !initialSkuIds.includes(id))
          .map((id) => ({
            sku_id: id,
            product_name: skus.find((s) => s.sku_id === id)?.product_name || id,
          }))
        const removeLicenseIds = initialSkuIds.filter((id) => !selectedSkuIds.includes(id))
        markUsersPatched(orgId, [detail.id], { addLicenses, removeLicenseIds })
        showToast('已更新许可', 'success')
      } else {
        await api.updateUserRoles(orgId, detail.id, selectedRoleIds, initialRoleIds)
        showToast('已更新角色', 'success')
      }
      onChanged(tab === 'roles' || tab === 'licenses' ? tab : 'profile')
      await loadDetail(detail.id, true)
    } catch (err: any) {
      if (err.status === 409 || uncertainWrite(err) || roleChange) await reportConflict(err)
      else showToast(err.message || '保存失败', 'error')
    } finally {
      setChangeReview(false)
      setSaving(false)
    }
  }

  const handleToggleEnabled = async (enable: boolean) => {
    if (!detail || detail.account_enabled == null || loading || saving) return
    setSaving(true)
    try {
      await api.updateUser(orgId, detail.id, { account_enabled: enable, original: { accountEnabled: detail.account_enabled } })
      markUsersPatched(orgId, [detail.id], { account_enabled: enable })
      setEnableOpen(false)
      if (!enable && disableRevoke) {
        try {
          await api.revokeUserSessions(orgId, detail.id)
          showToast('已禁用账号并撤销会话', 'success')
        } catch (err) {
          showToast(uncertainWrite(err) ? '账号已禁用，会话撤销待核实。' : '账号已禁用，会话撤销失败。', 'warning')
        }
      } else showToast(enable ? '已启用' : '已禁用', 'success')
      setDisableOpen(false)
      onChanged('profile')
      await loadDetail(detail.id, true)
    } catch (err: any) {
      setEnableOpen(false)
      setDisableOpen(false)
      if (err.status === 409 || uncertainWrite(err)) await reportConflict(err)
      else showToast(err.message || '操作失败', 'error')
    } finally {
      setSaving(false)
    }
  }

  const handleRevoke = async () => {
    if (!detail || loading || saving) return
    setSaving(true)
    try {
      await api.revokeUserSessions(orgId, detail.id)
      showToast('已撤销登录会话', 'success')
      setRevokeOpen(false)
    } catch (err: any) {
      setRevokeOpen(false)
      if (uncertainWrite(err)) setConflict(err.message)
      else showToast(err.message || '撤销失败', 'error')
    } finally {
      setSaving(false)
    }
  }

  const handleDelete = async () => {
    if (!detail || loading || saving) return
    setSaving(true)
    try {
      await api.deleteUser(orgId, detail.id)
      markUsersDeleted(orgId, [detail.id])
      showToast('已移入回收站', 'success')
      setDeleteOpen(false)
      onChanged('delete')
      onClose()
    } catch (err: any) {
      setDeleteOpen(false)
      if (uncertainWrite(err)) setConflict(err.message)
      else showToast(err.message || '删除失败', 'error')
    } finally {
      setSaving(false)
    }
  }

  const sortedSkus = useMemo(() => {
    const q = licSearch.trim().toLowerCase()
    return [...skus]
      .filter((s) => !q || s.product_name.toLowerCase().includes(q) || s.sku_part_number.toLowerCase().includes(q))
      .sort((a, b) => Number(selectedSkuIds.includes(b.sku_id)) - Number(selectedSkuIds.includes(a.sku_id)))
  }, [skus, licSearch, selectedSkuIds])

  const sortedRoles = useMemo(() => {
    const q = roleSearch.trim().toLowerCase()
    return [...allRoles]
      .filter((r) => !q || r.display_name.toLowerCase().includes(q))
      .sort((a, b) => Number(selectedRoleIds.includes(b.id)) - Number(selectedRoleIds.includes(a.id)))
  }, [allRoles, roleSearch, selectedRoleIds])

  const protectedDelete = Boolean(detail && (detail.roles_unknown || detail.roles.length > 0))

  return (
    <>
      <Drawer
        open={open}
        size="xl"
        busy={saving}
        closeOnBackdrop={!isDirty}
        title={
          detail ? (
            <span className="inline-flex items-center gap-2.5 min-w-0">
              <UserAvatar name={detail.display_name} upn={detail.user_principal_name} size="md" />
              <span className="truncate">{detail.display_name}</span>
              <Badge tone={detail.account_enabled == null ? 'warning' : detail.account_enabled ? 'success' : 'danger'}>
                {detail.account_enabled == null ? '状态未核实' : detail.account_enabled ? '启用' : '禁用'}
              </Badge>
            </span>
          ) : (
            '用户详情'
          )
        }
        subtitle={
          detail && (
            <span className="inline-flex items-center gap-1 font-mono">
              {detail.user_principal_name}
              <CopyButton value={detail.user_principal_name} label="复制登录名" />
            </span>
          )
        }
        headerExtra={
          detail && !loading && !isDirty && !conflict && (
            <div className="grid grid-cols-3 sm:flex sm:flex-wrap sm:items-center gap-1.5 sm:gap-2">
              <Button
                size="sm"
                variant="secondary"
                className="px-2 sm:px-3"
                icon={<KeyRound className="w-3.5 h-3.5" />}
                onClick={() => onResetPassword(detail)}
              >
                重置密码
              </Button>
              {detail.account_enabled == null ? null : detail.account_enabled ? (
                <Button
                  size="sm"
                  variant="secondary"
                  className="px-2 sm:px-3"
                  disabled={saving}
                  icon={<UserX className="w-3.5 h-3.5" />}
                  onClick={() => {
                    setDisableRevoke(true)
                    setDisableOpen(true)
                  }}
                >
                  禁用
                </Button>
              ) : (
                <Button
                  size="sm"
                  variant="secondary"
                  className="px-2 sm:px-3"
                  loading={saving}
                  icon={<UserCheck className="w-3.5 h-3.5" />}
                  onClick={() => setEnableOpen(true)}
                >
                  启用
                </Button>
              )}
              <Button
                size="sm"
                variant="ghost"
                className="px-2 sm:px-3"
                disabled={saving}
                icon={<LogOut className="w-3.5 h-3.5" />}
                onClick={() => setRevokeOpen(true)}
              >
                撤销会话
              </Button>
            </div>
          )
        }
        onClose={() => {
          ++seqRef.current
          onClose()
        }}
        onRequestClose={() => {
          if (isDirty) setPendingAction({ type: 'close' })
          else onClose()
        }}
        footer={
          isDirty && (
            <>
              <span className="text-xs font-medium text-amber-700">
                有未保存的修改
                {tab === 'licenses' && (licDiff.added > 0 || licDiff.removed > 0) && (
                  <span className="ml-2 font-mono">
                    {licDiff.added > 0 && <span className="text-emerald-600">+{licDiff.added}</span>}
                    {licDiff.added > 0 && licDiff.removed > 0 && ' '}
                    {licDiff.removed > 0 && <span className="text-rose-600">−{licDiff.removed}</span>}
                  </span>
                )}
              </span>
              <div className="flex items-center gap-2">
                <Button size="sm" variant="secondary" disabled={saving} onClick={discardCurrent}>
                  放弃
                </Button>
                <Button
                  size="sm"
                  variant="primary"
                  loading={saving}
                  disabled={loading || !!conflict || (tab === 'licenses' && detail?.licenses_unknown) || (tab === 'roles' && (detail?.roles_unknown || !allRoles.length))}
                  onClick={() => roleChange || (tab === 'licenses' && removing.length) ? setChangeReview(true) : void handleSave()}
                >
                  保存
                </Button>
              </div>
            </>
          )
        }
      >
        {loading && !detail ? (
          <DetailSkeleton />
        ) : detail ? (
          <>
          {conflict && <Notice tone="warning" className="mb-3" action={<Button size="sm" onClick={() => void loadDetail(detail.id, true)}>
            放弃草稿并刷新</Button>}><div className="break-all">{conflict}</div></Notice>}
          <fieldset disabled={loading || saving || !!conflict} aria-busy={loading} className="relative space-y-4 min-w-0">
            <InlineProgress active={loading} />
            <Tabs
              value={tab}
              onChange={(next) => {
                if (next === tab) return
                if (next === 'roles') ensureAllRolesRef.current()
                if (isDirty) setPendingAction({ type: 'tab', next })
                else setTab(next)
              }}
              items={[
                { key: 'overview', label: '概览' },
                { key: 'licenses', label: '许可', count: selectedSkuIds.length },
                { key: 'roles', label: '角色', count: selectedRoleIds.length },
              ]}
            />

            {tab === 'overview' && (
              <div className="space-y-4">
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs bg-slate-50 border border-slate-200 rounded-xl p-3">
                  <div>
                    <span className="text-slate-500">创建时间：</span>
                    <span className="tabular-nums text-slate-800">{formatDateTime(detail.created_at)}</span>
                  </div>
                  <div>
                    <span className="text-slate-500">上次改密：</span>
                    <span className="tabular-nums text-slate-800">{formatDateTime(detail.last_password_change_at)}</span>
                  </div>
                </div>

                <Field label="显示名称">
                  <Input
                    value={profile.display_name}
                    onChange={(e) => setProfile({ ...profile, display_name: e.target.value })}
                  />
                </Field>

                <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                  <Field label="姓">
                    <Input
                      value={profile.surname}
                      onChange={(e) => setProfile({ ...profile, surname: e.target.value })}
                    />
                  </Field>
                  <Field label="名">
                    <Input
                      value={profile.given_name}
                      onChange={(e) => setProfile({ ...profile, given_name: e.target.value })}
                    />
                  </Field>
                  <Field label="地区代码">
                    <UsageLocationSelect
                      value={profile.usage_location}
                      onChange={(val) => setProfile({ ...profile, usage_location: val })}
                      allowEmpty={false}
                      emptyLabel="未设置"
                    />
                  </Field>
                </div>

                <CollapsibleSection title="危险操作" tone="danger">
                  <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                    <div className="text-slate-600">
                      {protectedDelete
                        ? '该用户拥有目录角色或角色未核实，无法直接删除。'
                        : '将用户移入回收站，30 天内可恢复。'}
                    </div>
                    <Button
                      size="sm"
                      variant="danger-soft"
                      disabled={isDirty || saving || protectedDelete}
                      icon={<Trash2 className="w-3.5 h-3.5" />}
                      onClick={() => setDeleteOpen(true)}
                    >
                      删除用户
                    </Button>
                  </div>
                </CollapsibleSection>
              </div>
            )}

            {tab === 'licenses' && (
              <div className="space-y-3">
                {detail.licenses_unknown && <Notice tone="warning">许可未核实，已暂停修改。</Notice>}
                <div className="relative">
                  <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
                  <Input
                    aria-label="搜索许可" value={licSearch}
                    onChange={(e) => setLicSearch(e.target.value)}
                    placeholder="搜索许可证…"
                    className="pl-8 sm:h-8 text-xs"
                  />
                </div>
                {(() => {
                  const searching = Boolean(licSearch.trim())
                  const primaryList = searching
                    ? sortedSkus
                    : sortedSkus.filter((s) => selectedSkuIds.includes(s.sku_id) || !isFreeOrViralSku(s))
                  const foldedFreeList = searching
                    ? []
                    : sortedSkus.filter((s) => !selectedSkuIds.includes(s.sku_id) && isFreeOrViralSku(s))
                  const renderItem = (s: SkuInfo) => {
                    const checked = selectedSkuIds.includes(s.sku_id)
                    const source = detail.licenses.find(l => l.sku_id === s.sku_id)
                    const disabled = detail.licenses_unknown || source?.inherited || source?.source_unknown || (!checked && s.available === 0)
                    return (
                      <label
                        key={s.sku_id}
                        className={`flex flex-col sm:flex-row sm:items-center sm:justify-between px-3 py-2.5 text-sm gap-1.5 sm:gap-2 ${
                          disabled
                            ? 'opacity-55 cursor-not-allowed'
                            : checked
                              ? 'bg-blue-50/50 cursor-pointer'
                              : 'hover:bg-slate-50 cursor-pointer'
                        }`}
                      >
                        <div className="flex items-center gap-2.5 min-w-0">
                          <Checkbox
                            checked={checked}
                            disabled={disabled}
                            onChange={(e) =>
                              setSelectedSkuIds((prev) =>
                                e.target.checked ? [...prev, s.sku_id] : prev.filter((id) => id !== s.sku_id),
                              )
                            }
                          />
                          <div className="min-w-0">
                            <div className="text-sm font-medium text-slate-800 truncate">
                              {s.product_name}
                              {source?.inherited && <span className="text-xs text-slate-500 ml-1.5">· 组继承</span>}
                              {source?.source_unknown && <span className="text-xs text-slate-500 ml-1.5">· 来源未核实</span>}
                            </div>
                            <div className="text-[12.5px] font-mono text-slate-400 truncate">{s.sku_part_number}</div>
                          </div>
                        </div>
                        <Badge tone={s.available > 0 ? 'success' : 'neutral'} className="self-end sm:self-auto shrink-0">
                          {formatSeatSummary(s.used, s.available, s.total)}
                        </Badge>
                      </label>
                    )
                  }
                  return (
                    <div className="space-y-3 max-h-[58vh] overflow-y-auto scrollbar-thin pr-0.5">
                      {primaryList.length > 0 && (
                        <div className="border border-slate-200 rounded-xl divide-y divide-slate-100 overflow-hidden">
                          {primaryList.map(renderItem)}
                        </div>
                      )}
                      {foldedFreeList.length > 0 && (
                        <CollapsibleSection
                          title={`展开其他免费/自助试用订阅 (${foldedFreeList.length})`}
                          defaultOpen={primaryList.length === 0}
                        >
                          <div className="-mx-3.5 -my-3 divide-y divide-slate-100">
                            {foldedFreeList.map(renderItem)}
                          </div>
                        </CollapsibleSection>
                      )}
                    </div>
                  )
                })()}
              </div>
            )}

            {tab === 'roles' && (
              <div className="space-y-3">
                {detail.roles_unknown && (
                  <div className="text-xs text-amber-700 bg-amber-50 border border-amber-200 rounded-lg px-3 py-2">
                    当前角色信息未核实，已暂停修改。
                  </div>
                )}
                <div className="relative">
                  <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
                  <Input
                    aria-label="搜索目录角色" value={roleSearch}
                    onChange={(e) => setRoleSearch(e.target.value)}
                    placeholder="搜索目录角色…"
                    className="pl-8 sm:h-8 text-xs"
                  />
                </div>
                <div className="border border-slate-200 rounded-xl grid grid-cols-1 sm:grid-cols-2 gap-1 p-2 max-h-[58vh] overflow-y-auto scrollbar-thin">
                  {sortedRoles.map((r) => {
                    const checked = selectedRoleIds.includes(r.id)
                    return (
                      <label
                        key={r.id}
                        className={`flex items-center gap-2 px-2.5 py-2 text-xs rounded-lg cursor-pointer transition-colors ${
                          checked ? 'bg-blue-50 text-blue-800 font-medium' : 'hover:bg-slate-50 text-slate-700'
                        }`}
                      >
                        <Checkbox
                          checked={checked}
                          disabled={detail.roles_unknown}
                          onChange={(e) =>
                            setSelectedRoleIds((prev) =>
                              e.target.checked ? [...prev, r.id] : prev.filter((id) => id !== r.id),
                            )
                          }
                        />
                        <span className="truncate">{r.display_name}</span>
                      </label>
                    )
                  })}
                </div>
              </div>
            )}
          </fieldset></>
        ) : null}
      </Drawer>

      <ConfirmDialog open={changeReview} title={roleChange ? '核对角色变更' : '核对许可变更'} danger={!!removing.length || roleChange}
        message={<div className="space-y-2 break-all">
          <strong>{activeOrg?.name} · {detail?.user_principal_name}</strong>
          {adding.length > 0 && <div>新增 {adding.join('、')}</div>}
          {removing.length > 0 && <div>移除 {removing.join('、')}</div>}
        </div>} confirmText="确认保存" loading={saving} onConfirm={handleSave} onCancel={() => setChangeReview(false)} />
      <ConfirmDialog
        open={Boolean(pendingAction)}
        title="放弃未保存的修改？"
        message="当前标签页的修改尚未保存，离开后会丢失。"
        confirmText="放弃修改" cancelText="继续编辑"
        danger
        onCancel={() => setPendingAction(null)}
        onConfirm={() => {
          const action = pendingAction
          setPendingAction(null)
          discardCurrent()
          if (action?.type === 'close') onClose()
          else if (action?.type === 'tab') setTab(action.next)
        }}
      />

      <ConfirmDialog
        open={enableOpen}
        title="启用账号"
        message={`${activeOrg?.name} · 允许 ${detail?.user_principal_name} 重新登录？`}
        onCancel={() => setEnableOpen(false)}
        onConfirm={() => handleToggleEnabled(true)}
        loading={saving}
        confirmText="确认启用"
      />
      <ConfirmDialog
        open={disableOpen}
        title="禁用用户"
        message={
          <>
            {activeOrg?.name} · 确定禁用 <strong>{detail?.user_principal_name}</strong> 吗？
          </>
        }
        extra={
          <Checkbox
            checked={disableRevoke}
            onChange={(e) => setDisableRevoke(e.target.checked)}
            label="同时撤销登录会话"
          />
        }
        confirmText="确认禁用"
        danger
        loading={saving}
        onCancel={() => setDisableOpen(false)}
        onConfirm={() => handleToggleEnabled(false)}
      />

      <ConfirmDialog
        open={revokeOpen}
        title="撤销登录会话"
        message={
          <>
            {activeOrg?.name} · 确定撤销 <strong>{detail?.user_principal_name}</strong> 的所有登录会话吗？对方将被强制下线。
          </>
        }
        confirmText="确认撤销"
        loading={saving}
        onCancel={() => setRevokeOpen(false)}
        onConfirm={handleRevoke}
      />

      <ConfirmDialog
        open={deleteOpen}
        title="删除用户"
        message={
          <>
            {activeOrg?.name} · 确定将 <strong>{detail?.user_principal_name}</strong> 移入回收站吗？（30 天内可恢复）
          </>
        }
        confirmText="确认删除"
        danger
        loading={saving}
        onCancel={() => setDeleteOpen(false)}
        onConfirm={handleDelete}
      />
    </>
  )
}
