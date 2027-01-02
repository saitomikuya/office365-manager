import React, { useEffect, useRef, useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import { ChevronLeft, ChevronRight, Download, Eye, EyeOff, Plus, RefreshCw, RotateCcw, Search, Trash2, Upload } from 'lucide-react'
import { api, downloadFile } from '../api/client'
import type { AuditLogItem, SkuMappingItem } from '../api/types'
import { CollapsibleSection } from '../components/CollapsibleSection'
import { useToast } from '../components/Toast'
import { useAuth } from '../context/AuthContext'
import { useOrg } from '../context/OrgContext'
import { useUnsaved } from '../context/LeaveGuard'
import { useDebouncedValue, useMedia } from '../lib/hooks'
import { invalidate, setQueryData, useQuery } from '../lib/query'
import {
  Badge,
  Button,
  Card,
  Checkbox,
  ConfirmDialog,
  EmptyState,
  Field,
  IconButton,
  InlineProgress,
  Input,
  Menu,
  Modal,
  Notice,
  PageHeader,
  Select,
  TableSkeleton,
  Tabs,
} from '../ui'
import {
  AUDIT_CATEGORY_LABELS,
  AUDIT_STATUS_LABELS,
  formatDateTime,
  getPasswordStrength,
  setDefaultTimeZone,
} from '../utils/format'

type TabKey = 'general' | 'security' | 'audit' | 'advanced'

const COMMON_TIMEZONES = [
  'Asia/Shanghai',
  'Asia/Hong_Kong',
  'Asia/Taipei',
  'Asia/Tokyo',
  'Asia/Singapore',
  'UTC',
  'Europe/London',
  'America/New_York',
  'America/Los_Angeles',
]

function normalizeTab(raw: string | null): TabKey {
  if (raw === 'security' || raw === 'audit' || raw === 'general' || raw === 'advanced') return raw
  if (raw === 'alerts') return 'general'
  if (raw === 'skus') return 'advanced'
  return 'general'
}

export function SettingsPage() {
  const [searchParams, setSearchParams] = useSearchParams()
  const { logout, refreshMe, user } = useAuth()
  const { orgs } = useOrg()
  const { showToast } = useToast()

  const tab = normalizeTab(searchParams.get('tab'))
  const compact = useMedia('(max-width: 850px)')

  // General settings
  const { data: remoteSettings, error: settingsQueryError, refetch: refetchSettings } = useQuery<Record<string, string>>(
    'settings',
    () => api.getSettings(),
    { staleTime: 300_000 },
  )
  const [sysSettings, setSysSettings] = useState<Record<string, string>>({
    license_low_threshold: '5',
    license_low_percent: '10',
    license_expiry_warning_days: '30',
    default_concurrency: '8',
    password_change_policy: 'preserve',
    timezone: 'Asia/Shanghai',
  })
  const [saved, setSaved] = useState<Record<string, string> | null>(null)
  const loaded = Boolean(saved)
  const dirty = !!saved && Object.keys(sysSettings).some((key) => sysSettings[key] !== saved[key])
  const configError = Boolean(settingsQueryError && !saved)
  const [customTzMode, setCustomTzMode] = useState(false)
  const [savingSettings, setSavingSettings] = useState(false)
  const [diagMetrics, setDiagMetrics] = useState<Record<string, number> | null>(null)
  const [diagLoading, setDiagLoading] = useState(false)
  const loadDiagnostics = () => {
    if (diagLoading) return
    setDiagLoading(true)
    api.dashboard()
      .then((d) => setDiagMetrics(d.metrics || null))
      .catch(() => {})
      .finally(() => setDiagLoading(false))
  }

  useEffect(() => {
    if (!remoteSettings || dirty) return
    setSysSettings(remoteSettings)
    setSaved(remoteSettings)
    setCustomTzMode(Boolean(remoteSettings.timezone && !COMMON_TIMEZONES.includes(remoteSettings.timezone)))
  }, [remoteSettings, dirty])

  useEffect(() => {
    if (tab === 'general' || !saved) return
    setSysSettings(saved)
    setCustomTzMode(!COMMON_TIMEZONES.includes(saved.timezone))
  }, [tab, saved])
  const switchTab = (next: TabKey) => {
    if (next !== tab) setSearchParams({ tab: next })
  }

  const handleSaveSettings = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!loaded || !dirty || savingSettings || configError) return
    setSavingSettings(true)
    try {
      const changes = Object.fromEntries(Object.entries(sysSettings).filter(([key, value]) => saved?.[key] !== value))
      const updated = await api.updateSettings(changes)
      setSysSettings(updated)
      setSaved(updated)
      setQueryData('settings', updated)
      if (Object.keys(changes).some(k => k.startsWith('license_'))) {
        for (const prefix of ['summary:', 'meta:', 'dashboard:', 'overview:']) invalidate(prefix)
      }
      invalidate('audit:')
      if (updated.timezone) setDefaultTimeZone(updated.timezone)
      if (changes.timezone) await refreshMe()
      showToast('已保存', 'success')
    } catch (err: any) {
      showToast(err.message || '保存失败', 'error')
    } finally {
      setSavingSettings(false)
    }
  }

  // Security tab
  const [pwForm, setPwForm] = useState({ current_password: '', new_password: '', confirm_password: '' })
  const [showPw, setShowPw] = useState(false)
  const [savingPw, setSavingPw] = useState(false)
  const [turnstileSiteKey, setTurnstileSiteKey] = useState('')
  const [turnstileSecretInput, setTurnstileSecretInput] = useState('')
  const [turnstileSecretConfigured, setTurnstileSecretConfigured] = useState(false)
  const [showTurnstileSecret, setShowTurnstileSecret] = useState(false)
  const [turnstileLoaded, setTurnstileLoaded] = useState(false)
  const [turnstileError, setTurnstileError] = useState('')
  const [savingTurnstile, setSavingTurnstile] = useState(false)
  const [clearSecret, setClearSecret] = useState(false)
  const [savedSite, setSavedSite] = useState('')
  const verificationDirty = turnstileLoaded && (savedSite !== turnstileSiteKey || !!turnstileSecretInput)
  useUnsaved((tab === 'general' && dirty) || (tab === 'security' &&
    (verificationDirty || Object.values(pwForm).some(Boolean))))

  const loadTurnstileSettings = React.useCallback(() => {
    setTurnstileLoaded(false)
    setTurnstileError('')
    return api
      .getTurnstileSettings()
      .then((res) => {
        setSavedSite(res.site_key || '')
        setTurnstileSiteKey(res.site_key || '')
        setTurnstileSecretConfigured(Boolean(res.secret_configured))
        setTurnstileError('')
        setTurnstileLoaded(true)
      })
      .catch((err: any) => {
        setTurnstileError(err?.message || '读取 Turnstile 配置失败')
        setTurnstileLoaded(false)
      })
  }, [])
  useEffect(() => {
    if (tab !== 'security') {
      setShowPw(false)
      setShowTurnstileSecret(false)
      setTurnstileSecretInput('')
      setPwForm({ current_password: '', new_password: '', confirm_password: '' })
      return
    }
    void loadTurnstileSettings()
  }, [tab, loadTurnstileSettings])

  const handleSaveTurnstile = async (e: React.FormEvent) => {
    e.preventDefault()
    setSavingTurnstile(true)
    try {
      const res = await api.updateTurnstileSettings({
        site_key: turnstileSiteKey.trim(),
        secret_key: turnstileSecretInput.trim() || undefined,
      })
      setTurnstileSiteKey(res.site_key || '')
      setSavedSite(res.site_key || '')
      setTurnstileSecretConfigured(Boolean(res.secret_configured))
      invalidate('sr:campaigns')
      invalidate('audit:')
      setTurnstileSecretInput('')
      showToast('Turnstile 配置已保存', 'success')
    } catch (err: any) {
      showToast(err.message || '保存失败', 'error')
    } finally {
      setSavingTurnstile(false)
    }
  }

  const handleClearTurnstileSecret = async () => {
    setSavingTurnstile(true)
    try {
      const res = await api.updateTurnstileSettings({
        site_key: turnstileSiteKey.trim(),
        clear_secret: true,
      })
      setSavedSite(res.site_key || '')
      setTurnstileSecretConfigured(Boolean(res.secret_configured))
      invalidate('sr:campaigns')
      invalidate('audit:')
      setTurnstileSecretInput('')
      setClearSecret(false)
      showToast('验证密钥已清除', 'success')
    } catch (err: any) {
      showToast(err.message || '清除失败', 'error')
    } finally {
      setSavingTurnstile(false)
    }
  }
  const pwStrength = getPasswordStrength(pwForm.new_password)
  const pwMismatch = Boolean(pwForm.confirm_password && pwForm.new_password !== pwForm.confirm_password)

  const handleChangePassword = async (e: React.FormEvent) => {
    e.preventDefault()
    if (pwMismatch || savingPw) return
    setSavingPw(true)
    try {
      await api.changePassword(pwForm.current_password, pwForm.new_password, pwForm.confirm_password)
      setPwForm({ current_password: '', new_password: '', confirm_password: '' })
      showToast('密码已更新，请重新登录', 'success')
      await logout()
    } catch (err: any) {
      showToast(err.message || '修改失败', 'error')
    } finally {
      setSavingPw(false)
    }
  }

  // Audit tab
  const [auditPage, setAuditPage] = useState(1)
  const [auditCategory, setAuditCategory] = useState('')
  const [auditStatus, setAuditStatus] = useState('')
  const [auditOrgId, setAuditOrgId] = useState('')
  const [auditSearchInput, setAuditSearchInput] = useState('')
  const auditSearch = useDebouncedValue(auditSearchInput.trim(), 250)
  const [selectedAudit, setSelectedAudit] = useState<AuditLogItem | null>(null)

  const auditWaiting = auditSearchInput.trim() !== auditSearch
  const auditKey =
    tab === 'audit' && !auditWaiting ? `audit:${auditCategory}:${auditStatus}:${auditOrgId}:${auditSearch}:${auditPage}` : null
  const { data: auditData, error: auditError, refetch: reloadAudit, loading: auditLoading, fetching: auditFetching } = useQuery<{
    items: AuditLogItem[]
    total: number
  }>(
    auditKey,
    (signal) =>
      api.listAuditLogs(
        {
          category: auditCategory || undefined,
          status: auditStatus || undefined,
          org_id: auditOrgId || undefined,
          search: auditSearch || undefined,
          page: auditPage,
        },
        signal,
      ),
    { staleTime: 10_000 },
  )

  // Advanced / SKU tab
  const [skuPage, setSkuPage] = useState(1)
  const [skuSearchInput, setSkuSearchInput] = useState('')
  const skuSearch = useDebouncedValue(skuSearchInput.trim(), 250)
  const [skuCustomOnly, setSkuCustomOnly] = useState(false)
  const [skuModalOpen, setSkuModalOpen] = useState(false)
  const [editingSkuKey, setEditingSkuKey] = useState<string | null>(null)
  const [skuForm, setSkuForm] = useState({ sku_part_number: '', product_name: '' })
  const [savingSku, setSavingSku] = useState(false)
  const [deletingSku, setDeletingSku] = useState<SkuMappingItem | null>(null)
  const [deletingSkuBusy, setDeletingSkuBusy] = useState(false)
  const skuFileRef = useRef<HTMLInputElement>(null)

  const [skuDirty, setSkuDirty] = useState(false)
  const closeSku = useUnsaved(skuModalOpen && skuDirty, () => setSkuModalOpen(false))
  const skuWaiting = skuSearchInput.trim() !== skuSearch
  const skuKey = tab === 'advanced' && !skuWaiting ? `skus:${skuSearch}:${skuCustomOnly}:${skuPage}` : null
  const {
    data: skuData,
    error: skuError,
    loading: skuLoading,
    fetching: skuFetching,
    refetch: refetchSkus,
  } = useQuery<{ items: SkuMappingItem[]; total: number }>(
    skuKey,
    (signal) =>
      api.listSkuMappings({ search: skuSearch, custom_only: skuCustomOnly, page: skuPage, page_size: 50 }, signal),
    { staleTime: 30_000 },
  )

  useEffect(() => {
    if (!skuData) return
    const maxPage = Math.max(1, Math.ceil(skuData.total / 50))
    if (skuPage > maxPage) setSkuPage(maxPage)
  }, [skuData, skuPage])

  const refreshMappings = () => {
    for (const prefix of ['skus:', 'meta:', 'users:', 'badges:', 'summary:', 'dashboard:', 'overview:', 'card:']) invalidate(prefix)
  }

  const handleSaveSku = async (e: React.FormEvent) => {
    e.preventDefault()
    setSavingSku(true)
    try {
      await api.saveSkuMapping(skuForm.sku_part_number.trim(), skuForm.product_name.trim())
      showToast('已保存', 'success')
      setSkuModalOpen(false)
      refreshMappings()
    } catch (err: any) {
      showToast(err.message || '保存失败', 'error')
    } finally {
      setSavingSku(false)
    }
  }

  const handleDeleteSku = async () => {
    if (!deletingSku) return
    setDeletingSkuBusy(true)
    try {
      const res = await api.deleteSkuMapping(deletingSku.sku_part_number)
      showToast(res.action === 'reset' ? '已恢复默认' : '已删除', 'success')
      setDeletingSku(null)
      refreshMappings()
    } catch (err: any) {
      showToast(err.message || '删除失败', 'error')
    } finally {
      setDeletingSkuBusy(false)
    }
  }

  const [importOpen, setImportOpen] = useState(false)
  const [skuDragging, setSkuDragging] = useState(false)
  const [pendingSku, setPendingSku] = useState<File | null>(null)
  const [importing, setImporting] = useState(false)
  const handleImportSku = async () => {
    const file = pendingSku
    if (!file || importing) return
    setImporting(true)
    try {
      const res = await api.importSkuMappings(file)
      showToast(`导入完成：新增 ${res.added}，更新 ${res.updated}，跳过 ${res.skipped}`, 'success')
      setImportOpen(false)
      refreshMappings()
    } catch (err: any) {
      showToast(err.message || '导入失败', 'error')
    } finally {
      setImporting(false)
      setPendingSku(null)
    }
  }

  const [exportAudit, setExportAudit] = useState<{ key: string; count: number }>()
  const [exporting, setExporting] = useState(false)
  const exportLocked = !auditKey || !auditData?.total || !!auditError || auditFetching || exporting
  const handleExportAudit = async () => {
    if (!exportAudit || exportLocked || auditKey !== exportAudit.key || auditData?.total !== exportAudit.count) return
    setExporting(true)
    const qs = new URLSearchParams({ expected_count: String(exportAudit.count) })
    if (auditCategory) qs.set('category', auditCategory)
    if (auditStatus) qs.set('status', auditStatus)
    if (auditOrgId) qs.set('org_id', auditOrgId)
    if (auditSearch) qs.set('search', auditSearch)
    const suffix = qs.toString() ? `?${qs.toString()}` : ''
    try {
      const headers = await downloadFile(`/api/audit-logs/export${suffix}`, 'audit_logs.csv')
      const n = Number(headers.get('X-Record-Count'))
      if (n !== exportAudit.count) throw new Error('导出条数未核实，请刷新后重试')
      showToast(`已导出 ${n} 条审计记录`, 'success')
    } catch (e) {
      showToast((e as Error).message || '导出失败，请重试', 'error')
      void reloadAudit()
    } finally {
      setExporting(false)
      setExportAudit(undefined)
    }
  }

  return (
    <div className="space-y-3.5 animate-fade-in">
      <PageHeader title="系统设置" meta={`已托管 ${orgs.length} 个租户 · v${user?.version || '2.9.4'}`} />
      <div className="border-b border-slate-200">
        <Tabs
          value={tab}
          onChange={switchTab}
          className="border-b-0"
          items={[
            { key: 'general', label: dirty ? '常规 · 未保存' : '常规' },
            { key: 'security', label: '安全' },
            { key: 'audit', label: '审计日志' },
            { key: 'advanced', label: 'SKU 映射' },
          ]}
        />
      </div>

      {tab === 'general' && (
        <div className="max-w-2xl space-y-3">
          {configError && (
            <Notice
              tone="danger"
              action={
                <Button size="xs" variant="secondary" onClick={() => void refetchSettings(true)}>
                  重新加载
                </Button>
              }
            >
              读取设置失败，已暂停保存。
            </Notice>
          )}
          <Card>
            <form onSubmit={handleSaveSettings}>
              <fieldset className="min-w-0 space-y-5" disabled={!loaded || savingSettings || configError}>
                <div className="flex items-center justify-between gap-2">
                  <h2 className="font-semibold text-base text-slate-900">常规设置</h2>
                  <span role="status" className="text-xs text-slate-500">{savingSettings ? '保存中…' : dirty ? '有未保存的修改' : loaded ? '已保存' : configError ? '读取失败' : '读取中…'}</span>
                </div>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                  <Field label="许可余量预警阈值（个）" hint="剩余席位 ≤ 此数值时预警">
                    <Input
                      type="number" required
                      min={0}
                      value={sysSettings.license_low_threshold ?? '5'}
                      onChange={(e) => setSysSettings({ ...sysSettings, license_low_threshold: e.target.value })}
                    />
                  </Field>
                  <Field label="许可余量预警百分比（%）" hint="剩余比例 ≤ 此值时预警">
                    <Input
                      type="number" required
                      min={0}
                      max={100}
                      value={sysSettings.license_low_percent ?? '10'}
                      onChange={(e) => setSysSettings({ ...sysSettings, license_low_percent: e.target.value })}
                    />
                  </Field>
                  <Field label="订阅到期提前提醒（天）" hint="到期或续订前开始提醒">
                    <Input
                      type="number" required
                      min={0}
                      value={sysSettings.license_expiry_warning_days ?? '30'}
                      onChange={(e) => setSysSettings({ ...sysSettings, license_expiry_warning_days: e.target.value })}
                    />
                  </Field>
                  <Field label="默认任务并发数（1–20）" hint="单个任务可调整。实际请求仍受系统与组织限流约束。">
                    <Input
                      type="number" required
                      min={1}
                      max={20}
                      value={sysSettings.default_concurrency ?? '8'}
                      onChange={(e) => setSysSettings({ ...sysSettings, default_concurrency: e.target.value })}
                    />
                  </Field>
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                  <Field label="首次登录改密" hint="用于新建和重置密码。自助注册按入口设置执行。">
                    <Select value={sysSettings.password_change_policy || 'preserve'}
                      onChange={e => setSysSettings({ ...sysSettings, password_change_policy: e.target.value })}>
                      <option value="preserve">沿用原规则（单个要求，批量不要求）</option>
                      <option value="always">默认要求改密</option>
                      <option value="never">默认不要求改密</option>
                    </Select>
                  </Field>
                  <div className="space-y-1.5">
                  <div className="flex items-center justify-between">
                    <label className="text-sm font-medium text-slate-700">显示时区</label>
                    <button
                      type="button"
                      onClick={() => {
                        if (customTzMode) {
                          if (!COMMON_TIMEZONES.includes(sysSettings.timezone ?? '')) {
                            setSysSettings({ ...sysSettings, timezone: COMMON_TIMEZONES[0] })
                          }
                          setCustomTzMode(false)
                        } else {
                          setCustomTzMode(true)
                        }
                      }}
                      className="text-xs text-blue-600 hover:underline cursor-pointer"
                    >
                      {customTzMode ? '选择常用时区' : '自定义'}
                    </button>
                  </div>
                  {customTzMode ? (
                    <Input
                      className="font-mono"
                      aria-label="显示时区"
                      value={sysSettings.timezone ?? 'Asia/Shanghai'}
                      onChange={(e) => setSysSettings({ ...sysSettings, timezone: e.target.value })}
                      placeholder="例如：Asia/Shanghai"
                    />
                  ) : (
                    <Select
                      aria-label="显示时区"
                      value={sysSettings.timezone ?? 'Asia/Shanghai'}
                      onChange={(e) => setSysSettings({ ...sysSettings, timezone: e.target.value })}
                    >
                      {COMMON_TIMEZONES.map((tz) => (
                        <option key={tz} value={tz}>
                          {tz}
                        </option>
                      ))}
                    </Select>
                  )}
                  </div>
                </div>

                <div className="flex flex-wrap gap-3 items-center pt-1">
                  <Button size="sm" type="submit" variant="primary" loading={savingSettings} disabled={!dirty}>
                    {loaded ? '保存设置' : configError ? '暂不可用' : '正在读取…'}
                  </Button>
                  {dirty && (
                    <Button
                      variant="ghost"
                      size="sm"
                      onClick={() => {
                        if (!saved) return
                        setSysSettings(saved)
                        setCustomTzMode(!COMMON_TIMEZONES.includes(saved.timezone))
                      }}
                    >
                      撤销修改
                    </Button>
                  )}
                </div>
              </fieldset>
            </form>
          </Card>
          <CollapsibleSection title="运行诊断指标" onExpand={loadDiagnostics}>
            {diagLoading && !diagMetrics ? (
              <p className="text-xs text-slate-500">正在读取…</p>
            ) : diagMetrics ? (
              <dl className="flex flex-wrap gap-x-5 gap-y-2 text-xs text-slate-500">
                {[
                  ['目录读取', diagMetrics.read],
                  ['写入', diagMetrics.write],
                  ['限流', diagMetrics.throttled],
                  ['延后发送', diagMetrics.deferred],
                  ['超时', diagMetrics.timeouts],
                  ['结果不明', diagMetrics.uncertain],
                  ['排队中', diagMetrics.queued],
                  ['等待 P95', (diagMetrics.queue_p95_ms || 0) + ' ms'],
                  ['请求 P95', (diagMetrics.request_p95_ms || 0) + ' ms'],
                  [
                    '缓存命中',
                    diagMetrics.cache_hits + diagMetrics.cache_misses
                      ? Math.round((diagMetrics.cache_hits * 100) / (diagMetrics.cache_hits + diagMetrics.cache_misses)) + '%'
                      : '—',
                  ],
                ].map(([label, value]) => (
                  <div key={String(label)} className="flex gap-1">
                    <dt>{label}</dt>
                    <dd className="text-slate-800 tabular-nums">{value ?? 0}</dd>
                  </div>
                ))}
              </dl>
            ) : (
              <p className="text-xs text-slate-500">暂无数据</p>
            )}
          </CollapsibleSection>
        </div>
      )}

      {tab === 'security' && (
        <div className="space-y-3.5 max-w-xl">
          <Card>
            <form onSubmit={handleChangePassword} className="space-y-3">
              <div className="flex items-center justify-between">
                <h2 className="text-sm font-semibold text-slate-900">修改管理员密码</h2>
                <button
                  type="button"
                  onClick={() => setShowPw((v) => !v)}
                  className="inline-flex items-center gap-1 text-xs text-slate-500 hover:text-slate-800 cursor-pointer"
                >
                  {showPw ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                  {showPw ? '隐藏' : '显示'}
                </button>
              </div>

              <Field label="当前密码" required>
                <Input
                  type={showPw ? 'text' : 'password'}
                  required
                  autoComplete="current-password"
                  value={pwForm.current_password}
                  onChange={(e) => setPwForm({ ...pwForm, current_password: e.target.value })}
                />
              </Field>

              <Field label="新密码（至少 5 位）" required>
                <Input
                  type={showPw ? 'text' : 'password'}
                  required
                  minLength={5}
                  autoComplete="new-password"
                  value={pwForm.new_password}
                  onChange={(e) => setPwForm({ ...pwForm, new_password: e.target.value })}
                />
                {pwForm.new_password && (
                  <div className="mt-2 space-y-1">
                    <div className="flex gap-1">
                      {[1, 2, 3, 4].map((lvl) => (
                        <div
                          key={lvl}
                          className={`h-1 flex-1 rounded-full ${pwStrength.score >= lvl ? pwStrength.color : 'bg-slate-200'}`}
                        />
                      ))}
                    </div>
                    <div className="text-[12.5px] text-slate-500">强度：{pwStrength.label}</div>
                  </div>
                )}
              </Field>

              <Field label="确认新密码" required error={pwMismatch ? '两次输入的新密码不一致' : undefined}>
                <Input
                  type={showPw ? 'text' : 'password'}
                  required
                  minLength={5}
                  invalid={pwMismatch}
                  autoComplete="new-password"
                  value={pwForm.confirm_password}
                  onChange={(e) => setPwForm({ ...pwForm, confirm_password: e.target.value })}
                />
              </Field>

              <Button type="submit" variant="primary" loading={savingPw} disabled={pwMismatch}>
                更新密码
              </Button>
            </form>
          </Card>

          <Card>
            <form onSubmit={handleSaveTurnstile} className="space-y-3">
              <div className="flex items-center justify-between gap-2">
                <div>
                  <h2 className="text-sm font-semibold text-slate-900">Cloudflare Turnstile 人机验证</h2>
                  <p className="text-xs text-slate-500 mt-0.5">
                    用于公开自助注册页防刷保护，各注册入口可单独启用或关闭。
                  </p>
                </div>
                <Badge tone={turnstileSiteKey && turnstileSecretConfigured ? 'success' : 'neutral'}>
                  {turnstileSiteKey && turnstileSecretConfigured ? '已就绪' : '未启用'}
                </Badge>
              </div>

              {turnstileError && (
                <Notice
                  tone="danger"
                  action={
                    <Button size="xs" variant="secondary" onClick={loadTurnstileSettings}>
                      重试
                    </Button>
                  }
                >
                  {turnstileError}
                </Notice>
              )}

              <Field label="Site Key（站点公钥）">
                <Input
                  value={turnstileSiteKey}
                  onChange={(e) => setTurnstileSiteKey(e.target.value)}
                  placeholder="例如：0x4AAAAAAA..."
                  className="font-mono text-xs"
                  disabled={!turnstileLoaded}
                />
              </Field>

              <Field
                label="Secret Key（服务端密钥）"
                hint={turnstileSecretConfigured ? '已加密保存，留空保存可保持不变' : '密钥使用 Fernet 加密存储，永不回显明文'}
              >
                <div className="relative">
                  <Input
                    type={showTurnstileSecret ? 'text' : 'password'}
                    value={turnstileSecretInput}
                    onChange={(e) => setTurnstileSecretInput(e.target.value)}
                    placeholder={turnstileSecretConfigured ? '已配置，如需更换请输入新密钥' : '输入 Cloudflare Turnstile Secret Key'}
                    className="font-mono text-xs pr-9"
                    disabled={!turnstileLoaded}
                    autoComplete="off"
                  />
                  <button
                    type="button"
                    onClick={() => setShowTurnstileSecret((v) => !v)}
                    aria-label={showTurnstileSecret ? '隐藏密钥' : '显示密钥'}
                    className="absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-700 cursor-pointer"
                  >
                    {showTurnstileSecret ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                  </button>
                </div>
              </Field>

              <div className="flex flex-wrap items-center gap-2.5">
                <Button type="submit" variant="primary" size="sm" loading={savingTurnstile} disabled={!verificationDirty}>
                  保存配置
                </Button>
                {turnstileSecretConfigured && (
                  <Button
                    type="button"
                    variant="secondary"
                    size="sm"
                    disabled={savingTurnstile || !turnstileLoaded}
                    onClick={() => setClearSecret(true)}
                  >
                    清除密钥
                  </Button>
                )}
              </div>
            </form>
          </Card>
        </div>
      )}

      {tab === 'audit' && (
        <Card padding={false} className="relative overflow-hidden">
          <InlineProgress active={auditFetching} />
          <div className="p-3 sm:p-4 border-b border-slate-200/80 bg-surface space-y-1.5 sm:space-y-0 sm:flex sm:flex-wrap sm:items-center sm:gap-2">
            <div className="relative sm:w-56 lg:w-64">
              <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
              <Input
                data-search-input="true"
                aria-label="搜索操作、目标或详情" value={auditSearchInput}
                onChange={(e) => {
                  setAuditSearchInput(e.target.value)
                  setAuditPage(1)
                }}
                placeholder="搜索操作、目标或详情…"
                className="pl-8 text-xs"
              />
            </div>
            <div className="grid grid-cols-2 gap-1.5 sm:flex sm:items-center sm:gap-2">
              <Select
                aria-label="审计分类" value={auditCategory}
                onChange={(e) => {
                  setAuditPage(1)
                  setAuditCategory(e.target.value)
                }}
                className="sm:w-auto text-xs"
              >
                <option value="">全部分类</option>
                {Object.entries(AUDIT_CATEGORY_LABELS).map(([k, v]) => (
                  <option key={k} value={k}>
                    {v}
                  </option>
                ))}
              </Select>
              <Select
                aria-label="审计结果" value={auditStatus}
                onChange={(e) => {
                  setAuditPage(1)
                  setAuditStatus(e.target.value)
                }}
                className="sm:w-auto text-xs"
              >
                <option value="">全部结果</option>
                <option value="success">成功</option>
                <option value="warning">警告</option>
                <option value="failed">失败</option>
              </Select>
              {orgs.length > 0 && (
                <Select
                  aria-label="审计组织" value={auditOrgId}
                  onChange={(e) => {
                    setAuditPage(1)
                    setAuditOrgId(e.target.value)
                  }}
                  className="col-span-2 sm:col-span-1 sm:w-auto text-xs"
                >
                  <option value="">全部组织</option>
                  {orgs.map((o) => (
                    <option key={o.id} value={o.id} data-search={[o.default_domain, o.notes, o.tenant_id, o.client_id].join(' ')}>
                      {o.name}
                    </option>
                  ))}
                </Select>
              )}
            </div>
            <div className="flex items-center justify-end gap-1.5 sm:ml-auto">
              <IconButton label="刷新" size="sm" variant="secondary" disabled={auditFetching} onClick={() => reloadAudit(true)}>
                <RefreshCw className={`w-3.5 h-3.5 ${auditFetching ? 'animate-spin' : ''}`} />
              </IconButton>
              <Button size="xs" variant="secondary" className="flex-1 sm:flex-initial" icon={<Download className="w-3.5 h-3.5" />} disabled={exportLocked}
                onClick={() => auditData && auditKey && setExportAudit({ key: auditKey, count: auditData.total })}>
                导出 CSV{auditData ? ` · ${auditData.total} 条` : ''}
              </Button>
            </div>
          </div>

          {auditError ? <Notice tone="danger" action={<Button onClick={() => reloadAudit()}>重试</Button>}>{auditError}</Notice>
            : auditWaiting || (auditLoading && !auditData) ? (
            <TableSkeleton rows={6} cols={6} />
          ) : !auditData || auditData.items.length === 0 ? (
            <EmptyState icon={<Search className="w-5 h-5" />} title="暂无匹配的审计记录" />
          ) : (
            <>
              {compact ? (
              <div className="divide-y divide-slate-100">
                {auditData.items.map((l) => (
                  <button
                    key={l.id}
                    type="button"
                    onClick={() => setSelectedAudit(l)}
                    className="w-full px-3 py-2 text-left active:bg-slate-50 space-y-0.5 cursor-pointer"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-sm font-medium text-slate-900 truncate">{l.action}</span>
                      <Badge
                        tone={l.status === 'success' ? 'success' : l.status === 'warning' ? 'warning' : 'danger'}
                      >
                        {AUDIT_STATUS_LABELS[l.status] || l.status}
                      </Badge>
                    </div>
                    <div className="text-[12.5px] text-slate-500 truncate tabular-nums">
                      {[
                        formatDateTime(l.timestamp).slice(5, 16),
                        AUDIT_CATEGORY_LABELS[l.category] || l.category,
                        l.org_name,
                        l.ip_address,
                        l.target,
                      ]
                        .filter(Boolean)
                        .join(' · ')}
                    </div>
                  </button>
                ))}
              </div>
              ) : (
              <div className="tbl-wrap" key={auditKey}>
                <table className="tbl">
                  <thead>
                    <tr>
                      <th>时间</th>
                      <th>分类</th>
                      <th>操作</th>
                      <th>组织</th>
                      <th className="hidden xl:table-cell">目标 / 详情</th>
                      <th className="hidden 2xl:table-cell">来源 IP</th>
                      <th>状态</th>
                    </tr>
                  </thead>
                  <tbody>
                    {auditData.items.map((l) => (
                      <tr
                        key={l.id}
                        className="row-clickable"
                        onClick={() => setSelectedAudit(l)}
                      >
                        <td className="text-xs text-slate-500 whitespace-nowrap tabular-nums">
                          {formatDateTime(l.timestamp)}
                        </td>
                        <td className="whitespace-nowrap">
                          <Badge tone="neutral">{AUDIT_CATEGORY_LABELS[l.category] || l.category}</Badge>
                        </td>
                        <td className="font-medium text-slate-900">
                          <button type="button" className="text-left hover:text-blue-600">{l.action}</button>
                        </td>
                        <td className="text-xs text-slate-600 max-w-[135px] truncate">
                          {l.org_name || '—'}
                        </td>
                        <td className="hidden xl:table-cell text-xs text-slate-500 max-w-[190px] truncate">
                          {[l.target, l.detail].filter(Boolean).join(' · ') || '—'}
                        </td>
                        <td className="hidden 2xl:table-cell font-mono text-xs text-slate-500 max-w-[162px] truncate">
                          {l.ip_address || '—'}
                        </td>
                        <td className="whitespace-nowrap">
                          <Badge
                            tone={l.status === 'success' ? 'success' : l.status === 'warning' ? 'warning' : 'danger'}
                          >
                            {AUDIT_STATUS_LABELS[l.status] || l.status}
                          </Badge>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              )}
            </>
          )}

          {auditData && (
            <div className="px-3 py-2 border-t border-slate-100 flex items-center justify-between text-xs text-slate-500">
              <span className="tabular-nums">
                {auditPage}/{Math.max(1, Math.ceil(auditData.total / 50))} 页 · 共 {auditData.total} 条
              </span>
              <div className="flex items-center gap-1.5">
                <IconButton
                  label="上一页"
                  size="sm"
                  variant="secondary"
                  disabled={auditPage <= 1}
                  onClick={() => setAuditPage((p) => p - 1)}
                >
                  <ChevronLeft className="w-3.5 h-3.5" />
                </IconButton>
                <IconButton
                  label="下一页"
                  size="sm"
                  variant="secondary"
                  disabled={auditPage * 50 >= auditData.total}
                  onClick={() => setAuditPage((p) => p + 1)}
                >
                  <ChevronRight className="w-3.5 h-3.5" />
                </IconButton>
              </div>
            </div>
          )}
        </Card>
      )}

      {tab === 'advanced' && (
        <Card padding={false} className="relative overflow-hidden">
          <InlineProgress active={skuFetching} />
          <div className="p-3 sm:p-4 border-b border-slate-200/80 bg-surface flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-2.5 flex-1 min-w-[200px]">
              <div className="relative flex-1 min-w-[160px] max-w-xs">
                <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
                <Input
                  data-search-input="true"
                  aria-label="搜索 SKU 或中文产品名" value={skuSearchInput}
                  onChange={(e) => {
                    setSkuSearchInput(e.target.value)
                    setSkuPage(1)
                  }}
                  placeholder="搜索 SKU 或中文产品名…"
                  className="pl-8 text-xs"
                />
              </div>
              <Checkbox
                checked={skuCustomOnly}
                onChange={(e) => {
                  setSkuPage(1)
                  setSkuCustomOnly(e.target.checked)
                }}
                label={<span className="text-xs text-slate-600">仅自定义</span>}
              />
            </div>
            <div className="flex items-center justify-end gap-2 w-full sm:w-auto">
              <Menu label="导入与导出" size="sm" items={[
                { label: '导入 SKU 映射', icon: <Upload size={16} />, onClick: () => {
                  setPendingSku(null)
                  setImportOpen(true)
                } },
                { label: '导出全部映射', icon: <Download size={16} />, onClick: () => {
                  downloadFile('/api/skus/export', 'sku_product_mapping.json').catch(e => showToast(e.message, 'error'))
                } },
              ]} />
              <Button
                size="xs"
                variant="primary"
                icon={<Plus className="w-3.5 h-3.5" />}
                onClick={() => {
                  setEditingSkuKey(null)
                  setSkuForm({ sku_part_number: '', product_name: '' })
                  setSkuDirty(false); setSkuModalOpen(true)
                }}
              >
                新增
              </Button>
            </div>
          </div>

          {skuError ? <Notice tone="danger" action={<Button onClick={() => refetchSkus()}>重试</Button>}>{skuError}</Notice>
            : skuWaiting || (skuLoading && !skuData) ? (
            <TableSkeleton rows={6} cols={4} />
          ) : !skuData || skuData.items.length === 0 ? (
            <EmptyState icon={<Search className="w-5 h-5" />} title="未找到匹配的 SKU 映射" />
          ) : (
            <>
              {compact ? (
              <div className="divide-y divide-slate-100">
                {skuData.items.map((it) => (
                  <div key={it.sku_part_number} className="px-3 py-2 flex items-center gap-2">
                    <div className="flex-1 min-w-0">
                      <div className="flex items-center gap-1.5 min-w-0">
                        <span className="text-sm font-medium text-slate-900 truncate">{it.product_name}</span>
                        {it.is_custom && <Badge tone="primary">自定义</Badge>}
                      </div>
                      <div className="text-[12.5px] font-mono text-slate-400 truncate mt-0.5">{it.sku_part_number}</div>
                    </div>
                    <div className="inline-flex items-center gap-0.5 shrink-0">
                      <Button
                        size="xs"
                        variant="ghost"
                        onClick={() => {
                          setEditingSkuKey(it.sku_part_number)
                          setSkuForm({ sku_part_number: it.sku_part_number, product_name: it.product_name })
                          setSkuDirty(false); setSkuModalOpen(true)
                        }}
                      >
                        编辑
                      </Button>
                      {it.is_custom && (
                        <IconButton
                          label={it.is_builtin ? '恢复默认名称' : '删除映射'}
                          size="sm"
                          variant={it.is_builtin ? 'ghost' : 'danger-soft'}
                          onClick={() => setDeletingSku(it)}
                        >
                          {it.is_builtin ? <RotateCcw className="w-3.5 h-3.5" /> : <Trash2 className="w-3.5 h-3.5" />}
                        </IconButton>
                      )}
                    </div>
                  </div>
                ))}
              </div>
              ) : (
              <div className="tbl-wrap" key={skuKey}>
                <table className="tbl">
                  <thead>
                    <tr>
                      <th>SKU 标识</th>
                      <th>中文名称</th>
                      <th>来源</th>
                      <th className="w-[1%] whitespace-nowrap text-right">操作</th>
                    </tr>
                  </thead>
                  <tbody>
                    {skuData.items.map((it) => (
                      <tr key={it.sku_part_number}>
                        <td className="font-mono text-xs text-slate-700">
                          {it.sku_part_number}
                        </td>
                        <td className="font-medium text-slate-900">
                          {it.product_name}
                        </td>
                        <td className="whitespace-nowrap">
                          <Badge tone={it.is_custom ? 'primary' : 'neutral'}>
                            {it.is_custom ? (it.is_builtin ? '已自定义' : '自定义') : '内置'}
                          </Badge>
                        </td>
                        <td className="w-[1%] text-right whitespace-nowrap">
                          <div className="inline-flex items-center gap-1">
                            <Button
                              size="xs"
                              variant="ghost"
                              onClick={() => {
                                setEditingSkuKey(it.sku_part_number)
                                setSkuForm({ sku_part_number: it.sku_part_number, product_name: it.product_name })
                                setSkuDirty(false); setSkuModalOpen(true)
                              }}
                            >
                              编辑
                            </Button>
                            {it.is_custom && (
                              it.is_builtin ? (
                                <Button size="xs" variant="ghost" onClick={() => setDeletingSku(it)}>
                                  恢复默认
                                </Button>
                              ) : (
                                <IconButton
                                  label="删除映射"
                                  size="sm"
                                  variant="danger-soft"
                                  onClick={() => setDeletingSku(it)}
                                >
                                  <Trash2 className="w-3.5 h-3.5" />
                                </IconButton>
                              )
                            )}
                          </div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              )}
            </>
          )}

          {skuData && (
            <div className="px-3 py-2 border-t border-slate-100 flex items-center justify-between text-xs text-slate-500">
              <span className="tabular-nums">
                {skuPage}/{Math.max(1, Math.ceil(skuData.total / 50))} 页 · 共 {skuData.total} 条
              </span>
              <div className="flex items-center gap-1.5">
                <IconButton
                  label="上一页"
                  size="sm"
                  variant="secondary"
                  disabled={skuPage <= 1}
                  onClick={() => setSkuPage((p) => p - 1)}
                >
                  <ChevronLeft className="w-3.5 h-3.5" />
                </IconButton>
                <IconButton
                  label="下一页"
                  size="sm"
                  variant="secondary"
                  disabled={skuPage * 50 >= skuData.total}
                  onClick={() => setSkuPage((p) => p + 1)}
                >
                  <ChevronRight className="w-3.5 h-3.5" />
                </IconButton>
              </div>
            </div>
          )}
        </Card>
      )}

      <Modal
        open={skuModalOpen}
        title={editingSkuKey ? '编辑 SKU 映射' : '新增 SKU 映射'}
        busy={savingSku}
        onClose={closeSku}
        size="sm"
        footer={
          <>
            <Button variant="secondary" onClick={closeSku} disabled={savingSku}>
              取消
            </Button>
            <Button variant="primary" type="submit" form="sku-form" loading={savingSku}>
              保存
            </Button>
          </>
        }
      >
        <form id="sku-form" onChangeCapture={() => setSkuDirty(true)} onSubmit={handleSaveSku} className="space-y-4">
          <Field label="SKU 标识 (skuPartNumber)" required>
            <Input
              required
              readOnly={Boolean(editingSkuKey)}
              disabled={Boolean(editingSkuKey)}
              className="font-mono"
              value={skuForm.sku_part_number}
              onChange={(e) => setSkuForm({ ...skuForm, sku_part_number: e.target.value })}
              placeholder="例如：SPE_E3"
            />
          </Field>
          <Field label="中文产品名称" required>
            <Input
              required
              value={skuForm.product_name}
              onChange={(e) => setSkuForm({ ...skuForm, product_name: e.target.value })}
              placeholder="例如：Microsoft 365 E3"
            />
          </Field>
        </form>
      </Modal>

      <Modal
        open={Boolean(selectedAudit)}
        title="审计记录详情"
        onClose={() => setSelectedAudit(null)}
        size="md"
        footer={
          <Button variant="secondary" onClick={() => setSelectedAudit(null)}>
            关闭
          </Button>
        }
      >
        {selectedAudit && (
          <div className="bg-slate-50 border border-slate-200 rounded-xl divide-y divide-slate-200 text-sm">
            {[
              { k: '时间', v: formatDateTime(selectedAudit.timestamp) },
              { k: '操作', v: selectedAudit.action },
              { k: '分类', v: AUDIT_CATEGORY_LABELS[selectedAudit.category] || selectedAudit.category },
              { k: '状态', v: AUDIT_STATUS_LABELS[selectedAudit.status] || selectedAudit.status },
              { k: '操作人', v: selectedAudit.actor },
              { k: '组织', v: selectedAudit.org_name || '—' },
              { k: '来源 IP', v: selectedAudit.ip_address || '—' },
              { k: '目标', v: selectedAudit.target || '—' },
              { k: '详情', v: selectedAudit.detail || '—' },
            ].map((row) => (
              <div key={row.k} className="px-4 py-2.5 flex items-start justify-between gap-4">
                <span className="text-xs text-slate-500 shrink-0">{row.k}</span>
                <span className="text-xs text-slate-900 font-mono text-right break-all">{row.v}</span>
              </div>
            ))}
          </div>
        )}
      </Modal>

      <Modal
        open={importOpen}
        title="导入 SKU 映射"
        subtitle="支持 JSON 字典或微软官方 Licensing CSV，相同 SKU 会更新为新名称。"
        busy={importing}
        onClose={() => {
          setPendingSku(null)
          setImportOpen(false)
        }}
        size="md"
        footer={
          <>
            <Button
              variant="secondary"
              disabled={importing}
              onClick={() => {
                setPendingSku(null)
                setImportOpen(false)
              }}
            >
              取消
            </Button>
            <Button variant="primary" loading={importing} disabled={!pendingSku} onClick={handleImportSku}>
              确认导入
            </Button>
          </>
        }
      >
        <div className="space-y-3">
          <input
            ref={skuFileRef}
            type="file"
            accept=".json,.csv"
            className="hidden"
            onChange={(e) => {
              const f = e.target.files?.[0] || null
              setPendingSku(f)
              e.target.value = ''
            }}
          />
          <button
            type="button"
            disabled={importing}
            onDragOver={(e) => {
              e.preventDefault()
              setSkuDragging(true)
            }}
            onDragLeave={() => setSkuDragging(false)}
            onDrop={(e) => {
              e.preventDefault()
              setSkuDragging(false)
              const f = e.dataTransfer.files?.[0]
              if (f) setPendingSku(f)
            }}
            onClick={() => skuFileRef.current?.click()}
            className={`w-full border-2 border-dashed rounded-xl p-8 text-center transition-colors cursor-pointer ${
              skuDragging ? 'border-blue-500 bg-blue-50' : 'border-slate-200 hover:border-slate-300 bg-slate-50/50'
            }`}
          >
            <Upload className="w-6 h-6 text-slate-400 mx-auto mb-2" />
            <div className="text-sm font-medium text-slate-800 break-all">
              {pendingSku?.name || '点击选择文件或拖拽到这里'}
            </div>
            <div className="text-xs text-slate-500 mt-1">
              {pendingSku ? '点击可重新选择' : '支持 .json 或 .csv（含 String_Id / Product_Display_Name），最大 10 MB'}
            </div>
          </button>
        </div>
      </Modal>
      <ConfirmDialog open={clearSecret} title="清除验证密钥？" danger
        message="依赖 Turnstile 的入口将暂停注册，重新配置后才能恢复。"
        confirmText="清除密钥" loading={savingTurnstile}
        onConfirm={handleClearTurnstileSecret} onCancel={() => setClearSecret(false)} />
      <ConfirmDialog open={!!exportAudit} title={`导出 ${exportAudit?.count || 0} 条审计记录？`}
        message={<div className="break-all space-y-2">
          <p>{orgs.find(o => o.id === auditOrgId)?.name || '全部组织'} · {AUDIT_CATEGORY_LABELS[auditCategory] || '全部分类'} · {AUDIT_STATUS_LABELS[auditStatus] || '全部结果'}</p>
          {auditSearch && <p>关键词　{auditSearch}</p>}
          <p>包含所有匹配页，可能含账号和来源 IP，请妥善保管。</p>
          {exportAudit && (exportAudit.key !== auditKey || exportAudit.count !== auditData?.total) &&
            <p role="alert">名单已更新，请重新选择导出范围。</p>}
        </div>}
        disabled={exportLocked || exportAudit?.key !== auditKey || exportAudit?.count !== auditData?.total}
        loading={exporting} confirmText="导出 CSV" onConfirm={handleExportAudit} onCancel={() => setExportAudit(undefined)} />
      <ConfirmDialog
        open={!!deletingSku}
        title={deletingSku?.is_builtin ? '恢复默认 SKU 映射' : '删除 SKU 映射'}
        message={
          deletingSku?.is_builtin ? (
            <>
              确定将 <strong>{deletingSku?.sku_part_number}</strong> 恢复为内置默认名称吗？
            </>
          ) : (
            <>
              确定删除 <strong>{deletingSku?.sku_part_number}</strong>（{deletingSku?.product_name}）吗？
            </>
          )
        }
        confirmText={deletingSku?.is_builtin ? '恢复默认' : '确认删除'}
        danger={!deletingSku?.is_builtin}
        loading={deletingSkuBusy}
        onConfirm={handleDeleteSku}
        onCancel={() => setDeletingSku(null)}
      />
    </div>
  )
}
