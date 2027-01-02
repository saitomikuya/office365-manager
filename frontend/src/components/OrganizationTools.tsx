import { useEffect, useRef, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { Activity, FolderInput, Pin, PinOff, Plus, RefreshCw, ShieldCheck } from 'lucide-react'
import { api } from '../api/client'
import type { Organization, OrgPermissionCheckResult, Scan, ScanKind } from '../api/types'
import { useOrg } from '../context/OrgContext'
import { storeSummary } from '../lib/inventory'
import { invalidate, useQuery } from '../lib/query'
import { Button, Card, ConfirmDialog, ProgressBar, type MenuItem } from '../ui'
import { OrgFormModal, OrgImportModal, OrgPermissionModal, OrgSummaryModal } from './OrgModals'
import { useToast } from './Toast'

const names: Record<ScanKind, string> = {
  summary: '更新全部概况',
  connection: '检测全部连接',
  permissions: '检测连接与权限',
  sync: '同步全部组织',
}
const menuKinds: ScanKind[] = ['sync']
const symbols: Record<ScanKind, typeof RefreshCw> = {
  summary: RefreshCw,
  connection: Activity,
  permissions: ShieldCheck,
  sync: RefreshCw,
}

function ScanProgress({ initial, finish }: { initial: Scan; finish: (s: Scan) => void }) {
  const { showToast } = useToast()
  const [stopping, setStopping] = useState(false)
  const last = useRef('')
  const { data, error, refetch, mutate } = useQuery('scan:' + initial.id,
    signal => api.scanStatus(initial.kind, signal), { staleTime: 900, refetchInterval: s => s.running ? 1800 : 0 })
  const scan = data ?? initial
  useEffect(() => {
    if (!scan.running && last.current !== scan.id) {
      last.current = scan.id
      finish(scan)
    }
  }, [scan, finish])
  const stop = async () => {
    setStopping(true)
    try { mutate(await api.cancelScan(scan)) }
    catch (err: any) { showToast(err.message, 'error'); void refetch() }
    finally { setStopping(false) }
  }
  return <Card className="space-y-2">
    <div className="flex flex-wrap gap-2 items-center justify-between text-sm">
      <span role="status">{names[scan.kind]} · {scan.done} / {scan.total}</span>
      {error ? <Button size="sm" onClick={() => void refetch()}>重读进度</Button> :
        <Button size="sm" disabled={scan.cancelled} loading={stopping} onClick={stop}>
          {scan.cancelled ? '等待当前项结束' : '取消未开始项'}
        </Button>}
    </div>
    {error && <div role="alert" className="text-rose-700 text-sm">{error}</div>}
    <ProgressBar value={scan.total ? scan.done * 100 / scan.total : 0} />
  </Card>
}

export function useOrgTools(scans?: Scan[]) {
  const { orgs, refreshOrgs, setActiveOrgId, mergeOrgStatus, pinned, togglePin } = useOrg()
  const navigate = useNavigate()
  const { showToast } = useToast()
  const [editing, setEditing] = useState<Organization | 'add' | null>(null)
  const [importOpen, setImportOpen] = useState(false)
  const [summary, setSummary] = useState<Organization | null>(null)
  const [permissions, setPermissions] = useState<OrgPermissionCheckResult[]>([])
  const [testing, setTesting] = useState('')
  const [refreshingId, setRefreshingId] = useState('')
  const [confirm, setConfirm] = useState<ScanKind | null>(null)
  const [starting, setStarting] = useState(false)
  const [jobs, setJobs] = useState<Scan[]>([])
  const [completed, setCompleted] = useState<Scan | null>(null)
  const completedIds = useRef(new Set<string>())
  useEffect(() => {
    if (scans?.length) setJobs(prev => [
      ...prev, ...scans.filter(job => !completedIds.current.has(job.id) && !prev.some(s => s.id === job.id)),
    ])
  }, [scans])

  const pinItem = (org: Organization): MenuItem => ({
    icon: pinned.includes(org.id) ? <PinOff size={16} /> : <Pin size={16} />,
    label: pinned.includes(org.id) ? '取消固定' : '固定到侧栏',
    onClick: () => togglePin(org.id),
  })
  const createUser = (org: Organization) => {
    setActiveOrgId(org.id)
    navigate('/users?new=1&org=' + encodeURIComponent(org.id))
  }
  const manage = (org: Organization) => {
    setActiveOrgId(org.id)
    setSummary(null)
    navigate('/users')
  }
  const refreshOne = async (org: Organization) => {
    if (refreshingId || testing) return
    setRefreshingId(org.id)
    try {
      const res = await api.getOrgSummary(org.id, true)
      if (res.organization) mergeOrgStatus({ ...res.organization, default_domain: res.overview.default_domain })
      storeSummary(res)
      invalidate('overview:', false, true)
      invalidate('dashboard:', false, true)
      showToast(`已刷新 ${org.name}`, 'success')
    } catch (err: any) {
      showToast(err.message || '刷新失败', 'error')
    } finally {
      setRefreshingId('')
    }
  }
  const check = async (org: Organization, detailed: boolean) => {
    if (testing) return
    setTesting(org.id)
    try {
      if (detailed) {
        const result = await api.checkOrgPermissions(org.id)
        if (result.organization) mergeOrgStatus(result.organization)
        setPermissions([result])
      } else {
        const result = await api.testOrg(org.id)
        mergeOrgStatus(result)
        const ok = result.api_status === 'ok'
        showToast(org.name + (ok ? ' 连接正常' : ' · ' + (result.api_last_error || '连接失败')), ok ? 'success' : 'error')
      }
      invalidate('dashboard:')
    } catch (err: any) { showToast(err.message || '检测失败', 'error') }
    finally { setTesting('') }
  }

  const startScan = async (kind: ScanKind) => {
    if (starting || jobs.some(s => s.kind === kind)) return
    setStarting(true)
    try {
      const job = await api.startScan(kind)
      setJobs(prev => prev.filter(s => s.kind !== job.kind).concat(job))
      setCompleted(null)
      invalidate('dashboard:', false, true)
      invalidate('overview:', false, true)
      setConfirm(null)
    } catch (err: any) { showToast(err.message, 'error') }
    finally { setStarting(false) }
  }
  const start = async () => {
    if (!confirm) return
    await startScan(confirm)
  }
  const requestSyncAll = () => {
    if (!orgs.length || jobs.some(s => s.kind === 'sync')) return
    if (orgs.length <= 15) void startScan('sync')
    else setConfirm('sync')
  }
  const finish = (job: Scan) => {
    completedIds.current.add(job.id)
    setJobs(prev => prev.filter(s => s.kind !== job.kind))
    setCompleted(job)
    if (job.kind === 'summary' || job.kind === 'sync') invalidate('summary:', true)
    invalidate('overview:')
    invalidate('dashboard:')
    void refreshOrgs()
  }
  const scanItems: MenuItem[] = menuKinds.map(kind => {
    const Icon = symbols[kind]
    return {
      icon: <Icon size={16} />,
      label: names[kind],
      hint: '同时刷新概况与权限状态',
      disabled: !orgs.length || jobs.some(s => s.kind === kind),
      onClick: () => (kind === 'sync' ? requestSyncAll() : setConfirm(kind)),
    }
  })
  const importItem: MenuItem = { label: '导入 CSV / config.json', icon: <FolderInput size={16} />, onClick: () => setImportOpen(true) }
  const addButton = <Button variant="primary" icon={<Plus size={16} />} onClick={() => setEditing('add')}>{orgs.length ? '新增组织' : '接入第一个组织'}</Button>
  const progress = <>
    {jobs.map(s => <ScanProgress key={s.id} initial={s} finish={finish} />)}
    {completed?.result && <Card className="flex flex-wrap gap-2 items-center text-sm" >
      <span role="status" className="flex-1 min-w-[165px]">
        {names[completed.kind]}{completed.cancelled ? '已停止' : '完成'} · 共 {completed.done} 个组织
        {completed.kind === 'sync' || completed.kind === 'permissions'
          ? `（授权完整 ${completed.result.ok - (completed.result.partial || 0)} · 需关注 ${(completed.result.partial || 0) + completed.result.error}）`
          : `${completed.result.partial ? ' · 部分可用 ' + completed.result.partial : ''} · 异常 ${completed.result.error}`}
      </span>
      {(completed.kind === 'permissions' || completed.kind === 'sync') && completed.done > 0 &&
        <Button size="sm" onClick={() => setPermissions(completed.result!.results as OrgPermissionCheckResult[])}>查看权限报告</Button>}
      <Button variant="ghost" size="sm" onClick={() => setCompleted(null)}>关闭</Button>
    </Card>}
  </>
  const dialogs = <>
    <ConfirmDialog open={!!confirm} title={confirm ? names[confirm] : ''} confirmText="开始同步" loading={starting}
      message={<>将分批同步全部 <strong>{orgs.length}</strong> 个组织的概况与权限状态。可继续使用其他页面，也可取消未开始的检测。</>}
      onConfirm={start} onCancel={() => setConfirm(null)} />
    <OrgFormModal open={!!editing} editingOrg={editing === 'add' ? null : editing} orgs={orgs}
      onClose={() => setEditing(null)} onSaved={(saved, { isCreate, testAfter }) => {
        if (isCreate && testAfter) void check(saved, false)
      }} />
    <OrgImportModal open={importOpen} onClose={() => setImportOpen(false)} />
    <OrgSummaryModal open={!!summary} org={summary} onClose={() => setSummary(null)}
      checkingPermissions={!!testing} onCheckPermissions={org => void check(org, true)} onManageUsers={manage}
      onRefreshed={(_, res) => storeSummary(res)} />
    <OrgPermissionModal
      open={!!permissions.length}
      title={permissions.length === 1 ? `${permissions[0].org_name} · 权限检测结果` : '连接与权限检测报告'}
      results={permissions}
      rechecking={!!testing}
      onRecheck={permissions.length === 1 ? (orgId) => {
        const target = orgs.find(o => o.id === orgId)
        if (target) void check(target, true)
      } : undefined}
      onClose={() => setPermissions([])}
    />
  </>
  return {
    manage, createUser, pinItem, check, refreshOne, refreshingId, setSummary, setEditing, testing,
    importItem, setImportOpen, scanItems, requestSyncAll, addButton, progress, dialogs,
    scanning: jobs.length > 0, syncing: starting || jobs.some(s => s.kind === 'sync' || s.kind === 'summary'),
  }
}
