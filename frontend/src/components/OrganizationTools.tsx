import { useEffect, useRef, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { Activity, CircleGauge, FolderInput, Pin, PinOff, Plus, ShieldCheck } from 'lucide-react'
import { api } from '../api/client'
import type { Organization, OrgPermissionCheckResult, Scan, ScanKind } from '../api/types'
import { useOrg } from '../context/OrgContext'
import { storeSummary } from '../lib/inventory'
import { invalidate, useQuery } from '../lib/query'
import { Button, Card, ConfirmDialog, ProgressBar, type MenuItem } from '../ui'
import { OrgFormModal, OrgImportModal, OrgPermissionModal, OrgSummaryModal } from './OrgModals'
import { useToast } from './Toast'

const names = { summary: '更新全部概况', connection: '检测全部连接', permissions: '检测连接与权限' }
const menuKinds: ScanKind[] = ['summary', 'permissions']
const symbols = { summary: CircleGauge, connection: Activity, permissions: ShieldCheck }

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

  const start = async () => {
    if (!confirm || starting) return
    setStarting(true)
    try {
      const job = await api.startScan(confirm)
      setJobs(prev => prev.filter(s => s.kind !== job.kind).concat(job))
      setCompleted(null)
      invalidate('dashboard:', false, true)
      invalidate('overview:', false, true)
      setConfirm(null)
    } catch (err: any) { showToast(err.message, 'error') }
    finally { setStarting(false) }
  }
  const finish = (job: Scan) => {
    completedIds.current.add(job.id)
    setJobs(prev => prev.filter(s => s.kind !== job.kind))
    setCompleted(job)
    if (job.kind === 'summary') invalidate('summary:', true)
    invalidate('overview:')
    invalidate('dashboard:')
    void refreshOrgs()
  }
  const scanItems: MenuItem[] = menuKinds.map(kind => {
    const Icon = symbols[kind]
    return { icon: <Icon size={16} />, label: names[kind], disabled: !orgs.length || jobs.some(s => s.kind === kind),
      onClick: () => setConfirm(kind) }
  })
  const importItem: MenuItem = { label: '导入 CSV / config.json', icon: <FolderInput size={16} />, onClick: () => setImportOpen(true) }
  const addButton = <Button variant="primary" icon={<Plus size={16} />} onClick={() => setEditing('add')}>{orgs.length ? '新增组织' : '接入第一个组织'}</Button>
  const progress = <>
    {jobs.map(s => <ScanProgress key={s.id} initial={s} finish={finish} />)}
    {completed?.result && <Card className="flex flex-wrap gap-2 items-center text-sm" >
      <span role="status" className="flex-1 min-w-[165px]">
        {names[completed.kind]}{completed.cancelled ? '已停止' : '完成'} · 已检测 {completed.done} / {completed.total}
        {completed.result.partial ? ' · 部分可用 ' + completed.result.partial : ''} · 异常 {completed.result.error}
      </span>
      {completed.kind === 'permissions' && completed.done > 0 &&
        <Button size="sm" onClick={() => setPermissions(completed.result!.results as OrgPermissionCheckResult[])}>查看结果</Button>}
      <Button variant="ghost" size="sm" onClick={() => setCompleted(null)}>关闭</Button>
    </Card>}
  </>
  const dialogs = <>
    <ConfirmDialog open={!!confirm} title={confirm ? names[confirm] : ''} confirmText="开始检测" loading={starting}
      message={<>将分批读取全部 <strong>{orgs.length}</strong> 个组织。可继续使用其他页面，也可取消未开始的检测。</>}
      onConfirm={start} onCancel={() => setConfirm(null)} />
    <OrgFormModal open={!!editing} editingOrg={editing === 'add' ? null : editing} orgs={orgs}
      onClose={() => setEditing(null)} onSaved={(saved, { isCreate, testAfter }) => {
        if (isCreate && testAfter) void check(saved, false)
      }} />
    <OrgImportModal open={importOpen} onClose={() => setImportOpen(false)} />
    <OrgSummaryModal open={!!summary} org={summary} onClose={() => setSummary(null)}
      checkingPermissions={!!testing} onCheckPermissions={org => void check(org, true)} onManageUsers={manage}
      onRefreshed={(_, res) => storeSummary(res)} />
    <OrgPermissionModal open={!!permissions.length} title="连接与权限检测结果"
      results={permissions} onClose={() => setPermissions([])} />
  </>
  return { manage, createUser, pinItem, check, setSummary, setEditing, testing, importItem, setImportOpen, scanItems, addButton,
    progress, dialogs, scanning: jobs.length > 0 }
}
