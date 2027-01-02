import React, { useEffect, useRef, useState } from 'react'
import { useLocation, useNavigate } from 'react-router-dom'
import { Building2, Download, FileDown, KeyRound, Search, Upload } from 'lucide-react'
import { api, downloadFile } from '../api/client'
import type { Organization } from '../api/types'
import { OrganizationList, Pager } from '../components/OrganizationList'
import { useOrgTools } from '../components/OrganizationTools'
import { findOrganizations } from '../components/OrgSwitcher'
import { useToast } from '../components/Toast'
import { useOrg } from '../context/OrgContext'
import { invalidate, useQuery } from '../lib/query'
import { Button, Card, ConfirmDialog, EmptyState, Field, Input, Menu, Modal, Notice, PageHeader, Select, TableSkeleton } from '../ui'

function Backup({ count, close }: { count: number; close: () => void }) {
  const [password, setPassword] = useState('')
  const [fmt, setFmt] = useState('json')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const submit = async (event: React.FormEvent) => {
    event.preventDefault()
    if (!password || busy) return
    setBusy(true)
    setError('')
    try {
      await downloadFile('/api/orgs/backup', 'organizations_backup.' + fmt, {
        method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ count, fmt, password }),
      })
      close()
    } catch (err: any) { setError(err.message) }
    finally { setPassword(''); setBusy(false) }
  }
  return <Modal open title="迁移备份" busy={busy} onClose={close} size="sm" footer={<>
    <Button disabled={busy} onClick={close}>取消</Button>
    <Button type="submit" form="migration-backup" variant="primary" loading={busy} disabled={!password}>验证并下载</Button>
  </>}>
    <form id="migration-backup" onSubmit={submit} className="space-y-4">
      <Notice tone="warning">包含全部 <strong>{count}</strong> 个组织的明文应用密钥。请加密保存，迁移后删除多余副本。</Notice>
      <Field label="文件格式" htmlFor="backup-format"><Select id="backup-format" value={fmt} onChange={e => setFmt(e.target.value)}>
        <option value="json">JSON</option><option value="csv">CSV</option>
      </Select></Field>
      <Field label="当前管理员密码" htmlFor="backup-password" error={error}>
        <Input id="backup-password" type="password" autoComplete="current-password" value={password}
          onChange={e => setPassword(e.target.value)} required />
      </Field>
    </form>
  </Modal>
}

const SIZE = 25

export function OrganizationsPage() {
  const { orgs, loading, refreshOrgs, error } = useOrg()
  const { showToast } = useToast()
  const navigate = useNavigate()
  const location = useLocation()
  const [query, setQuery] = useState('')
  const [page, setPage] = useState(1)
  const [backup, setBackup] = useState(false)
  const [target, setTarget] = useState<Organization | null>(null)
  const [deleting, setDeleting] = useState(false)
  const top = useRef<HTMLDivElement>(null)
  const filtered = findOrganizations(orgs, query)
  const current = Math.min(page, Math.ceil(filtered.length / SIZE) || 1)
  const visible = filtered.slice((current - 1) * SIZE, current * SIZE)
  const ids = visible.map(o => o.id)
  const overview = useQuery(ids.length ? 'overview:' + ids.join(',') : null, signal => api.overview(ids, signal),
    { staleTime: 15_000 })
  const tools = useOrgTools(overview.data?.scans)
  const { setEditing, setImportOpen, setSummary } = tools
  const impact = useQuery(target && 'impact:' + target.id, signal => api.impact(target!.id, signal), { staleTime: 0 })
  const counts = impact.data

  useEffect(() => {
    const qs = new URLSearchParams(location.search)
    const id = qs.get('summary')
    if (qs.has('add')) setEditing('add')
    else if (qs.has('import')) setImportOpen(true)
    else if (id) {
      const org = orgs.find(o => o.id === id)
      if (!org) return
      setSummary(org)
    } else return
    navigate('/orgs', { replace: true })
  }, [location.search, orgs, navigate, setEditing, setImportOpen, setSummary])

  const remove = async () => {
    if (!target || deleting || !counts || counts.pending || counts.tasks) return
    setDeleting(true)
    try {
      await api.deleteOrg(target.id)
      for (const key of ['summary', 'meta', 'users', 'recycle', 'roles', 'badges']) invalidate(key + ':' + target.id, true)
      invalidate('dashboard:')
      invalidate('overview:', true, true)
      invalidate('sr:', true)
      setTarget(null)
      await refreshOrgs()
      showToast('已移除组织', 'success')
    } catch (err: any) { showToast(err.message, 'error'); void impact.refetch() }
    finally { setDeleting(false) }
  }
  const download = (path: string, name: string) => downloadFile('/api/orgs/' + path, name).catch(e => showToast(e.message, 'error'))
  return <div ref={top} className="space-y-4 animate-fade-in scroll-mt-20">
    <PageHeader title="组织管理" meta={orgs.length + ' 个组织'} actions={!!orgs.length && <>
      <Menu size="sm" label="更多操作" items={[
        ...tools.scanItems,
        { ...tools.importItem, divider: true },
        { label: '下载 CSV 模板', icon: <FileDown size={16} />, onClick: () => void download('template', 'organizations_template.csv') },
        { header: '组织清单 · 不含密钥', divider: true },
        ...['csv', 'json'].map(fmt => ({ label: '导出 ' + fmt.toUpperCase() + ' 清单', icon: <Download size={16} />,
          disabled: !orgs.length, onClick: () => void download('export?fmt=' + fmt, 'organizations.' + fmt) })),
        { label: '迁移备份', hint: '含密钥，需验证身份', divider: true, disabled: !orgs.length,
          icon: <KeyRound size={16} />, onClick: () => setBackup(true) },
      ]} />
      {tools.addButton}
    </>} />
    {tools.progress}
    {overview.error && <Notice tone="warning" action={<Button onClick={() => void overview.refetch()}>重试</Button>}>{overview.error}</Notice>}
    <Card padding={false}>
      {orgs.length > 0 ? <>
        <div className="flex items-center justify-between flex-wrap gap-2 p-3 sm:px-4 border-b border-slate-100">
          <div className="relative w-full max-w-md">
            <Search size={16} className="absolute left-3 top-1/2 -translate-y-1/2 text-slate-500" />
            <Input type="search" className="pl-9" placeholder="搜索组织、域名、备注或 ID" aria-label="搜索组织、域名、备注或 ID"
              value={query} onChange={e => { setQuery(e.target.value); setPage(1) }} />
          </div>
          <span className="text-xs text-slate-500">{query ? `匹配 ${filtered.length} 个组织` : '第 ' + current + ' 页'}</span>
        </div>
        {visible.length ? <OrganizationList orgs={visible} byId={new Map(overview.data?.items.map(o => [o.id, o]))}
          tools={tools} onDelete={setTarget} /> : <EmptyState title="没有匹配的组织"
            actions={<Button onClick={() => setQuery('')}>清除搜索</Button>} />}
        <Pager page={current} total={filtered.length} size={SIZE} change={value => {
          setPage(value)
          top.current?.scrollIntoView({ block: 'start' })
        }} />
      </> : loading ? <TableSkeleton rows={5} cols={3} /> : !error && <EmptyState icon={<Building2 size={22} />} title="连接 Microsoft 365"
        actions={<>{tools.addButton}<Button icon={<Upload size={16} />} onClick={() => setImportOpen(true)}>导入配置</Button></>} />}
    </Card>
    {tools.dialogs}
    {backup && <Backup count={orgs.length} close={() => setBackup(false)} />}
    <ConfirmDialog open={!!target} title="移除组织" message={<>
      <strong className="break-all">{target?.name}</strong> 的托管凭证将被移除。Microsoft 365 租户数据保留。
    </>} extra={!counts ? <p role="status">{impact.error || '正在核对关联数据…'}</p> :
      <Notice tone={counts.tasks || counts.pending ? 'danger' : 'warning'}>
        关联入口 {counts.campaigns} 个 · 未结束或待核实任务 {counts.tasks} 个 · 待核实注册 {counts.pending} 条
        <div>{counts.tasks || counts.pending ? '请先处理任务和待核实注册。' : counts.campaigns ? '这些入口将无法注册，需重新绑定。' : ''}</div>
      </Notice>}
      requireText={target?.name} confirmText="确认移除" danger disabled={impact.fetching || !!impact.error || !counts || !!counts.tasks || !!counts.pending}
      loading={deleting} onConfirm={remove} onCancel={() => setTarget(null)} />
  </div>
}
