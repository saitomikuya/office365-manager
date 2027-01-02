import { useEffect, useMemo, useState } from 'react'
import { api } from '../api/client'
import type { BatchTask, TargetPreview } from '../api/types'
import { Button, ConfirmDialog, Input, Notice } from '../ui'
import { invalidate } from '../lib/query'
import { useToast } from './Toast'

interface Props {
  task: BatchTask
  action: 'start' | 'resume' | 'retry'
  onConfirm: () => Promise<void>
  onCancel: () => void
}

export function ReviewTask({ task, action, onConfirm, onCancel }: Props) {
  const [busy, setBusy] = useState(false)
  if (task.needs_recheck) return <RecheckTargets task={task} onCancel={onCancel} />
  if (task.task_type === 'batch_delete') return <ReviewDeletion task={task} retry={action === 'retry'}
    onConfirm={onConfirm} onCancel={onCancel} />
  const retry = action === 'retry'
  const count = retry ? task.confirmed_fail_count : task.unprocessed_count
  const title = retry ? '重试失败项' : action === 'resume' ? '继续任务' : '启动任务'
  const effect = task.task_type !== 'batch_status' ? task.task_type_label : task.config.account_enabled
    ? '启用账号' : task.config.revoke_sessions ? '禁用并撤销会话' : '禁用账号'
  return <ConfirmDialog open title={title} loading={busy} disabled={count < 1} message={<div className="space-y-1">
    <strong>{task.org_name} · {task.name}</strong>
    <div>{effect} · {retry ? '可重试' : '剩余'} {Math.max(0, count)} 人</div>
    {task.pending_review > 0 && <div>跳过 {task.pending_review} 条待核实记录。</div>}
    {retry && <div>已完成的步骤将保留。</div>}
  </div>} danger={task.task_type === 'batch_status' && !task.config.account_enabled} confirmText={title} onCancel={onCancel} onConfirm={async () => {
    setBusy(true)
    try { await onConfirm() } finally { setBusy(false) }
  }} />
}

function ReviewDeletion({
  task,
  retry,
  onConfirm,
  onCancel,
}: {
  task: BatchTask
  retry?: boolean
  onConfirm: () => Promise<void>
  onCancel: () => void
}) {
  const [names, setNames] = useState<string[]>([])
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)

  useEffect(() => {
    const ctrl = new AbortController()
    api
      .getDeletionTargets(task.id, !!retry, ctrl.signal)
      .then((rows) => {
        if (ctrl.signal.aborted) return
        setNames(rows)
        if (!rows.length) setError('没有待处理账号，请刷新任务。')
      })
      .catch((e) => {
        if (!ctrl.signal.aborted) setError(e.message)
      })
    return () => ctrl.abort()
  }, [task.id, retry])

  return (
    <ConfirmDialog
      open
      disabled={!names.length && !error}
      title={retry ? '重试删除失败项' : '核对删除名单'}
      danger
      loading={busy}
      message={
        <div className="space-y-2">
          <div className="font-semibold">
            {task.org_name} · {task.name}
            {!!task.pending_review && <div>跳过 {task.pending_review} 条待核实记录</div>}
          </div>
          {error ? <Notice tone="warning">{error}</Notice> : names.length ?
            <TargetList names={names} /> : <span className="text-slate-500">正在读取名单…</span>}
        </div>
      }
      requireCheckLabel={names.length ? `确认将以上 ${names.length} 个账号移入回收站` : undefined}
      confirmText={names.length ? `删除 ${names.length} 人` : '返回'}
      onCancel={onCancel}
      onConfirm={async () => {
        if (!names.length) return onCancel()
        setBusy(true)
        try {
          await onConfirm()
        } finally {
          setBusy(false)
        }
      }}
    />
  )
}

function TargetList({ names }: { names: string[] }) {
  const [term, setTerm] = useState('')
  const [page, setPage] = useState(0)
  const filtered = useMemo(() => names.filter(name => name.toLowerCase().includes(term.trim().toLowerCase())), [names, term])
  const pages = Math.max(1, Math.ceil(filtered.length / 50))
  return <div className="space-y-2">
    {names.length > 10 && <Input type="search" aria-label="搜索核对名单" placeholder="搜索登录名或对象 ID" value={term}
      onChange={e => { setTerm(e.target.value); setPage(0) }} />}
    <div className="max-h-44 overflow-y-auto rounded-lg border border-slate-200 bg-white text-xs font-mono text-slate-700 divide-y divide-slate-100 scrollbar-thin"
      role="region" aria-label="核对名单" tabIndex={0} key={page + ':' + term}>
      {filtered.slice(page * 50, (page + 1) * 50).map(n => <div key={n} className="break-all whitespace-pre-line p-2">{n}</div>)}
      {!filtered.length && <div className="p-2">未找到账号</div>}
    </div>
    {pages > 1 && <div className="flex justify-between items-center text-xs">
      <Button size="xs" disabled={!page} onClick={() => setPage(page - 1)}>上一页</Button>
      <span>{page + 1} / {pages} · 共 {filtered.length} 人</span>
      <Button size="xs" disabled={page + 1 >= pages} onClick={() => setPage(page + 1)}>下一页</Button>
    </div>}
  </div>
}

function RecheckTargets({ task, onCancel }: Pick<Props, 'task' | 'onCancel'>) {
  const { showToast } = useToast()
  const [preview, setPreview] = useState<TargetPreview>()
  const [error, setError] = useState('')
  const [saving, setSaving] = useState(false)
  useEffect(() => {
    const ctrl = new AbortController()
    // Avoid starting an abandoned request during a StrictMode remount.
    const timer = window.setTimeout(() => {
      api.recheckTask(task.id, ctrl.signal)
        .then(data => { if (!ctrl.signal.aborted) setPreview(data) })
        .catch(err => { if (!ctrl.signal.aborted) setError(err.message) })
    }, 0)
    return () => { window.clearTimeout(timer); ctrl.abort() }
  }, [task.id])
  const names = useMemo(() => preview?.sample.map(u => u.user_principal_name + '\n' + u.id) || [], [preview])
  const save = async () => {
    if (!preview || saving) return
    setSaving(true)
    try {
      await api.confirmTargets(task.id, preview.review_token)
      showToast('名单已核对，任务尚未启动。', 'success')
      invalidate('task:' + task.id + ':')
      invalidate('tasks:')
      onCancel()
    } catch (err) {
      setError((err as Error).message)
      setPreview(undefined)
    } finally {
      setSaving(false)
    }
  }
  return <ConfirmDialog open title="重新核对名单" loading={saving}
    message={<div className="space-y-3">
      <strong className="break-all">{task.org_name} · {task.task_type_label}</strong>
      {error ? <Notice tone="warning">{error}</Notice> : !preview ? <p role="status">正在核对账号与保护范围…</p> : <>
        {preview.legacy
          ? <Notice tone="warning">旧任务没有保存对象 ID。请对照原始名单，确认这些账号仍属于预期用户。</Notice>
          : <p>与原名单一致，共 {preview.count} 人。确认后仍需单独启动。</p>}
        <TargetList names={names} />
      </>}
    </div>}
    requireCheckLabel={preview ? '已核实本组织的全部 ' + preview.count + ' 个目标账号' : undefined}
    disabled={!preview && !error} danger={task.task_type === 'batch_delete' || !!preview?.legacy}
    confirmText={error ? '返回' : '确认名单'} onCancel={onCancel} onConfirm={error ? onCancel : save} />
}
