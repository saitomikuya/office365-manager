import { useEffect, useState } from 'react'
import { Pause, Play, RotateCcw, ScanSearch } from 'lucide-react'
import type { BatchTask, BatchTaskDetail, TaskOutcome } from '../../api/types'
import { api } from '../../api/client'
import { useToast } from '../../components/Toast'
import { useUnsaved } from '../../context/LeaveGuard'
import { invalidate, useQuery } from '../../lib/query'
import { Badge, Button, Checkbox, Field, Modal, Notice, Radio, Textarea } from '../../ui'

const STATUS_TONE = {
  pending: 'neutral', running: 'primary', paused: 'warning', pausing: 'warning',
  stopping: 'warning', completed: 'success', cancelled: 'neutral', failed: 'danger',
} as const
export const isActiveTask = (t: BatchTask) => ['running', 'pausing', 'stopping'].includes(t.status)
export const reviewAction = (t: BatchTask) => {
  if (t.requires_new_task) return null
  if (t.status === 'pending') return 'start'
  if (['paused', 'failed'].includes(t.status) && t.unprocessed_count > 0) return 'resume'
  if (!isActiveTask(t) && t.confirmed_fail_count > 0) return 'retry'
  return null
}

export function TaskStatus({ task }: { task: BatchTask }) {
  return <Badge tone={task.fail_count ? 'warning' : STATUS_TONE[task.status] || 'neutral'}>
    {task.retryUntil && task.retryUntil <= Date.now() ? (task.status === 'pending' ? '待启动' : '已暂停') : task.status_label}
  </Badge>
}

export function TaskCounts({ task }: { task: BatchTask }) {
  return <div className="flex flex-wrap gap-x-3 gap-y-0.5 text-xs text-slate-500 tabular-nums leading-5">
    <span>未执行 {task.unprocessed_count}</span>
    <span>处理中 {task.in_flight}</span>
    <span className={task.success_count ? 'text-emerald-700' : ''}>成功 {task.success_count}</span>
    <span className={task.confirmed_fail_count ? 'text-rose-700' : ''}>明确失败 {task.confirmed_fail_count}</span>
    <span className={task.pending_review ? 'text-amber-700 font-semibold' : ''}>待核实 {task.pending_review}</span>
    {!!task.closed_count && <span>另行处理 {task.closed_count}</span>}
  </div>
}

export function TaskAction({ task, busy, compact, onPause, onReview }: {
  task: BatchTask
  busy: boolean
  compact?: boolean
  onPause: () => void
  onReview: (action: 'start' | 'resume' | 'retry') => void
}) {
  const [, setTick] = useState(0)
  const remaining = Math.max(0, Math.ceil(((task.retryUntil || 0) - Date.now()) / 1000))
  useEffect(() => {
    if (!remaining) return
    const timer = window.setInterval(() => setTick(n => n + 1), 1_000)
    return () => window.clearInterval(timer)
  }, [!!remaining, task.retryUntil])
  const action = reviewAction(task)
  const size = compact ? 'xs' : 'sm'
  if (task.status === 'running') return <Button size={size} loading={busy} icon={<Pause size={14} />} onClick={onPause}>暂停</Button>
  if (!action || !task.org_id) return null
  if (remaining) return <Button size={size} disabled className="tabular-nums">等待 {remaining} 秒</Button>
  return <Button size={size} variant={compact ? 'secondary' : 'primary'} loading={busy}
    icon={task.needs_recheck ? <ScanSearch size={15} /> : action === 'retry' ? <RotateCcw size={14} /> : <Play size={14} />}
    onClick={() => onReview(action)}>
    {task.needs_recheck ? '重新核对名单' : action === 'retry' ? '重试失败项' : action === 'start' ? '启动' : '继续'}
  </Button>
}

type Item = BatchTaskDetail['recent_items'][number]

export function ItemStatus({ item, disabled, check }: { item: Item; disabled: boolean; check: () => void }) {
  if (item.pending_review) return <Button variant="secondary" size="xs" disabled={disabled} onClick={check}
    title={disabled ? '任务停止后可核实' : '读取目录并核实处理结果'}>待核实{!disabled && ' · 核对'}</Button>
  if (item.status === 'success') return <Badge tone="success">成功</Badge>
  if (item.status === 'closed') return <Badge tone="neutral">另行处理</Badge>
  if (item.status === 'failed') return <Badge tone="danger">明确失败</Badge>
  return <Badge tone={item.in_flight ? 'primary' : 'neutral'}>{item.in_flight ? '处理中' : '未执行'}</Badge>
}

export function ResolveTaskItem({ task, item, close }: { task: BatchTask; item: Item; close: () => void }) {
  const { showToast } = useToast()
  const [outcome, setOutcome] = useState<TaskOutcome>()
  const [note, setNote] = useState('')
  const [confirmed, setConfirmed] = useState(false)
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState('')
  const cancel = useUnsaved(!!(outcome || note), close)
  const { data, error: readError, fetching, refetch } = useQuery('check:' + task.id + ':' + item.id,
    signal => api.checkTaskItem(task.id, item.id, signal), { staleTime: 0 })
  const valid = outcome && (outcome === 'closed' || (!readError && (outcome === 'applied' ? data?.can_apply : data?.can_retry)))
  const save = async () => {
    if (!valid || !outcome || saving || !confirmed || note.trim().length < 2) return
    setSaving(true)
    try {
      await api.resolveTaskItem(task.id, item.id, outcome, note.trim())
      invalidate('task:' + task.id + ':')
      invalidate('tasks:')
      invalidate('dashboard:')
      invalidate('audit:')
      showToast(outcome === 'not_applied' ? '已标记为明确失败。需要时可单独发起重试。' : '核对结果已记录。', 'success')
      close()
    } catch (err) {
      setError((err as Error).message)
      setConfirmed(false)
      void refetch()
    } finally { setSaving(false) }
  }
  return <Modal open title="核对处理结果" subtitle={task.org_name + ' · ' + task.task_type_label}
    onClose={() => { if (!saving) cancel() }} closeOnBackdrop={false} size="md" footer={<>
      <Button disabled={saving} onClick={cancel}>取消</Button>
      <Button variant="primary" disabled={fetching || !valid || !confirmed || note.trim().length < 2}
        loading={saving} onClick={save}>记录结论</Button>
    </>}>
    <div className="space-y-4 text-sm">
      <strong className="block font-mono break-all">{item.target_upn}</strong>
      {fetching ? <p role="status">正在核对目录状态…</p> : readError ?
        <Notice tone="warning" action={<Button size="xs" onClick={() => void refetch()}>重读</Button>}>{readError}</Notice>
        : data && <Notice tone="info">{data.message}</Notice>}
      {item.message && <details><summary className="cursor-pointer text-xs text-slate-500">原始诊断</summary>
        <p className="text-xs break-all mt-2">{item.message}</p></details>}
      <fieldset className="space-y-2" disabled={saving || fetching} onChange={() => setConfirmed(false)}>
        {!readError && data?.can_apply && <Radio name="outcome" checked={outcome === 'applied'} onChange={() => setOutcome('applied')}
          label="已核实生效，计入成功" />}
        {!readError && data?.can_retry && <Radio name="outcome" checked={outcome === 'not_applied'} onChange={() => setOutcome('not_applied')}
          label="已核实未生效，允许手动重试" />}
        <Radio name="outcome" checked={outcome === 'closed'} onChange={() => setOutcome('closed')}
          label="已另行处理，结束跟踪" />
        <Field label="核对依据" required>
          <Textarea rows={2} maxLength={200} value={note} placeholder="2 至 200 字，勿填写密码或密钥" onChange={e => setNote(e.target.value)} />
        </Field>
      </fieldset>
      <Checkbox checked={confirmed} onChange={e => setConfirmed(e.target.checked)}
        label="已核实该账号。结论写入审计，保存时不会再次执行任务。" />
      {error && <Notice tone="warning">{error}</Notice>}
    </div>
  </Modal>
}
