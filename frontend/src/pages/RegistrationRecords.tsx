import { useState } from 'react'
import { ChevronDown } from 'lucide-react'
import { api } from '../api/client'
import type { RegistrationRecord } from '../api/types'
import { useToast } from '../components/Toast'
import { Badge, Button, ConfirmDialog, Field, Input, Menu } from '../ui'
import { formatDateTime } from '../utils/format'

const labels = { check: '核实状态', repair: '补配缺少的许可', confirm: '关联原账号', release: '退回名额' }
type Action = keyof typeof labels

function ReviewControls({ row, refresh, locked }: {
  row: RegistrationRecord; refresh: () => void; locked: boolean
}) {
  const { showToast } = useToast()
  const [action, setAction] = useState<Action | null>(null)
  const [objectId, setObjectId] = useState('')
  const [busy, setBusy] = useState<Action | null>(null)
  const [result, setResult] = useState('')
  const processing = row.review_step === 'creating' || row.review_step === 'licensing'
  const run = async (type: Action) => {
    if (busy || locked || processing) return
    setBusy(type)
    try {
      const res = await api.selfRegister.review(row.id, type, type === 'check' ? '' : row.user_principal_name, objectId.trim())
      setResult(res.message)
      showToast(res.message, type === 'release' || res.status === 'success' ? 'success' : 'info')
    } catch (err) {
      const message = (err as Error).message || '核实未完成，请稍后查看'
      setResult(message)
      showToast(message, 'error')
    } finally {
      setAction(null)
      setBusy(null)
      setObjectId('')
      refresh()
    }
  }
  if (processing) return <p role="status">正在办理，请稍后刷新。</p>
  return <>
    <div className="flex flex-wrap gap-2">
      <Button size="sm" variant="primary" loading={busy === 'check'} disabled={locked || !!busy}
        onClick={() => run('check')}>核实状态</Button>
      {row.review_step === 'missing' && row.object_id &&
        <Button size="sm" disabled={locked || !!busy} onClick={() => setAction('repair')}>补配许可</Button>}
      <Menu size="sm" label="更多" disabled={locked || !!busy} items={[
        ...(!row.object_id ? [{ label: labels.confirm, onClick: () => setAction('confirm') }] : []),
        { label: labels.release, danger: true, onClick: () => setAction('release') },
      ]} />
    </div>
    {result && <p className="text-amber-800" role="status">{result}</p>}
    <ConfirmDialog open={!!action} title={action ? labels[action] : ''}
      message={<div className="space-y-2 break-all">
        <p className="font-medium">{row.org_name} · {row.campaign_name}</p>
        <p>{row.user_principal_name}</p>
        <p>{action === 'repair' ? '重新读取账号，仅分配仍缺少的许可。不会新建账号。' :
          action === 'confirm' ? '请从微软审计记录中找到本次创建的对象 ID。关联后只核实状态，不会重新分配许可。' :
          row.object_id ? '须确认原对象已移入回收站。退回后，注册码可恢复一次使用名额。' :
          '需等待 15 分钟及两轮核实。仅在微软审计确认未创建账号后退回名额。'}</p>
      </div>}
      extra={action === 'confirm' && <Field label="原始对象 ID" required>
        <Input value={objectId} onChange={e => setObjectId(e.target.value)} disabled={!!busy} />
      </Field>}
      disabled={locked || (action === 'confirm' && !objectId.trim())}
      danger={action === 'release'} requireText={row.user_principal_name}
      requireCheckLabel={action === 'release' ? '已核对微软审计和账号状态，确认未创建或已撤销' : undefined}
      loading={!!busy} confirmText={action ? labels[action] : '确认'}
      onCancel={() => { setAction(null); setObjectId('') }} onConfirm={() => action && run(action)} />
  </>
}

function splitDiagnosticMessage(raw: string): { summary: string; detail: string } {
  const msg = (raw || '').trim()
  if (!msg) return { summary: '', detail: '' }
  const hasTechnical =
    /[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/i.test(msg) ||
    /Another object with the same value|Resource '.*' does not exist|\[需人工复核\]/i.test(msg)
  if (!hasTechnical) return { summary: msg, detail: '' }
  const sepIdx = msg.search(/[:：]\s*[A-Za-z]/)
  if (sepIdx > 0 && sepIdx <= 90) {
    return {
      summary: msg.slice(0, sepIdx).replace(/\s*\([^)]*未完成.*?\)/, '（需人工复核）').trim(),
      detail: msg,
    }
  }
  return { summary: '执行失败，请展开技术详情查看原因', detail: msg }
}

export function RegistrationRecords({ rows, refresh, locked }: {
  rows: RegistrationRecord[]; refresh: () => void; locked: boolean
}) {
  return <div className="divide-y divide-slate-100">
    {rows.map(row => {
      const review = row.status === 'pending' || row.status === 'partial'
      const diag = splitDiagnosticMessage(row.message)
      return <details className="sr-record" key={row.id}>
        <summary>
          <span className="text-sm font-medium break-all text-slate-900">{row.user_principal_name || '未提供账号'}</span>
          <Badge tone={review ? 'warning' : row.status === 'success' ? 'success' : 'danger'}>{row.status_label}</Badge>
          <span className="text-slate-500 break-all">{row.campaign_name}</span>
          <time className="text-slate-500 tabular-nums">{formatDateTime(row.created_at)}</time>
          <ChevronDown size={16} aria-hidden className="text-slate-500" />
          {review && <span className="text-amber-800 break-words">{diag.summary || '名额已保留，请展开核实。'}</span>}
        </summary>
        <div className="bg-slate-50 px-4 py-3 space-y-2 break-all">
          <p>{row.org_name} · {row.display_name || row.user_principal_name}</p>
          {!review && diag.summary && <p>{diag.summary}</p>}
          {diag.detail && (
            <details className="text-xs text-slate-500">
              <summary className="cursor-pointer py-1">查看技术详情</summary>
              <p className="mt-1 font-mono bg-white border border-slate-200 rounded-lg p-2 break-all">{diag.detail}</p>
            </details>
          )}
          {row.object_id && <p>对象 ID　{row.object_id}</p>}
          {row.next_check && <p>下次自动核实　{formatDateTime(row.next_check)}</p>}
          {review && row.review_step && <ReviewControls row={row} refresh={refresh} locked={locked} />}
          <details className="text-slate-500">
            <summary className="cursor-pointer py-1">查看注册码和来源 IP</summary>
            <p className="font-mono select-all">{row.code || '—'} · {row.ip_address || '—'}</p>
          </details>
        </div>
      </details>
    })}
  </div>
}
