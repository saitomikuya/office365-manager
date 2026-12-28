import { useEffect, useState } from 'react'
import { api } from '../api/client'
import type { BatchTask } from '../api/types'
import { ConfirmDialog } from '../ui'

export function ReviewDeletion({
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
      title={retry ? '重试删除失败项' : '核对删除名单'}
      danger
      loading={busy}
      message={
        <div className="space-y-2">
          <div className="font-semibold">
            {task.org_name} · {task.name}
          </div>
          <div className="max-h-44 overflow-y-auto rounded-lg border border-rose-200 bg-white p-2.5 text-xs font-mono text-slate-700 space-y-1 scrollbar-thin">
            {error ? (
              <span className="text-rose-700 font-sans">{error}</span>
            ) : names.length ? (
              names.map((n) => (
                <div key={n} className="break-all">
                  {n}
                </div>
              ))
            ) : (
              <span className="text-slate-400 font-sans">正在读取名单…</span>
            )}
          </div>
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
