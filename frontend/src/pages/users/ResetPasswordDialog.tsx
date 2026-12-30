import React, { useEffect, useState } from 'react'
import { Copy, Eye, EyeOff } from 'lucide-react'
import { useOrg } from '../../context/OrgContext'
import { usePasswordPolicy } from '../../lib/passwordPolicy'
import { api, uncertainWrite } from '../../api/client'
import { PasswordGeneratorInput } from '../../components/PasswordGeneratorInput'
import { useToast } from '../../components/Toast'
import { Button, Checkbox, Modal, Notice } from '../../ui'
import { copyToClipboard, generateRandomPassword } from '../../utils/format'

export function ResetPasswordDialog({
  open,
  orgId,
  user,
  onClose,
  onDone,
}: {
  open: boolean
  orgId: string
  user: { id: string; display_name: string; user_principal_name: string } | null
  onClose: () => void
  onDone?: () => void
}) {
  const { showToast } = useToast()
  const [password, setPassword] = useState('')
  const { activeOrg } = useOrg()
  const { required: forceChange, setChoice: setForceChange, loading, error: policyError } = usePasswordPolicy(open)
  const [pending, setPending] = useState(false)
  const [error, setError] = useState('')
  const [saving, setSaving] = useState(false)
  const [result, setResult] = useState<{ upn: string; password: string } | null>(null)
  const [reveal, setReveal] = useState(false)

  useEffect(() => {
    if (open) {
      setPassword(generateRandomPassword(14))
      setForceChange(undefined)
      setPending(false)
      setError('')
      setResult(null)
      setReveal(false)
    }
  }, [open, user?.id])

  useEffect(() => {
    if (!result || !reveal) return
    const timer = window.setTimeout(() => setReveal(false), 20_000)
    return () => window.clearTimeout(timer)
  }, [result, reveal])

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!user || saving || pending || loading) return
    const cleanPassword = password.trim()
    if (!cleanPassword) {
      setError('请输入新密码')
      return
    }
    setError('')
    setSaving(true)
    try {
      await api.updateUser(orgId, user.id, {
        new_password: cleanPassword,
        force_change_password: forceChange,
        target_upn: user.user_principal_name,
      })
      setResult({ upn: user.user_principal_name, password: cleanPassword })
      showToast('密码已重置', 'success')
      onDone?.()
    } catch (err: any) {
      if (uncertainWrite(err)) setPending(true)
      setError(err.message || '重置失败')
    } finally {
      setSaving(false)
    }
  }

  return (
    <Modal
      open={open && Boolean(user)}
      title="重置密码"
      subtitle={user ? `${activeOrg?.name} · ${user.display_name} · ${user.user_principal_name}` : undefined}
      busy={saving}
      closeOnBackdrop={false}
      onClose={onClose}
      size="sm"
      footer={
        result || pending ? (
          <Button variant="primary" onClick={onClose}>
            完成
          </Button>
        ) : (
          <>
            <Button variant="secondary" onClick={onClose} disabled={saving}>
              取消
            </Button>
            <Button variant="primary" loading={saving} disabled={loading} type="submit" form="reset-pw-form">
              确认重置
            </Button>
          </>
        )
      }
    >
      {result ? (
        <div className="space-y-3">
          <Notice tone="success">密码已重置，请及时保存。</Notice>
          <div className="bg-slate-50 border border-slate-200 rounded-xl p-3.5 space-y-2 text-xs font-mono">
            <div className="text-slate-700 break-all">{result.upn}</div>
            <div className="flex items-center justify-between gap-2">
              <span className="text-slate-900 break-all">{reveal ? result.password : '••••••••••••'}</span>
              <button
                type="button"
                onClick={() => setReveal((v) => !v)}
                className="inline-flex items-center gap-1 text-blue-600 font-sans hover:underline cursor-pointer shrink-0"
              >
                {reveal ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                {reveal ? '隐藏' : '显示'}
              </button>
            </div>
          </div>
          <Button
            variant="primary"
            size="sm"
            icon={<Copy className="w-3.5 h-3.5" />}
            onClick={async () => {
              const ok = await copyToClipboard(`${result.upn} ---- ${result.password}`)
              showToast(ok ? '已复制账密' : '复制失败', ok ? 'success' : 'error')
            }}
          >
            复制账密
          </Button>
        </div>
      ) : (
        <form id="reset-pw-form" onSubmit={handleSubmit}>
          {pending && <Notice tone="warning">密码重置结果待核实。请勿重复提交或在确认前发放密码。</Notice>}
          {policyError && <Notice tone="warning">默认策略未读取，请核对下方选项。</Notice>}
          <fieldset disabled={saving || pending} className="space-y-4">
            <div className="space-y-1">
              <PasswordGeneratorInput
                label="新密码"
                required
                value={password}
                error={error}
                onChange={(val) => {
                  setPassword(val)
                  if (error) setError('')
                }}
              />
              <p className="text-xs text-slate-500">至少 8 位，需同时包含大小写字母、数字和特殊符号</p>
            </div>
            <Checkbox
              checked={forceChange}
              onChange={(e) => setForceChange(e.target.checked)}
              label="下次登录须修改密码"
            />
          </fieldset>
        </form>
      )}
    </Modal>
  )
}
