import React, { useState } from 'react'
import { Copy, Eye, EyeOff, RefreshCw } from 'lucide-react'
import { IconButton, Input } from '../ui'
import { copyToClipboard, generateRandomPassword } from '../utils/format'
import { useToast } from './Toast'

export function PasswordGeneratorInput({
  value,
  onChange,
  placeholder = '输入符合复杂度的密码，或点击生成',
  label,
  error,
  required,
}: {
  value: string
  onChange: (val: string) => void
  placeholder?: string
  label?: string
  error?: string
  required?: boolean
}) {
  const [show, setShow] = useState(false)
  const { showToast } = useToast()

  const handleCopy = async () => {
    if (!value) return
    const ok = await copyToClipboard(value)
    if (ok) showToast('已复制密码', 'success')
    else showToast('复制失败，请手动复制', 'error')
  }

  return (
    <div className="space-y-1.5">
      {label && (
        <label className="block text-xs font-medium text-slate-700">
          {label}
          {required && <span className="text-rose-500 ml-0.5">*</span>}
        </label>
      )}
      <div className="flex items-center gap-1.5">
        <div className="relative min-w-0 flex-1">
          <Input
            type={show ? 'text' : 'password'}
            value={value}
            invalid={Boolean(error)}
            onChange={(e) => onChange(e.target.value)}
            autoComplete="new-password"
            placeholder={placeholder}
            className="pr-9 font-mono"
          />
          <button
            type="button"
            onClick={() => setShow((v) => !v)}
            className="absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-700 cursor-pointer"
            title={show ? '隐藏' : '显示'}
            aria-label={show ? '隐藏密码' : '显示密码'}
          >
            {show ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
          </button>
        </div>
        <IconButton
          label="生成强密码"
          variant="secondary"
          onClick={() => onChange(generateRandomPassword(14))}
        >
          <RefreshCw className="w-4 h-4" />
        </IconButton>
        <IconButton label="复制密码" variant="secondary" disabled={!value} onClick={handleCopy}>
          <Copy className="w-4 h-4" />
        </IconButton>
      </div>
      {error && (
        <p role="alert" className="text-xs text-rose-600">
          {error}
        </p>
      )}
    </div>
  )
}
