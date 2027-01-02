import React, { useCallback, useEffect, useRef, useState } from 'react'
import { useParams } from 'react-router-dom'
import {
  AlertCircle,
  AlertTriangle,
  ArrowRight,
  Check,
  CheckCircle2,
  Copy,
  ExternalLink,
  Eye,
  EyeOff,
  KeyRound,
  LockKeyhole,
  Mail,
  SearchCheck,
  UserRound,
} from 'lucide-react'
import { api, ApiError } from '../api/client'
import type {
  PublicAvailabilityResult,
  PublicRegisterConfig,
  PublicRegisterSubmitResult,
} from '../api/types'
import { Appearance, Brand } from '../components/Appearance'
import { Button, Field, Input, LoadingSpinner, Notice, Select } from '../ui'
import { copyToClipboard, getPasswordStrength } from '../utils/format'

declare global {
  interface Window {
    turnstile?: {
      render: (container: HTMLElement, options: Record<string, any>) => string
      reset: (widgetId?: string) => void
      remove: (widgetId?: string) => void
    }
  }
}

function loadTurnstileScript(): Promise<void> {
  return new Promise((resolve, reject) => {
    if (window.turnstile) {
      resolve()
      return
    }
    const existing = document.querySelector<HTMLScriptElement>('script[data-turnstile="true"]')
    if (existing) {
      existing.addEventListener('load', () => resolve())
      existing.addEventListener('error', () => reject(new Error('无法加载人机验证组件')))
      return
    }
    const script = document.createElement('script')
    script.src = 'https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit'
    script.async = true
    script.defer = true
    script.dataset.turnstile = 'true'
    script.onload = () => resolve()
    script.onerror = () => {
      script.remove()
      reject(new Error('无法加载人机验证组件'))
    }
    document.head.appendChild(script)
  })
}

export function PublicRegisterPage() {
  const { slug = '' } = useParams<{ slug: string }>()
  return <Register key={slug} slug={slug} />
}

// Retain only the fact that a submission may be outstanding in this tab.
// Never persist an account identifier, registration code, or password.
function markPending(slug: string, pending: boolean) {
  try {
    const key = 'register:pending:' + slug
    if (pending) sessionStorage.setItem(key, '1')
    else sessionStorage.removeItem(key)
  } catch { /* The in-memory guard still protects this page. */ }
}
function pendingInTab(slug: string) {
  try { return sessionStorage.getItem('register:pending:' + slug) === '1' } catch { return false }
}

function Register({ slug }: { slug: string }) {
  const [config, setConfig] = useState<PublicRegisterConfig | null>(null)
  const [loading, setLoading] = useState(true)
  const [loadError, setLoadError] = useState('')

  const [code, setCode] = useState('')
  const [prefix, setPrefix] = useState('')
  const [domain, setDomain] = useState('')
  const [displayName, setDisplayName] = useState('')
  const [password, setPassword] = useState('')
  const [confirmPassword, setConfirmPassword] = useState('')
  const [showPassword, setShowPassword] = useState(false)

  const [checking, setChecking] = useState(false)
  const [checkResult, setCheckResult] = useState<PublicAvailabilityResult | null>(null)
  const [checkError, setCheckError] = useState('')

  const [submitting, setSubmitting] = useState(false)
  const [submitError, setSubmitError] = useState('')
  const [awaitingReview, setAwaitingReview] = useState(() => pendingInTab(slug))
  const [reviewed, setReviewed] = useState(false)
  const [successData, setSuccessData] = useState<PublicRegisterSubmitResult | null>(null)
  const [copiedKey, setCopiedKey] = useState<string>('')

  const turnstileRef = useRef<HTMLDivElement>(null)
  const turnstileWidgetId = useRef<string | null>(null)
  const checkSeqRef = useRef(0)
  const [turnstileToken, setTurnstileToken] = useState('')
  const [turnstileLoadError, setTurnstileLoadError] = useState('')

  useEffect(() => {
    const controller = new AbortController()
    checkSeqRef.current += 1
    setLoading(true)
    setLoadError('')
    setConfig(null)
    setSuccessData(null)
    setCode('')
    setPrefix('')
    setDisplayName('')
    setPassword('')
    setConfirmPassword('')
    setShowPassword(false)
    setCheckResult(null)
    setCheckError('')
    setSubmitError('')
    setTurnstileToken('')
    setTurnstileLoadError('')
    api.publicRegister
      .getConfig(slug, controller.signal)
      .then((data) => {
        setConfig(data)
        setDomain(data.default_domain || data.allowed_domains[0] || '')
      })
      .catch((err: any) => {
        if (err?.name === 'AbortError') return
        setLoadError(err?.message || '注册页面加载失败')
      })
      .finally(() => {
        if (!controller.signal.aborted) setLoading(false)
      })
    return () => controller.abort()
  }, [slug])

  // Render Cloudflare Turnstile widget when enabled
  useEffect(() => {
    if (!config?.available || !config.turnstile_enabled || !config.turnstile_site_key || successData || awaitingReview || !checkResult?.available) return
    let cancelled = false
    setTurnstileLoadError('')
    loadTurnstileScript()
      .then(() => {
        if (cancelled || !turnstileRef.current || !window.turnstile) return
        if (turnstileWidgetId.current) {
          try {
            window.turnstile.remove(turnstileWidgetId.current)
          } catch {
            // ignore
          }
          turnstileWidgetId.current = null
        }
        turnstileWidgetId.current = window.turnstile.render(turnstileRef.current, {
          sitekey: config.turnstile_site_key,
          size: window.innerWidth < 410 ? 'compact' : 'normal',
          callback: (token: string) => setTurnstileToken(token),
          'expired-callback': () => setTurnstileToken(''),
          'error-callback': () => setTurnstileToken(''),
        })
      })
      .catch((err: any) => {
        if (!cancelled) setTurnstileLoadError(err?.message || '人机验证加载失败')
      })

    return () => {
      cancelled = true
      setTurnstileToken('')
      if (turnstileWidgetId.current && window.turnstile) {
        try {
          window.turnstile.remove(turnstileWidgetId.current)
        } catch {
          // ignore
        }
        turnstileWidgetId.current = null
      }
    }
  }, [config?.available, config?.turnstile_enabled, config?.turnstile_site_key, successData, awaitingReview, checkResult?.available])

  const resetTurnstile = useCallback(() => {
    setTurnstileToken('')
    if (turnstileWidgetId.current && window.turnstile) {
      try {
        window.turnstile.reset(turnstileWidgetId.current)
      } catch {
        // ignore
      }
    }
  }, [])

  // Reset availability result and invalidate any in-flight check when key fields change
  useEffect(() => {
    checkSeqRef.current += 1
    setCheckResult(null)
    setCheckError('')
    setChecking(false)
    setTurnstileToken('')
    setTurnstileLoadError('')
    setSubmitError('')
  }, [prefix, domain, code, slug])

  const handleCopy = async (key: string, text: string) => {
    const ok = await copyToClipboard(text)
    if (ok) {
      setCopiedKey(key)
      window.setTimeout(() => setCopiedKey((prev) => (prev === key ? '' : prev)), 2000)
    }
  }

  const handleCheckAvailability = async () => {
    if (!config) return
    const cleanCode = code.trim()
    const cleanPrefix = prefix.trim()
    if (!cleanCode) {
      setCheckError('请先填写注册码后再查重')
      return
    }
    if (!cleanPrefix) {
      setCheckError('请输入邮箱前缀')
      return
    }
    const seq = ++checkSeqRef.current
    setChecking(true)
    setCheckError('')
    setCheckResult(null)
    try {
      const res = await api.publicRegister.checkAvailability(config.slug, {
        code: cleanCode,
        prefix: cleanPrefix,
        domain: domain || config.default_domain || config.allowed_domains[0] || '',
      })
      if (seq !== checkSeqRef.current) return
      setCheckResult(res)
    } catch (err: any) {
      if (seq !== checkSeqRef.current) return
      setCheckError(err?.message || '查重失败，请稍后重试')
    } finally {
      if (seq === checkSeqRef.current) setChecking(false)
    }
  }

  const isPrefixVerified = Boolean(checkResult?.available)
  const pwStrength = getPasswordStrength(password)
  const pwMismatch = Boolean(
    config?.password_mode === 'user_defined' && confirmPassword && password !== confirmPassword,
  )

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!config || submitting || checking || awaitingReview) return
    setSubmitError('')

    const cleanCode = code.trim()
    const cleanPrefix = prefix.trim()
    if (!cleanCode) {
      setSubmitError('请输入注册码')
      return
    }
    if (!cleanPrefix) {
      setSubmitError('请输入邮箱前缀')
      return
    }
    if (!isPrefixVerified) {
      await handleCheckAvailability()
      return
    }
    if (config.display_name_mode === 'required' && !displayName.trim()) {
      setSubmitError('请填写显示名称')
      return
    }
    if (config.password_mode === 'user_defined') {
      if (!password) {
        setSubmitError('请设置登录密码')
        return
      }
      if (password !== confirmPassword) {
        setSubmitError('两次输入的密码不一致')
        return
      }
    }
    if (config.turnstile_enabled && !turnstileToken) {
      setSubmitError('请先完成人机验证')
      return
    }

    setSubmitting(true)
    markPending(slug, true)
    try {
      const res = await api.publicRegister.submit(config.slug, {
        code: cleanCode,
        prefix: cleanPrefix,
        domain: domain || config.default_domain || config.allowed_domains[0] || '',
        display_name: config.display_name_mode === 'hidden' ? undefined : displayName.trim() || undefined,
        password: config.password_mode === 'user_defined' ? password : undefined,
        turnstile_token: config.turnstile_enabled ? turnstileToken : undefined,
      })
      markPending(slug, false)
      setSuccessData(res)
      setPassword('')
      setConfirmPassword('')
      setCode('')
    } catch (err: any) {
      const status = err instanceof ApiError ? err.status : 0
      const message = err?.message || '注册未完成，请联系管理员'
      const held = /待核实|尚未确认|已保留|请勿重复|正在核实/.test(message)
      const uncertain = held || !status || status === 408 || (status >= 500 && !/未消耗|余量不足|未配置|未通过/.test(message))
      markPending(slug, uncertain)
      if (uncertain) {
        setPassword('')
        setConfirmPassword('')
        setCode('')
      }
      setAwaitingReview(uncertain)
      setSubmitError(uncertain && !held ? '未收到完整结果，请联系管理员核实。请勿重复提交。' : message)
      if (uncertain || status === 409) setCheckResult(null)
      resetTurnstile()
    } finally {
      setSubmitting(false)
    }
  }

  const effectiveDomain = domain || config?.default_domain || config?.allowed_domains[0] || ''

  return (
    <div className="min-h-screen bg-canvas flex flex-col">
      <header className="h-20 px-5 sm:px-10 flex items-center justify-between">
        <Brand />
        <Appearance />
      </header>

      <main className="flex-1 flex items-center justify-center px-4 pt-4 pb-16">
        <div className="w-full min-w-0 break-words max-w-[520px] bg-white border border-slate-200/90 rounded-3xl p-5 sm:p-7 shadow-[0_16px_64px_rgba(42,67,124,0.08)]">
          {loading ? (
            <div className="py-14 flex items-center justify-center">
              <LoadingSpinner text="正在加载注册页面…" />
            </div>
          ) : loadError || !config ? (
            <div className="py-10 text-center space-y-3">
              <div className="w-12 h-12 rounded-2xl bg-rose-50 text-rose-600 flex items-center justify-center mx-auto">
                <AlertCircle className="w-6 h-6" />
              </div>
              <h1 className="text-xl font-semibold text-slate-900">无法访问注册页面</h1>
              <p className="text-sm text-slate-500">{loadError || '该注册链接不存在或已被删除。'}</p>
            </div>
          ) : !config.available ? (
            <div className="py-10 text-center space-y-3">
              <div className="w-12 h-12 rounded-2xl bg-amber-50 text-amber-600 flex items-center justify-center mx-auto">
                <AlertTriangle className="w-6 h-6" />
              </div>
              <h1 className="text-xl font-semibold text-slate-900">{config.public_title || '账号自助注册'}</h1>
              <p className="text-sm text-slate-500">
                {config.status_message || '当前注册入口暂未开放，请联系管理员。'}
              </p>
            </div>
          ) : awaitingReview ? (
            <section role="alert" className="space-y-3 text-center py-6">
              <AlertTriangle size={32} className="mx-auto text-amber-700" />
              <h1 className="font-semibold text-xl text-slate-900">注册结果待核实</h1>
              {prefix && <p className="font-mono break-all text-sm">{prefix.trim()}@{effectiveDomain}</p>}
              <p className="text-sm text-slate-600">{submitError || '上次提交尚未确认，请联系管理员核实。'}</p>
              <p className="text-sm text-slate-600">只需提供账号，切勿发送密码。</p>
              <details className="text-left text-sm border-t border-slate-200 pt-3">
                <summary className="cursor-pointer py-2">管理员已确认可以重新注册</summary>
                <label className="flex items-center gap-2 py-2">
                  <input type="checkbox" checked={reviewed} onChange={e => setReviewed(e.target.checked)} />
                  已确认上次申请没有创建账号
                </label>
                <Button disabled={!reviewed} onClick={() => {
                  setReviewed(false)
                  setAwaitingReview(false)
                  setSubmitError('')
                  markPending(slug, false)
                }}>返回填写</Button>
              </details>
            </section>
          ) : successData ? (
            <div className="space-y-6">
              <div className="text-center space-y-2">
                <div className="w-12 h-12 rounded-2xl bg-emerald-50 text-emerald-600 flex items-center justify-center mx-auto">
                  <CheckCircle2 className="w-6 h-6" />
                </div>
                <h1 className="text-2xl font-semibold text-slate-900 tracking-tight">注册成功</h1>
                <p className="text-sm text-slate-500">
                  您的 Microsoft 365 账号已开通，请妥善保存以下登录信息。
                </p>
              </div>

              <div className="rounded-2xl border border-slate-200 bg-slate-50/70 p-4 space-y-4">
                <div className="space-y-1">
                  <div className="text-xs font-medium text-slate-500">登录邮箱（账号）</div>
                  <div className="flex items-center gap-2">
                    <code className="flex-1 text-sm font-semibold font-mono text-slate-900 bg-white border border-slate-200 rounded-lg px-3 py-2 break-all">
                      {successData.user_principal_name}
                    </code>
                    <Button
                      variant="secondary"
                      size="sm"
                      onClick={() => handleCopy('upn', successData.user_principal_name)}
                    >
                      {copiedKey === 'upn' ? <Check className="w-3.5 h-3.5 text-emerald-600" /> : <Copy className="w-3.5 h-3.5" />}
                      {copiedKey === 'upn' ? '已复制' : '复制'}
                    </Button>
                  </div>
                </div>

                {successData.password ? (
                  <div className="space-y-1.5">
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-xs font-medium text-slate-500">初始密码（仅本次展示）</span>
                      <span className="text-[11px] font-medium text-amber-700 bg-amber-50 border border-amber-200/80 px-2 py-0.5 rounded-full">
                        请立即保存
                      </span>
                    </div>
                    <div className="flex items-center gap-2">
                      <code className="flex-1 text-sm font-semibold font-mono text-slate-900 bg-white border border-amber-300 rounded-lg px-3 py-2 break-all">
                        {successData.password}
                      </code>
                      <Button
                        variant="secondary"
                        size="sm"
                        onClick={() => handleCopy('pw', successData.password || '')}
                      >
                        {copiedKey === 'pw' ? <Check className="w-3.5 h-3.5 text-emerald-600" /> : <Copy className="w-3.5 h-3.5" />}
                        {copiedKey === 'pw' ? '已复制' : '复制'}
                      </Button>
                    </div>
                    <p className="text-xs text-amber-700">
                      刷新或关闭此页面后将无法再次查看初始密码，请务必立即复制保存。
                    </p>
                  </div>
                ) : (
                  <div className="text-xs text-slate-600 bg-white border border-slate-200 rounded-lg px-3 py-2.5">
                    登录密码为您刚才自行设置的密码。
                  </div>
                )}

                {successData.force_change_password && (
                  <Notice tone="info">首次登录 Microsoft 365 时，系统会要求您修改密码。</Notice>
                )}
              </div>

              {successData.success_message && (
                <div className="text-sm text-slate-600 whitespace-pre-line bg-blue-50/60 border border-blue-100 rounded-xl px-4 py-3">
                  {successData.success_message}
                </div>
              )}

              <a
                href={successData.login_url}
                target="_blank"
                rel="noopener noreferrer"
                className="w-full h-10 inline-flex items-center justify-center gap-2 rounded-xl bg-blue-600 hover:bg-blue-700 text-white text-sm font-medium transition-colors"
              >
                前往 Microsoft 365 登录
                <ExternalLink className="w-4 h-4" />
              </a>
            </div>
          ) : (
            <form onSubmit={handleSubmit} className="space-y-5">
              <div className="space-y-1.5">
                <h1 className="text-2xl font-semibold text-slate-900 tracking-tight">
                  {config.public_title || '账号自助注册'}
                </h1>
                {config.public_description && (
                  <p className="text-sm text-slate-500 whitespace-pre-line leading-relaxed">
                    {config.public_description}
                  </p>
                )}
              </div>

              <fieldset className="min-w-0 space-y-4" disabled={submitting}>
              <Field label="注册码" htmlFor="reg-code" required>
                <div className="relative">
                  <KeyRound className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
                  <Input
                    id="reg-code"
                    value={code}
                    onChange={(e) => setCode(e.target.value)}
                    placeholder="输入注册码或邀请码"
                    autoComplete="off"
                    required
                    className="pl-9 font-mono"
                  />
                </div>
              </Field>

              <Field
                label="邮箱前缀"
                htmlFor="reg-prefix"
                required
                hint={`${config.prefix_min_len}–${config.prefix_max_len} 位，可用字母、数字及 . _ -`}
              >
                <div className="space-y-1.5">
                  <div className="flex flex-col sm:flex-row sm:items-center gap-2">
                    {config.allowed_domains.length > 1 ? (
                      <div className="flex flex-col sm:flex-row flex-1 min-w-0 gap-1.5">
                        <div className="relative flex-1 min-w-0">
                          <Mail className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
                          <Input
                            id="reg-prefix"
                            value={prefix}
                            onChange={(e) => setPrefix(e.target.value)}
                            placeholder="例如：zhangsan"
                            autoComplete="off"
                            required
                            className="pl-9 font-mono"
                          />
                        </div>
                        <div className="flex items-center gap-1 sm:w-[190px] min-w-0">
                          <span className="text-sm text-slate-400 font-mono">@</span>
                          <Select
                            aria-label="邮箱域名"
                            value={effectiveDomain}
                            onChange={(e) => setDomain(e.target.value)}
                            className="font-mono text-xs"
                          >
                            {config.allowed_domains.map((d) => (
                              <option key={d} value={d}>
                                {d}
                              </option>
                            ))}
                          </Select>
                        </div>
                      </div>
                    ) : (
                      <div className="flex flex-col sm:flex-row sm:items-center min-w-0 w-full gap-2">
                        <Input id="reg-prefix" value={prefix} onChange={e => setPrefix(e.target.value)}
                          placeholder="例如：zhangsan" autoComplete="off" required className="font-mono sm:flex-1 min-w-0"/>
                        <span className="font-mono text-sm text-slate-600 break-all sm:max-w-[55%]">@{effectiveDomain}</span>
                      </div>
                    )}
                  </div>

                  {(checkError || checkResult) && (
                    <div role="status" className="text-xs break-all flex items-center gap-1.5 pt-0.5">
                      {checkError && <span className="text-rose-600">{checkError}</span>}
                      {checkResult?.available && (
                        <span className="text-emerald-600 inline-flex items-center gap-1 font-medium">
                          <CheckCircle2 className="w-3.5 h-3.5" />
                          可用：{checkResult.upn}
                        </span>
                      )}
                      {checkResult && !checkResult.available && (
                        <span className="text-rose-600 inline-flex items-center gap-1 font-medium">
                          <AlertCircle className="w-3.5 h-3.5" />
                          {checkResult.reason || '该邮箱不可用'}
                        </span>
                      )}
                    </div>
                  )}
                </div>
              </Field>

              {isPrefixVerified && <>
              {config.display_name_mode !== 'hidden' && (
                <Field
                  label={config.display_name_mode === 'required' ? '显示名称' : '显示名称（可选）'}
                  htmlFor="reg-display-name"
                  required={config.display_name_mode === 'required'}
                >
                  <div className="relative">
                    <UserRound className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
                    <Input
                      id="reg-display-name"
                      value={displayName}
                      onChange={(e) => setDisplayName(e.target.value)}
                      placeholder="留空则默认使用邮箱前缀"
                      required={config.display_name_mode === 'required'}
                      className="pl-9"
                    />
                  </div>
                </Field>
              )}

              {config.password_mode === 'user_defined' ? (
                <div className="space-y-4">
                  <Field
                    label="设置登录密码"
                    htmlFor="reg-password"
                    required
                    hint="至少 8 位，需同时包含大写字母、小写字母、数字和特殊符号"
                  >
                    <div className="relative">
                      <LockKeyhole className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
                      <Input
                        id="reg-password"
                        type={showPassword ? 'text' : 'password'}
                        value={password}
                        onChange={(e) => setPassword(e.target.value)}
                        placeholder="输入符合要求的密码"
                        autoComplete="new-password"
                        required
                        className="pl-9 pr-10"
                      />
                      <button
                        type="button"
                        onClick={() => setShowPassword((v) => !v)}
                        aria-label={showPassword ? '隐藏密码' : '显示密码'}
                        className="absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-700 cursor-pointer"
                      >
                        {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                      </button>
                    </div>
                    {password && (
                      <div className="mt-2 space-y-1">
                        <div className="flex gap-1">
                          {[1, 2, 3, 4].map((lvl) => (
                            <div
                              key={lvl}
                              className={`h-1 flex-1 rounded-full ${pwStrength.score >= lvl ? pwStrength.color : 'bg-slate-200'}`}
                            />
                          ))}
                        </div>
                        <div className="text-[12px] text-slate-500">强度：{pwStrength.label}</div>
                      </div>
                    )}
                  </Field>

                  <Field
                    label="确认密码"
                    htmlFor="reg-confirm-password"
                    required
                    error={pwMismatch ? '两次输入的密码不一致' : undefined}
                  >
                    <Input
                      id="reg-confirm-password"
                      type={showPassword ? 'text' : 'password'}
                      value={confirmPassword}
                      onChange={(e) => setConfirmPassword(e.target.value)}
                      placeholder="再次输入密码"
                      autoComplete="new-password"
                      invalid={pwMismatch}
                      required
                    />
                  </Field>
                </div>
              ) : (
                <div className="text-xs text-slate-500 bg-slate-50 border border-slate-200/80 rounded-xl px-3.5 py-2.5">
                  系统生成的密码仅在注册成功时显示一次。
                </div>
              )}

              {config.turnstile_enabled && config.turnstile_site_key && (
                <div className="space-y-1.5">
                  <div ref={turnstileRef} />
                  {turnstileLoadError && <p className="text-xs text-rose-600">{turnstileLoadError}</p>}
                </div>
              )}

              </>}
              </fieldset>
              {submitError && <div role="alert"><Notice tone="danger">{submitError}</Notice></div>}
              <Button type="submit" variant="primary" formNoValidate={!isPrefixVerified}
                loading={submitting || checking}
                disabled={isPrefixVerified && (pwMismatch || (config.turnstile_enabled && !turnstileToken))}
                className="w-full">
                {checking ? '正在检查…' : submitting ? '正在开通账号…' : isPrefixVerified ? '提交注册' : '检查可用性'}
                {!submitting && !checking && (isPrefixVerified ? <ArrowRight size={16} /> : <SearchCheck size={16} />)}
              </Button>
            </form>
          )}
        </div>
      </main>
    </div>
  )
}
