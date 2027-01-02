import React, { useEffect, useMemo, useRef, useState } from 'react'
import {
  CreditCard,
  Download,
  FileSpreadsheet,
  KeyRound,
  RefreshCw,
  ToggleLeft,
  Upload,
  UserPlus,
  UserX,
} from 'lucide-react'
import { usePasswordPolicy } from '../../lib/passwordPolicy'
import { useAfterSave, useLeaveGuard, useUnsaved } from '../../context/LeaveGuard'
import { api, downloadFile, uncertainWrite } from '../../api/client'
import type { BatchTask, BatchTaskType, CsvPreviewResult, DomainInfo, Organization, SkuInfo } from '../../api/types'
import { CollapsibleSection } from '../../components/CollapsibleSection'
import { PasswordGeneratorInput } from '../../components/PasswordGeneratorInput'
import { UsageLocationSelect } from '../../components/UsageLocationSelect'
import { invalidate, prefetchQuery } from '../../lib/query'
import { useToast } from '../../components/Toast'
import { Badge, Button, Checkbox, Field, Input, Modal, Notice, Radio, Select, Textarea } from '../../ui'
import { formatSeatRemaining, isFreeOrViralSku } from '../../utils/format'

export const TASK_TYPES: {
  value: BatchTaskType
  group: 'create' | 'modify' | 'delete'
  label: string
  desc: string
  icon: React.ComponentType<{ className?: string }>
}[] = [
  { value: 'batch_create_rule', group: 'create', label: '规则批量创建', desc: '按命名规则生成并分配许可', icon: UserPlus },
  { value: 'batch_create_csv', group: 'create', label: 'CSV 导入创建', desc: '校验表格，预览有效账号', icon: FileSpreadsheet },
  { value: 'batch_reset_password', group: 'modify', label: '批量重置密码', desc: '统一设置或随机生成', icon: KeyRound },
  { value: 'batch_license', group: 'modify', label: '批量分配/回收许可', desc: '批量添加或移除订阅', icon: CreditCard },
  { value: 'batch_status', group: 'modify', label: '批量启用/禁用', desc: '可同时撤销登录会话', icon: ToggleLeft },
  { value: 'batch_delete', group: 'delete', label: '批量删除用户', desc: '移入回收站，排除管理员', icon: UserX },
]

const SAMPLE_FIRST_NAMES = [
  'james', 'emily', 'david', 'sarah', 'michael', 'olivia',
  'daniel', 'sophia', 'kevin', 'claire', 'lucas', 'hannah',
]
const SAMPLE_LAST_NAMES = [
  'smith', 'clark', 'wilson', 'taylor', 'brown', 'miller',
  'davis', 'moore', 'martin', 'walker', 'hall', 'young',
]
const SAMPLE_RANDOM_TOKENS = [
  'k8m2x9', 'p4q7r3', 't9w5n2', 'c6v3b8', 'h2j9f4',
  'm7x4d6', 'r5z8k2', 'n3p6w9', 'v8c2q5',
]

function parseUpnLines(text: string): { valid: string[]; duplicates: number; invalidLines: string[] } {
  const seen = new Set<string>()
  const valid: string[] = []
  let duplicates = 0
  const invalidLines: string[] = []

  for (const raw of text.split('\n')) {
    const line = raw.trim()
    if (!line || line.startsWith('#')) continue
    const token = line.split(/----|[,\s]/)[0].trim().toLowerCase()
    if (token.length > 254 || !/^[a-z0-9_!#^~.'-]+@[a-z0-9-]+(?:\.[a-z0-9-]+)+$/.test(token)) {
      invalidLines.push(line)
      continue
    }
    if (seen.has(token)) {
      duplicates++
      continue
    }
    seen.add(token)
    valid.push(token)
  }
  return { valid, duplicates, invalidLines }
}

export function TaskWizard({
  open,
  orgs,
  initialOrgId,
  initialType,
  initialStep,
  initialUpns,
  expectedIds,
  onClose,
  onCreated,
}: {
  open: boolean
  orgs: Organization[]
  initialOrgId: string
  initialType?: BatchTaskType
  initialStep?: 1 | 2
  initialUpns?: string
  expectedIds?: Record<string, string>
  onClose: () => void
  onCreated: (task: BatchTask) => void
}) {
  const { showToast } = useToast()
  const afterSave = useAfterSave()
  const leave = useLeaveGuard()
  const originalDomain = useRef('')
  const originalConcurrency = useRef(8)
  const csvInputRef = useRef<HTMLInputElement>(null)
  const bodyRef = useRef<HTMLFormElement>(null)
  const epoch = useRef(0)
  const concurrencyEdited = useRef(false)
  const [confirmOrg, setConfirmOrg] = useState('')
  const submittingRef = useRef(false)
  const requestId = useRef('')

  const [step, setStep] = useState<1 | 2 | 3>(1)
  const [taskOrgId, setTaskOrgId] = useState('')
  const [taskType, setTaskType] = useState<BatchTaskType>('batch_create_rule')
  const [taskName, setTaskName] = useState('')
  const [concurrency, setConcurrency] = useState(8)
  const [domains, setDomains] = useState<DomainInfo[]>([])
  const [skus, setSkus] = useState<SkuInfo[]>([])
  const [metaLoading, setMetaLoading] = useState(false)
  const [metaError, setMetaError] = useState('')
  const [submitting, setSubmitting] = useState(false)
  const [errors, setErrors] = useState<Record<string, string>>({})
  const [showAllTargets, setShowAllTargets] = useState(false)
  const [showFreeSkus, setShowFreeSkus] = useState(false)

  // Type-specific fields
  const [domain, setDomain] = useState('')
  const [totalCount, setTotalCount] = useState(10)
  const [prefixType, setPrefixType] = useState<'name' | 'custom' | 'random'>('name')
  const [prefixValue, setPrefixValue] = useState('')
  const [suffixType, setSuffixType] = useState<'none' | 'random_digits' | 'sequential'>('random_digits')
  const [previewSeed, setPreviewSeed] = useState(0)
  const [passwordRule, setPasswordRule] = useState<'random' | 'same'>('random')
  const [customPassword, setCustomPassword] = useState('')
  const { required: forceChangePw, setChoice: setForceChangePw, loading: policyLoading, error: policyError, overridden: policyEdited } =
    usePasswordPolicy(open, true)
  const [unknown, setUnknown] = useState('')
  const [usageLocation, setUsageLocation] = useState('')
  const [selectedSkus, setSelectedSkus] = useState<string[]>([])
  const [removeSkus, setRemoveSkus] = useState<string[]>([])
  const [upnText, setUpnText] = useState('')
  const [deleteAllNormal, setDeleteAllNormal] = useState(false)
  const [excludeText, setExcludeText] = useState('')
  const [targetPreview, setTargetPreview] = useState<Awaited<ReturnType<typeof api.previewDelete>> | null>(null)
  const [deleteConfirmed, setDeleteConfirmed] = useState(false)
  const [accountEnabledTarget, setAccountEnabledTarget] = useState<boolean | null>(null)
  const [revokeSessions, setRevokeSessions] = useState(true)
  const [csvPreview, setCsvPreview] = useState<CsvPreviewResult | null>(null)

  const resetInputs = () => {
    ++epoch.current
    setConfirmOrg('')
    setCsvPreview(null)
    setTargetPreview(null)
    setDeleteConfirmed(false)
    setDeleteAllNormal(false)
    setSelectedSkus([])
    setRemoveSkus([])
    setTaskName('')
    setCustomPassword('')
    setPasswordRule('random')
    setExcludeText('')
    setUpnText('')
    setUsageLocation('')
    setPrefixValue('')
    setTotalCount(10)
    setPrefixType('name')
    setSuffixType('random_digits')
    setPreviewSeed(0)
    setForceChangePw(undefined)
    setUnknown('')
    setRevokeSessions(true)
    setAccountEnabledTarget(null)
    originalDomain.current = ''
    setDomain('')
    setDomains([])
    setSkus([])
    setMetaError('')
    setMetaLoading(false)
    setErrors({})
    setShowAllTargets(false)
    setShowFreeSkus(false)
  }

  const loadOrgMeta = async (id: string, kind: BatchTaskType, force = false) => {
    const seq = ++epoch.current
    const isCreate = kind.startsWith('batch_create')
    if (!id || (!isCreate && kind !== 'batch_license')) return
    setMetaLoading(true)
    setMetaError('')
    try {
      const meta = await prefetchQuery(`meta:${id}`, () => api.getOrgMeta(id, force), force ? 0 : 60_000)
      if (!meta) throw new Error()
      if (seq !== epoch.current) return
      if (isCreate) {
        const verified = (meta.domains || []).filter((d) => d.is_verified !== false)
        setDomains(verified)
        originalDomain.current = verified.find(d => d.id === meta.default_domain)?.id || verified[0]?.id || ''
        setDomain(prev => verified.some(d => d.id === prev) ? prev : originalDomain.current)
        if (meta.errors?.domains) setMetaError('域名读取失败')
        else if (!verified.length) setMetaError('没有已验证域名')
      }
      setSkus(meta.skus || [])
      if (meta.errors?.skus && !meta.errors?.domains) setMetaError('许可读取失败')
    } catch {
      if (seq === epoch.current) setMetaError('组织信息读取失败')
    } finally {
      if (seq === epoch.current) setMetaLoading(false)
    }
  }

  useEffect(() => {
    if (!open) return
    resetInputs()
    const targetOrg = orgs.some((o) => o.id === initialOrgId) ? initialOrgId : ''
    const targetType = initialType || 'batch_create_rule'
    setTaskOrgId(targetOrg)
    setTaskType(targetType)
    if (initialUpns) setUpnText(initialUpns)
    const startStep = initialStep || (initialType ? 2 : 1)
    setStep(startStep)
    let active = true
    concurrencyEdited.current = false
    originalConcurrency.current = 8
    setConcurrency(8)
    prefetchQuery('settings', () => api.getSettings(), 300_000)
      .then((s) => {
        if (!active || !s) return
        originalConcurrency.current = Math.max(1, Math.min(20, Number(s.default_concurrency) || 8))
        if (!concurrencyEdited.current) setConcurrency(originalConcurrency.current)
      })
      .catch(() => {})
    if (startStep === 2) {
      void loadOrgMeta(targetOrg, targetType)
    }
    return () => { active = false; ++epoch.current }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open])

  useEffect(() => {
    bodyRef.current?.parentElement?.scrollTo(0, 0)
  }, [step])

  const typeInfo = TASK_TYPES.find((t) => t.value === taskType)!
  const targetOrg = orgs.find(o => o.id === taskOrgId)
  const orgName = targetOrg?.name || ''
  const autoName = `${typeInfo.label} · ${orgName}`
  const isCreate = taskType.startsWith('batch_create')
  const deleteReady = taskType !== 'batch_delete' || (deleteConfirmed && (!deleteAllNormal || confirmOrg.trim() === orgName))
  const parsedUpns = useMemo(() => parseUpnLines(upnText), [upnText])
  const count =
    taskType === 'batch_create_rule'
      ? totalCount
      : taskType === 'batch_create_csv'
        ? csvPreview?.valid_count || 0
        : taskType === 'batch_delete'
          ? targetPreview?.count || 0
          : parsedUpns.valid.length

  const actionLabel = isCreate ? `创建 ${count} 人`
    : taskType === 'batch_delete' ? `删除 ${count} 人`
    : taskType === 'batch_reset_password' ? `重置 ${count} 人的密码`
    : taskType === 'batch_license' ? `为 ${count} 人${removeSkus.length ? selectedSkus.length ? '调整' : '回收' : '分配'}许可`
    : accountEnabledTarget ? `启用 ${count} 人` : `禁用 ${count} 人${revokeSessions ? '并撤销会话' : ''}`

  const rulePreviewSamples = useMemo(() => {
    if (!domain) return []
    const customPrefix = prefixValue.trim().replace(/[^a-zA-Z0-9._-]/g, '') || 'user'
    const width = Math.max(3, String(totalCount || 1).length)
    const digitMod = (totalCount || 1) >= 4000 ? 89999 : 8999
    const digitBase = (totalCount || 1) >= 4000 ? 10000 : 1000
    const indices = [1, 2, Math.max(3, totalCount)].slice(0, Math.min(3, Math.max(1, totalCount)))
    return indices.map((idx, i) => {
      let baseName = customPrefix
      if (prefixType === 'name') {
        const first = SAMPLE_FIRST_NAMES[(previewSeed * 3 + i) % SAMPLE_FIRST_NAMES.length]
        const last = SAMPLE_LAST_NAMES[(previewSeed * 5 + i * 2) % SAMPLE_LAST_NAMES.length]
        baseName = `${first}.${last}`
      } else if (prefixType === 'random') {
        baseName = SAMPLE_RANDOM_TOKENS[(previewSeed * 3 + i) % SAMPLE_RANDOM_TOKENS.length]
      }
      let suffix = ''
      if (suffixType === 'sequential') suffix = String(idx).padStart(width, '0')
      else if (suffixType === 'random_digits') {
        suffix = String(digitBase + ((previewSeed * 997 + i * 2749 + 381) % digitMod))
      }
      return `${baseName}${suffix}@${domain}`
    })
  }, [domain, prefixType, prefixValue, suffixType, totalCount, previewSeed])

  const handleClose = () => {
    if (submittingRef.current) return
    resetInputs()
    onClose()
  }

  const dirty = !!(upnText !== (initialUpns || '') || customPassword || taskName || csvPreview ||
    prefixValue || selectedSkus.length || removeSkus.length || deleteAllNormal || excludeText ||
    totalCount !== 10 || accountEnabledTarget !== null || usageLocation || prefixType !== 'name' ||
    suffixType !== 'random_digits' || passwordRule !== 'random' || policyEdited || !revokeSessions ||
    (domain && domain !== originalDomain.current) || concurrency !== originalConcurrency.current)
  const requestClose = useUnsaved(open && !unknown && dirty, handleClose)
  const changeTarget = (org: string, kind: BatchTaskType) => {
    const changed = taskOrgId !== org || taskType !== kind
    const apply = () => {
      if (changed) {
        resetInputs()
        setTaskOrgId(org)
        setTaskType(kind)
        setConcurrency(originalConcurrency.current)
        concurrencyEdited.current = false
      }
      setStep(2)
      void loadOrgMeta(org, kind)
    }
    if (changed && (dirty || upnText)) leave(apply, true)
    else apply()
  }
  const pickType = (kind: BatchTaskType) => changeTarget(taskOrgId, kind)

  const handleCsvFile = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0]
    if (!file || metaLoading || !domain) return
    const seq = ++epoch.current
    setMetaLoading(true)
    setCsvPreview(null)
    setErrors((prev) => ({ ...prev, csv: '' }))
    try {
      const res = await api.previewCsv(file, domain, [])
      if (seq !== epoch.current) return
      setCsvPreview(res)
    } catch (err: any) {
      if (seq === epoch.current) setErrors((prev) => ({ ...prev, csv: err.message || 'CSV 解析失败' }))
    } finally {
      if (seq === epoch.current) setMetaLoading(false)
      if (csvInputRef.current) csvInputRef.current.value = ''
    }
  }

  const review = async () => {
    if (submittingRef.current || metaLoading || policyLoading || step !== 2) return
    const nextErrs: Record<string, string> = {}

    if (taskType === 'batch_status' && accountEnabledTarget === null) nextErrs.status = '请选择启用或禁用账号'
    if (!taskOrgId || !orgName) nextErrs.org = '请选择目标组织'
    if (isCreate && !domain) nextErrs.domain = '请选择已验证域名'

    if (taskType === 'batch_create_rule') {
      if (!Number.isFinite(totalCount) || totalCount < 1 || totalCount > 5000) {
        nextErrs.totalCount = '请输入 1 到 5000 之间的数量'
      }
    } else if (taskType === 'batch_create_csv') {
      if (!csvPreview || csvPreview.valid_count < 1) nextErrs.csv = '请先上传包含有效账号的 CSV 文件'
    } else if (taskType === 'batch_delete') {
      if (!deleteAllNormal && parsedUpns.valid.length < 1) nextErrs.upns = '请至少填写一个有效账号'
    } else {
      if (parsedUpns.valid.length < 1 || parsedUpns.valid.length > 5000) {
        nextErrs.upns = '请提供 1 至 5000 个有效账号'
      }
    }

    if (!isCreate && !(taskType === 'batch_delete' && deleteAllNormal) && parsedUpns.invalidLines.length) {
      nextErrs.upns = '请先修正无效账号，每行填写一个完整的登录名。'
    }
    if (taskType === 'batch_delete' && deleteAllNormal && excludeText.trim()) {
      const lines = excludeText.split('\n').map(s => s.trim()).filter(Boolean)
      if (lines.some(line => parseUpnLines(line).valid[0] !== line.toLowerCase())) {
        nextErrs.upns = '白名单格式有误，请每行只填一个完整登录名。'
      }
    }
    if (taskType === 'batch_create_rule' && prefixType === 'custom') {
      if (!/^[a-zA-Z0-9._-]+$/.test(prefixValue.trim())) nextErrs.prefix = '请填写英文、数字、点、短横线或下划线'
      else if (totalCount > 1 && suffixType === 'none') nextErrs.prefix = '创建多个同前缀账号时，请选择数字或序号后缀'
    }
    if (taskType === 'batch_license') {
      if (!selectedSkus.length && !removeSkus.length) nextErrs.licenses = '请至少选择一个要添加或移除的许可'
      else if (selectedSkus.some((s) => removeSkus.includes(s))) {
        nextErrs.licenses = '同一许可不能同时添加和移除'
      }
    }

    if (isCreate && !nextErrs.totalCount && !nextErrs.csv) {
      const needed = new Map<string, number>()
      if (taskType === 'batch_create_rule') selectedSkus.forEach((id) => needed.set(id, totalCount))
      else {
        csvPreview?.rows
          .filter((r) => r.valid)
          .forEach((r) =>
            (r.sku_ids.length ? r.sku_ids : selectedSkus).forEach((id) =>
              needed.set(id, (needed.get(id) || 0) + 1),
            ),
          )
      }
      for (const [id, num] of needed) {
        const sku = skus.find((s) => s.sku_id === id)
        if (!sku || sku.available < num) {
          nextErrs.licenses = sku ? `${sku.product_name} 还缺 ${num - sku.available} 个席位` : `无法核实许可 ${id}`
          break
        }
      }
    }

    if (
      (taskType === 'batch_create_rule' || taskType === 'batch_reset_password') &&
      passwordRule === 'same' &&
      !customPassword
    ) {
      nextErrs.password = '请填写统一密码'
    }

    setErrors(nextErrs)
    if (Object.keys(nextErrs).length > 0) {
      requestAnimationFrame(() => bodyRef.current?.querySelector('[role="alert"]')?.scrollIntoView({ block: 'center' }))
      return
    }

    if (!isCreate) {
      submittingRef.current = true
      setSubmitting(true)
      try {
        const ids = initialOrgId === taskOrgId ? expectedIds : undefined
        const preview = taskType === 'batch_delete'
          ? await api.previewDelete(taskOrgId, deleteAllNormal ? excludeText.split('\n').map(l => l.trim()).filter(Boolean) : [],
            deleteAllNormal ? undefined : upnText, deleteAllNormal ? undefined : ids)
          : await api.previewTargets(taskOrgId, upnText, ids)
        if (!preview.count) {
          setErrors({ upns: '没有符合条件的账号，请检查名单和保护范围。' })
          return
        }
        setTargetPreview(preview)
        setDeleteConfirmed(false)
      } catch (err) {
        const message = (err as Error).message || '核对失败'
        setErrors({ upns: message })
        showToast(message, 'warning')
        return
      } finally {
        submittingRef.current = false
        setSubmitting(false)
      }
    }

    requestId.current = Array.from(crypto.getRandomValues(new Uint32Array(4))).join('-')
    setShowAllTargets(false)
    setStep(3)
  }

  const submitTask = async (autoStart: boolean) => {
    if (step !== 3 || submittingRef.current || !taskOrgId || !count || unknown) return
    if (taskType === 'batch_status' && accountEnabledTarget === null) return
    if (!deleteReady || !orgName || (!isCreate && !targetPreview)) return
    submittingRef.current = true
    setSubmitting(true)
    try {
      const config: Record<string, any> = {}
      const payload: Record<string, any> = {
        name: taskName.trim() || autoName,
        request_id: requestId.current,
        org_id: taskOrgId,
        task_type: taskType,
        concurrency,
        config,
        auto_start: autoStart,
        review_token: !isCreate ? targetPreview?.review_token : undefined,
      }

      if (taskType === 'batch_create_rule') {
        Object.assign(config, {
          total_count: totalCount,
          domain,
          prefix_type: prefixType,
          prefix_value: prefixValue,
          suffix_type: suffixType,
          password_rule: passwordRule,
          custom_password: passwordRule === 'same' ? customPassword : undefined,
          force_change_password: forceChangePw,
          usage_location: usageLocation || undefined,
          sku_ids: selectedSkus,
        })
      } else if (taskType === 'batch_create_csv') {
        if (!csvPreview || csvPreview.valid_count === 0) throw new Error('请先上传包含有效行的 CSV 文件')
        config.force_change_password = forceChangePw
        config.usage_location = usageLocation || undefined
        payload.csv_rows = csvPreview.rows
          .filter((r) => r.valid)
          .map((r) => ({
            ...r,
            sku_ids: r.sku_ids && r.sku_ids.length > 0 ? r.sku_ids : selectedSkus,
          }))
      } else if (taskType === 'batch_delete') {
        config.delete_all_normal = deleteAllNormal
        config.exclude_upns = deleteAllNormal
          ? excludeText
              .split('\n')
              .map((s) => s.trim())
              .filter(Boolean)
          : []
        if (!deleteAllNormal) payload.upn_text = upnText
      } else if (taskType === 'batch_reset_password') {
        config.password_rule = passwordRule
        if (passwordRule === 'same') config.custom_password = customPassword
        config.force_change_password = forceChangePw
        payload.upn_text = upnText
      } else if (taskType === 'batch_license') {
        config.add_sku_ids = selectedSkus
        config.remove_sku_ids = removeSkus
        config.ensure_usage_location = usageLocation || undefined
        payload.upn_text = upnText
      } else if (taskType === 'batch_status') {
        config.account_enabled = accountEnabledTarget
        config.revoke_sessions = !accountEnabledTarget && revokeSessions
        payload.upn_text = upnText
      }

      const created = await api.createTask(payload)
      if (autoStart && created.last_error) showToast(`任务未启动：${created.last_error}`, 'warning')
      else showToast(autoStart ? '任务已创建并启动' : '已创建任务', 'success')
      resetInputs()
      afterSave(() => onCreated(created))
    } catch (err: any) {
      if (uncertainWrite(err) || /提交已收到|已提交/.test(err.message)) {
        setUnknown('提交结果待核实。请在任务列表查看，勿重复创建。')
        invalidate('tasks:')
        invalidate('dashboard:')
        return
      }
      if (err?.status === 409 && !isCreate && /预览|名单|重新核对/.test(err.message)) {
        setStep(2)
        setTargetPreview(null)
        setDeleteConfirmed(false)
        setConfirmOrg('')
      }
      if (err?.status !== 409) {
        requestId.current = Array.from(crypto.getRandomValues(new Uint32Array(4))).join('-')
      }
      showToast(err.message || '创建任务失败', 'error')
    } finally {
      submittingRef.current = false
      setSubmitting(false)
    }
  }

  const targetList =
    taskType === 'batch_create_rule'
      ? rulePreviewSamples
      : taskType === 'batch_create_csv'
        ? csvPreview?.rows.filter((r) => r.valid).map((r) => r.upn) || []
        : targetPreview?.sample.map(r => r.user_principal_name) || []

  const shownTargets = showAllTargets ? targetList : targetList.slice(0, 20)

  const renderUpnFeedback = () => {
    if (!upnText.trim()) return null
    return (
      <div className="space-y-1 text-xs">
        <div className="flex flex-wrap items-center gap-2 text-slate-600 tabular-nums">
          <span>识别 {parsedUpns.valid.length}</span>
          {parsedUpns.duplicates > 0 && <span>· 去重 {parsedUpns.duplicates}</span>}
          {parsedUpns.invalidLines.length > 0 && (
            <span className="text-rose-600 font-medium">· 无效 {parsedUpns.invalidLines.length}</span>
          )}
        </div>
        {parsedUpns.invalidLines.length > 0 && (
          <div className="bg-rose-50 border border-rose-200 rounded-lg px-2.5 py-1.5 font-mono text-[12.5px] text-rose-700 space-y-0.5">
            {parsedUpns.invalidLines.slice(0, 5).map((l, i) => (
              <div key={i} className="truncate">
                {l}
              </div>
            ))}
            {parsedUpns.invalidLines.length > 5 && (
              <div className="font-sans text-rose-500">…还有 {parsedUpns.invalidLines.length - 5} 行</div>
            )}
          </div>
        )}
      </div>
    )
  }

  return (
    <Modal
      open={open}
      title={step === 1 ? '新建批量任务' : typeInfo.label}
      busy={submitting}
      closeOnBackdrop={false}
      onClose={requestClose}
      size="xl"
      footer={
        unknown ? <Button variant="primary" onClick={handleClose}>关闭并核对任务</Button> : step === 1 ? (
          <Button variant="secondary" onClick={requestClose}>
            取消
          </Button>
        ) : step === 2 ? (
          <div className="w-full flex flex-wrap items-center justify-between gap-2">
            <Button variant="secondary" disabled={submitting} onClick={() => setStep(1)}>
              上一步
            </Button>
            <div className="flex items-center gap-2">
              <Button variant="secondary" disabled={submitting} onClick={requestClose}>
                取消
              </Button>
              <Button variant="primary" loading={submitting} disabled={metaLoading || policyLoading} type="submit" form="task-wizard-form">
                {submitting ? '正在核对名单…' : '核对范围'}
              </Button>
            </div>
          </div>
        ) : (
          <div className="w-full flex flex-wrap items-center justify-between gap-2">
            <Button
              variant="secondary"
              disabled={submitting}
              onClick={() => {
                setStep(2)
                setTargetPreview(null)
                setDeleteConfirmed(false)
                setConfirmOrg('')
              }}
            >
              上一步
            </Button>
            <div className="flex flex-wrap items-center gap-2">
              <Button
                variant="secondary"
                disabled={submitting || !deleteReady}
                onClick={() => submitTask(false)}
              >
                仅保存
              </Button>
              <Button
                variant={taskType === 'batch_delete' || (taskType === 'batch_status' && !accountEnabledTarget) ? 'danger' : 'primary'}
                loading={submitting}
                disabled={!deleteReady}
                onClick={() => submitTask(true)}
              >
                {actionLabel}
              </Button>
            </div>
          </div>
        )
      }
    >
      <form
        id="task-wizard-form"
        ref={bodyRef}
        onSubmit={(e) => {
          e.preventDefault()
          void review()
        }}
        className="space-y-4"
      >
        {/* Stepper */}
        <div className="flex items-center gap-2 text-xs pb-3 border-b border-slate-100">
          {['选择操作', '填写内容', '核对范围'].map((label, idx) => {
            const n = idx + 1
            const active = step === n
            const done = step > n
            return (
              <React.Fragment key={label}>
                <span
                  className={`inline-flex items-center gap-1.5 font-medium ${
                    active ? 'text-blue-600' : done ? 'text-slate-700' : 'text-slate-400'
                  }`}
                >
                  <span
                    className={`w-5 h-5 rounded-full inline-flex items-center justify-center text-[12.5px] ${
                      active
                        ? 'bg-blue-600 text-white'
                        : done
                          ? 'bg-blue-100 text-blue-700'
                          : 'bg-slate-100 text-slate-400'
                    }`}
                  >
                    {n}
                  </span>
                  {label}
                </span>
                {n < 3 && <span className="h-px flex-1 max-w-[32px] bg-slate-200" />}
              </React.Fragment>
            )
          })}
        </div>

        {/* Step 1: Grouped type picker */}
        {step === 1 && (
          <div className="space-y-4">
            {[
              { key: 'create' as const, title: '创建账号' },
              { key: 'modify' as const, title: '修改账号' },
              { key: 'delete' as const, title: '删除' },
            ].map((grp) => (
              <div key={grp.key} className="space-y-2">
                <div className="text-xs font-medium text-slate-500">{grp.title}</div>
                <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2.5">
                  {TASK_TYPES.filter((t) => t.group === grp.key).map((t) => {
                    const Icon = t.icon
                    const isDanger = grp.key === 'delete'
                    return (
                      <button
                        key={t.value}
                        type="button"
                        onClick={() => pickType(t.value)}
                        className={`p-3.5 rounded-xl border text-left transition-all flex items-start gap-3 cursor-pointer ${
                          isDanger
                            ? 'border-rose-200 bg-rose-50/40 hover:bg-rose-50 hover:border-rose-300'
                            : 'border-slate-200 hover:border-blue-400 hover:bg-blue-50/40'
                        }`}
                      >
                        <span
                          className={`w-8 h-8 rounded-lg flex items-center justify-center shrink-0 ${
                            isDanger ? 'bg-rose-100 text-rose-600' : 'bg-blue-50 text-blue-600'
                          }`}
                        >
                          <Icon className="w-4 h-4" />
                        </span>
                        <div className="min-w-0">
                          <div className={`text-sm font-semibold ${isDanger ? 'text-rose-800' : 'text-slate-900'}`}>
                            {t.label}
                          </div>
                          <div className="text-xs text-slate-500 mt-0.5">{t.desc}</div>
                        </div>
                      </button>
                    )
                  })}
                </div>
              </div>
            ))}
          </div>
        )}

        {/* Step 2: Form */}
        {step === 2 && (
          <fieldset disabled={submitting} className="space-y-4 min-w-0">
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
              <Field label="目标组织" required error={errors.org}>
                <Select
                  value={taskOrgId}
                  onChange={e => changeTarget(e.target.value, taskType)}
                >
                  {!taskOrgId && <option value="">选择目标组织</option>}
                  {orgs.map((o) => (
                    <option key={o.id} value={o.id} data-search={[o.default_domain, o.notes, o.tenant_id, o.client_id].join(' ')}>
                      {o.name} ({o.cloud_env_label})
                    </option>
                  ))}
                </Select>
              </Field>
              <Field label="任务名称（选填）">
                <Input
                  value={taskName}
                  onChange={(e) => setTaskName(e.target.value)}
                  placeholder={autoName}
                />
              </Field>
            </div>

            {metaLoading && <div className="text-xs text-slate-500">正在读取组织信息…</div>}
            {metaError && (
              <Notice
                tone="warning"
                action={
                  <Button size="sm" variant="secondary" onClick={() => loadOrgMeta(taskOrgId, taskType, true)}>
                    重试
                  </Button>
                }
              >
                {metaError}
              </Notice>
            )}

            {taskType === 'batch_create_rule' && (
              <div className="space-y-3.5 pt-2 border-t border-slate-100">
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
                  <Field label="创建数量" required error={errors.totalCount}>
                    <Input
                      type="number"
                      min={1}
                      max={5000}
                      invalid={Boolean(errors.totalCount)}
                      value={totalCount}
                      onChange={(e) => setTotalCount(Number(e.target.value))}
                    />
                  </Field>
                  <Field label="域名" required error={errors.domain}>
                    <Select
                      invalid={Boolean(errors.domain)}
                      value={domain}
                      onChange={(e) => setDomain(e.target.value)}
                    >
                      {domains.map((d) => (
                        <option key={d.id} value={d.id}>
                          @{d.id}
                        </option>
                      ))}
                    </Select>
                  </Field>
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-3 gap-3.5">
                  <Field label="前缀规则">
                    <Select value={prefixType} onChange={(e) => setPrefixType(e.target.value as any)}>
                      <option value="name">随机人名 (james.smith)</option>
                      <option value="custom">自定义前缀</option>
                      <option value="random">随机字母数字</option>
                    </Select>
                  </Field>
                  {prefixType === 'custom' && (
                    <Field label="前缀值" error={errors.prefix} required>
                      <Input
                        value={prefixValue}
                        onChange={(e) => setPrefixValue(e.target.value)}
                        placeholder="staff_"
                      />
                    </Field>
                  )}
                  <Field label="后缀规则">
                    <Select value={suffixType} onChange={(e) => setSuffixType(e.target.value as any)}>
                      <option value="random_digits">随机数字后缀</option>
                      <option value="sequential">递增序号 (001, 002…)</option>
                      <option value="none">无后缀</option>
                    </Select>
                  </Field>
                </div>

                {rulePreviewSamples.length > 0 && (
                  <div className="flex flex-wrap items-center gap-1.5 text-xs bg-slate-50 border border-slate-200 rounded-lg px-3 py-2">
                    <span className="text-slate-500">样例：</span>
                    {rulePreviewSamples.map((s, i) => (
                      <code key={i} className="break-all px-1.5 py-0.5 bg-white border border-slate-200 rounded font-mono text-slate-700">
                        {s}
                      </code>
                    ))}
                    {(prefixType !== 'custom' || suffixType === 'random_digits') && (
                      <button
                        type="button"
                        onClick={() => setPreviewSeed((s) => s + 1)}
                        className="ml-auto inline-flex items-center gap-1 text-[11px] font-medium text-blue-600 hover:text-blue-700 hover:underline cursor-pointer shrink-0"
                        title="刷新示例账号"
                      >
                        <RefreshCw className="w-3 h-3" />
                        换一批
                      </button>
                    )}
                  </div>
                )}

                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5 items-start">
                  <Field label="密码策略">
                    <Select value={passwordRule} onChange={(e) => setPasswordRule(e.target.value as any)}>
                      <option value="random">每人随机强密码</option>
                      <option value="same">统一指定密码</option>
                    </Select>
                  </Field>
                  {passwordRule === 'same' && (
                    <PasswordGeneratorInput
                      label="统一密码"
                      required
                      value={customPassword}
                      error={errors.password}
                      onChange={setCustomPassword}
                    />
                  )}
                </div>

                <Field label={`分配许可${selectedSkus.length ? ` (${selectedSkus.length})` : ''}`} error={errors.licenses}>
                  {(() => {
                    const coreList = skus.filter((s) => !isFreeOrViralSku(s) || selectedSkus.includes(s.sku_id))
                    const freeList = skus.filter((s) => isFreeOrViralSku(s) && !selectedSkus.includes(s.sku_id))
                    const visible = showFreeSkus || coreList.length === 0 ? skus : coreList
                    return (
                      <div className="space-y-1.5">
                        <div className="max-h-48 overflow-y-auto border border-slate-200 rounded-xl divide-y divide-slate-100 scrollbar-thin">
                          {visible.map((s) => (
                            <label key={s.sku_id} className="flex items-center justify-between px-3 py-2 text-xs hover:bg-slate-50 cursor-pointer gap-2">
                              <span className="flex items-center gap-2 min-w-0">
                                <Checkbox
                                  disabled={!selectedSkus.includes(s.sku_id) && s.available === 0}
                                  checked={selectedSkus.includes(s.sku_id)}
                                  onChange={(e) =>
                                    setSelectedSkus((prev) =>
                                      e.target.checked ? [...prev, s.sku_id] : prev.filter((id) => id !== s.sku_id),
                                    )
                                  }
                                />
                                <span className="truncate">{s.product_name}</span>
                              </span>
                              <Badge
                                tone={s.available > 0 ? 'success' : 'neutral'}
                                className="shrink-0 tabular-nums"
                                title={`已用 ${s.used.toLocaleString('zh-CN')} / 总计 ${s.total.toLocaleString('zh-CN')} · 剩 ${s.available.toLocaleString('zh-CN')}`}
                              >
                                {formatSeatRemaining(s.available, s.total)}
                              </Badge>
                            </label>
                          ))}
                        </div>
                        {freeList.length > 0 && coreList.length > 0 && (
                          <button
                            type="button"
                            onClick={() => setShowFreeSkus((v) => !v)}
                            className="text-xs text-blue-600 hover:underline cursor-pointer"
                          >
                            {showFreeSkus ? '收起免费/附带订阅' : `展开 ${freeList.length} 项免费/附带订阅`}
                          </button>
                        )}
                      </div>
                    )
                  })()}
                </Field>
              </div>
            )}

            {taskType === 'batch_create_csv' && (
              <div className="space-y-3.5 pt-2 border-t border-slate-100">
                <div className="flex flex-wrap items-center gap-2">
                  <Button
                    size="sm"
                    variant="secondary"
                    icon={<Download className="w-3.5 h-3.5" />}
                    onClick={() =>
                      downloadFile('/api/tasks/csv-template', 'batch_create_template.csv').catch((e) =>
                        showToast(e.message, 'error'),
                      )
                    }
                  >
                    下载模板
                  </Button>
                  <Button
                    size="sm"
                    variant="primary"
                    disabled={metaLoading || !domain}
                    icon={<Upload className="w-3.5 h-3.5" />}
                    onClick={() => csvInputRef.current?.click()}
                  >
                    上传并预览 CSV
                  </Button>
                  <input ref={csvInputRef} type="file" accept=".csv" className="hidden" onChange={handleCsvFile} />
                  <span className="text-xs text-slate-500">默认域名：{domain || '—'}</span>
                </div>
                {errors.csv && <p role="alert" className="text-xs text-rose-600">{errors.csv}</p>}

                {skus.length > 0 ? (
                  <Field label="默认许可（CSV 行内未指定时使用）" error={errors.licenses}>
                    {(() => {
                      const coreList = skus.filter((s) => !isFreeOrViralSku(s) || selectedSkus.includes(s.sku_id))
                      const freeList = skus.filter((s) => isFreeOrViralSku(s) && !selectedSkus.includes(s.sku_id))
                      const visible = showFreeSkus || coreList.length === 0 ? skus : coreList
                      return (
                        <div className="space-y-1.5">
                          <div className="max-h-44 overflow-y-auto border border-slate-200 rounded-xl divide-y divide-slate-100 scrollbar-thin">
                            {visible.map((s) => (
                              <label key={s.sku_id} className="flex items-center justify-between px-3 py-2 text-xs hover:bg-slate-50 cursor-pointer gap-2">
                                <span className="flex items-center gap-2 min-w-0">
                                  <Checkbox
                                    disabled={!selectedSkus.includes(s.sku_id) && s.available === 0}
                                    checked={selectedSkus.includes(s.sku_id)}
                                    onChange={(e) =>
                                      setSelectedSkus((prev) =>
                                        e.target.checked ? [...prev, s.sku_id] : prev.filter((id) => id !== s.sku_id),
                                      )
                                    }
                                  />
                                  <span className="truncate">{s.product_name}</span>
                                </span>
                                <Badge tone={s.available > 0 ? 'success' : 'neutral'}>
                                  {formatSeatRemaining(s.available, s.total)}
                                </Badge>
                              </label>
                            ))}
                          </div>
                          {freeList.length > 0 && coreList.length > 0 && (
                            <button
                              type="button"
                              onClick={() => setShowFreeSkus((v) => !v)}
                              className="text-xs text-blue-600 hover:underline cursor-pointer"
                            >
                              {showFreeSkus ? '收起免费/附带订阅' : `展开 ${freeList.length} 项免费/附带订阅`}
                            </button>
                          )}
                        </div>
                      )
                    })()}
                  </Field>
                ) : errors.licenses ? (
                  <p role="alert" className="text-xs text-rose-600">{errors.licenses}</p>
                ) : null}

                {csvPreview && (
                  <div className="space-y-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <Badge tone="neutral">总计 {csvPreview.total}</Badge>
                      <Badge tone="success">有效 {csvPreview.valid_count}</Badge>
                      {csvPreview.error_count > 0 && <Badge tone="danger">异常 {csvPreview.error_count}</Badge>}
                    </div>
                    <div className="max-h-48 overflow-auto border border-slate-200 rounded-xl scrollbar-thin">
                      <table className="tbl text-xs">
                        <thead>
                          <tr>
                            <th>行</th>
                            <th>UPN</th>
                            <th>显示名</th>
                            <th>密码</th>
                            <th>状态</th>
                          </tr>
                        </thead>
                        <tbody>
                          {csvPreview.rows.slice(0, 50).map((r) => (
                            <tr key={r.row_num} className={r.valid ? '' : 'bg-rose-50/60'}>
                              <td className="tabular-nums">{r.row_num}</td>
                              <td className="font-mono">{r.upn}</td>
                              <td>{r.display_name}</td>
                              <td>{r.auto_password ? '自动生成' : '已指定'}</td>
                              <td>
                                {r.valid ? (
                                  <span className="text-emerald-600">通过</span>
                                ) : (
                                  <span className="text-rose-600">{r.errors.join('；')}</span>
                                )}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </div>
                )}
              </div>
            )}

            {taskType === 'batch_delete' && (
              <div className="space-y-3 pt-2 border-t border-slate-100">
                <div className="flex flex-wrap gap-4">
                  <Radio
                    checked={!deleteAllNormal}
                    onChange={() => {
                      setDeleteAllNormal(false)
                      setTargetPreview(null)
                    }}
                    label="指定账号列表"
                  />
                  <Radio
                    checked={deleteAllNormal}
                    onChange={() => setDeleteAllNormal(true)}
                    label={
                      <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md border border-rose-200 bg-rose-50/70 text-rose-700 text-xs font-medium">
                        全部普通用户（排除管理员）
                      </span>
                    }
                  />
                </div>
                {!deleteAllNormal ? (
                  <Field label="账号列表（每行一个 UPN）" required error={errors.upns}>
                    <Textarea
                      rows={5}
                      invalid={Boolean(errors.upns)}
                      className="font-mono text-xs"
                      value={upnText}
                      onChange={(e) => setUpnText(e.target.value)}
                      placeholder={'user1@example.com\nuser2@example.com'}
                    />
                    {renderUpnFeedback()}
                  </Field>
                ) : (
                  <div className="p-3.5 bg-rose-50/60 border border-rose-200 rounded-xl space-y-2">
                    <Field label="白名单排除（每行一个 UPN，可选）" error={errors.upns}>
                      <Textarea
                        rows={3}
                        className="font-mono text-xs"
                        value={excludeText}
                        onChange={(e) => {
                          setExcludeText(e.target.value)
                          setTargetPreview(null)
                          setDeleteConfirmed(false)
                        }}
                        placeholder="keep@example.com"
                      />
                    </Field>
                  </div>
                )}
              </div>
            )}

            {taskType === 'batch_reset_password' && (
              <div className="space-y-3.5 pt-2 border-t border-slate-100">
                <Field label="账号列表（每行一个 UPN）" required error={errors.upns}>
                  <Textarea
                    rows={5}
                    invalid={Boolean(errors.upns)}
                    className="font-mono text-xs"
                    value={upnText}
                    onChange={(e) => setUpnText(e.target.value)}
                    placeholder="user1@example.com"
                  />
                  {renderUpnFeedback()}
                </Field>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5 items-start">
                  <Field label="密码策略">
                    <Select value={passwordRule} onChange={(e) => setPasswordRule(e.target.value as any)}>
                      <option value="random">每人随机强密码</option>
                      <option value="same">统一指定新密码</option>
                    </Select>
                  </Field>
                  {passwordRule === 'same' && (
                    <PasswordGeneratorInput
                      label="新密码"
                      required
                      value={customPassword}
                      error={errors.password}
                      onChange={setCustomPassword}
                    />
                  )}
                </div>
              </div>
            )}

            {taskType === 'batch_license' && (
              <div className="space-y-3.5 pt-2 border-t border-slate-100">
                <Field label="账号列表（每行一个 UPN）" required error={errors.upns}>
                  <Textarea
                    rows={4}
                    invalid={Boolean(errors.upns)}
                    className="font-mono text-xs"
                    value={upnText}
                    onChange={(e) => setUpnText(e.target.value)}
                    placeholder="user1@example.com"
                  />
                  {renderUpnFeedback()}
                </Field>
                {(() => {
                  const coreList = skus.filter(
                    (s) => !isFreeOrViralSku(s) || selectedSkus.includes(s.sku_id) || removeSkus.includes(s.sku_id),
                  )
                  const freeList = skus.filter(
                    (s) => isFreeOrViralSku(s) && !selectedSkus.includes(s.sku_id) && !removeSkus.includes(s.sku_id),
                  )
                  const visible = showFreeSkus || coreList.length === 0 ? skus : coreList
                  return (
                    <div className="space-y-2">
                      <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
                        <div className="space-y-1.5">
                          <div className="text-xs font-medium text-emerald-700">添加许可</div>
                          <div className="max-h-44 overflow-y-auto border border-slate-200 rounded-xl divide-y divide-slate-100 scrollbar-thin">
                            {visible.map((s) => (
                              <label key={s.sku_id} className="flex items-center justify-between px-3 py-2 text-xs hover:bg-slate-50 cursor-pointer gap-2">
                                <span className="flex items-center gap-2 min-w-0">
                                  <Checkbox
                                    checked={selectedSkus.includes(s.sku_id)}
                                    onChange={(e) =>
                                      setSelectedSkus((prev) =>
                                        e.target.checked ? [...prev, s.sku_id] : prev.filter((id) => id !== s.sku_id),
                                      )
                                    }
                                  />
                                  <span className="truncate">{s.product_name}</span>
                                </span>
                                <span
                                  className="text-slate-400 shrink-0 tabular-nums"
                                  title={`已用 ${s.used.toLocaleString('zh-CN')} / 总计 ${s.total.toLocaleString('zh-CN')} · 剩 ${s.available.toLocaleString('zh-CN')}`}
                                >
                                  {formatSeatRemaining(s.available, s.total)}
                                </span>
                              </label>
                            ))}
                          </div>
                        </div>
                        <div className="space-y-1.5">
                          <div className="text-xs font-medium text-rose-700">移除许可</div>
                          <div className="max-h-44 overflow-y-auto border border-slate-200 rounded-xl divide-y divide-slate-100 scrollbar-thin">
                            {visible.map((s) => (
                              <label key={s.sku_id} className="flex items-center justify-between px-3 py-2 text-xs hover:bg-slate-50 cursor-pointer gap-2">
                                <span className="flex items-center gap-2 min-w-0">
                                  <Checkbox
                                    checked={removeSkus.includes(s.sku_id)}
                                    onChange={(e) =>
                                      setRemoveSkus((prev) =>
                                        e.target.checked ? [...prev, s.sku_id] : prev.filter((id) => id !== s.sku_id),
                                      )
                                    }
                                  />
                                  <span className="truncate">{s.product_name}</span>
                                </span>
                                <span
                                  className="text-slate-400 shrink-0 tabular-nums"
                                  title={`已用 ${s.used.toLocaleString('zh-CN')} / 总计 ${s.total.toLocaleString('zh-CN')} · 剩 ${s.available.toLocaleString('zh-CN')}`}
                                >
                                  {formatSeatRemaining(s.available, s.total)}
                                </span>
                              </label>
                            ))}
                          </div>
                        </div>
                      </div>
                      {freeList.length > 0 && coreList.length > 0 && (
                        <button
                          type="button"
                          onClick={() => setShowFreeSkus((v) => !v)}
                          className="text-xs text-blue-600 hover:underline cursor-pointer"
                        >
                          {showFreeSkus ? '收起免费/附带订阅' : `展开 ${freeList.length} 项免费/附带订阅`}
                        </button>
                      )}
                    </div>
                  )
                })()}
                {errors.licenses && <p role="alert" className="text-xs text-rose-600">{errors.licenses}</p>}
              </div>
            )}

            {taskType === 'batch_status' && (
              <div className="space-y-3.5 pt-2 border-t border-slate-100">
                <Field label="账号列表（每行一个 UPN）" required error={errors.upns}>
                  <Textarea
                    rows={5}
                    invalid={Boolean(errors.upns)}
                    className="font-mono text-xs"
                    value={upnText}
                    onChange={(e) => setUpnText(e.target.value)}
                    placeholder="user1@example.com"
                  />
                  {renderUpnFeedback()}
                </Field>
                {errors.status && <p role="alert" className="text-rose-700 text-sm">{errors.status}</p>}
                <div className="flex flex-wrap items-center gap-5">
                  <Radio name="account-state"
                    checked={accountEnabledTarget === true}
                    onChange={() => { setAccountEnabledTarget(true); setErrors(old => ({ ...old, status: "" })) }}
                    label="批量启用账号"
                  />
                  <Radio name="account-state"
                    checked={accountEnabledTarget === false}
                    onChange={() => { setAccountEnabledTarget(false); setErrors(old => ({ ...old, status: "" })) }}
                    label="批量禁用账号"
                  />
                  {accountEnabledTarget === false && (
                    <Checkbox
                      checked={revokeSessions}
                      onChange={(e) => setRevokeSessions(e.target.checked)}
                      label="同时撤销登录会话"
                    />
                  )}
                </div>
              </div>
            )}

            <CollapsibleSection
              title="高级设置"
              summary={`并发 ${concurrency} · ${usageLocation ? `地区 ${usageLocation}` : '自动地区'}${
                isCreate || taskType === 'batch_reset_password'
                  ? forceChangePw
                    ? ' · 首次改密'
                    : ' · 不强制改密'
                  : ''
              }`}
            >
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <Field label="并发数 (1-20)">
                  <Input
                    type="number"
                    min={1}
                    max={20}
                    value={concurrency}
                    onChange={(e) => { concurrencyEdited.current = true; setConcurrency(Number(e.target.value)) }}
                  />
                </Field>
                {(isCreate || taskType === 'batch_license') && (
                  <Field label="地区代码（可选）">
                    <UsageLocationSelect
                      value={usageLocation}
                      onChange={setUsageLocation}
                      emptyLabel="自动（读取组织地区）"
                    />
                  </Field>
                )}
              </div>
              {(isCreate || taskType === 'batch_reset_password') && (
                <Checkbox
                  checked={forceChangePw}
                  onChange={(e) => setForceChangePw(e.target.checked)}
                  label="首次登录须修改密码"
                />
              )}
            </CollapsibleSection>
          </fieldset>
        )}

        {/* Step 3: Review */}
        {step === 3 && (
          <div className="space-y-4">
            {unknown && <Notice tone="warning">{unknown}</Notice>}
            {policyError && (isCreate || taskType === 'batch_reset_password') && <Notice tone="warning">默认密码策略未读取，请核对下方选项。</Notice>}
            <div className="rounded-xl bg-blue-50 p-3 text-blue-900 text-sm break-all">
              <strong>{orgName} · {count} 人</strong>
              <div className="text-xs mt-1">{[targetOrg?.cloud_env_label, domain || targetOrg?.default_domain || targetOrg?.tenant_id].filter(Boolean).join(' · ')}</div>
              <div>{taskType === 'batch_status' ? (accountEnabledTarget ? '允许登录' : revokeSessions ? '禁止登录，并撤销现有会话' : '禁止登录，保留现有会话') : typeInfo.label}</div>
              {!isCreate && parsedUpns.duplicates > 0 && <div>已忽略重复账号 {parsedUpns.duplicates} 行</div>}
              {taskType === 'batch_delete' && <div>已排除管理员{deleteAllNormal && excludeText.trim() ? '和白名单 ' + parseUpnLines(excludeText).valid.length + ' 人' : ''}</div>}
            </div>
            <div className="bg-slate-50 border border-slate-200 rounded-xl divide-y divide-slate-200 text-sm">
              {[
                { k: '任务名', v: taskName.trim() || autoName },
                ...((isCreate || (taskType === 'batch_license' && selectedSkus.length)) ? [{
                  k: '使用地区', v: (taskType === 'batch_create_csv' ? '以 CSV 为准，缺省用' : '') +
                    (usageLocation || '组织地区') + (taskType === 'batch_license' ? '（仅补齐空值）' : ''),
                }] : []),
                ...(selectedSkus.length
                  ? [
                      {
                        k: '添加许可',
                        v: skus
                          .filter((s) => selectedSkus.includes(s.sku_id))
                          .map((s) => s.product_name)
                          .join('、'),
                      },
                    ]
                  : []),
                ...(removeSkus.length
                  ? [
                      {
                        k: '移除许可',
                        v: skus
                          .filter((s) => removeSkus.includes(s.sku_id))
                          .map((s) => s.product_name)
                          .join('、'),
                      },
                    ]
                  : []),
                ...(isCreate || taskType === 'batch_reset_password'
                  ? [
                      {
                        k: '密码策略',
                        v: `${
                          taskType === 'batch_create_csv'
                            ? '按 CSV'
                            : passwordRule === 'same'
                              ? '统一密码'
                              : '每人随机'
                        } · ${forceChangePw ? '首次改密' : '不强制改密'}`,
                      },
                    ]
                  : []),
              ].map((row) => (
                <div key={row.k} className="px-4 py-2.5 flex items-start justify-between gap-4">
                  <span className="text-slate-500 shrink-0">{row.k}</span>
                  <span className="text-slate-900 font-medium text-right break-all">{row.v}</span>
                </div>
              ))}
            </div>

            {taskType === 'batch_create_csv' && !!csvPreview?.error_count && (
              <Notice tone="warning">将跳过异常 {csvPreview.error_count} 行，仅处理有效账号。</Notice>
            )}

            {taskType === 'batch_delete' && (
              <Notice tone="danger">
                以下账号将移入回收站。预览名单有效 10 分钟，执行前会再次核验。
              </Notice>
            )}

            {targetList.length > 0 && (
              <div className="space-y-1.5">
                <div className="text-xs font-medium text-slate-500">
                  {taskType === 'batch_create_rule' ? '登录名样例' : `目标名单 (${targetList.length})`}
                </div>
                <div tabIndex={0} role="region" aria-label="预览名单" className="max-h-44 overflow-y-auto border border-slate-200 rounded-xl p-2.5 bg-white font-mono text-xs text-slate-700 space-y-0.5 scrollbar-thin">
                  {shownTargets.map((n, i) => (
                    <div key={i} className="break-all">
                      {n}
                    </div>
                  ))}
                </div>
                {targetList.length > 20 && (
                  <button
                    type="button"
                    onClick={() => setShowAllTargets((v) => !v)}
                    className="text-xs text-blue-600 hover:underline cursor-pointer"
                  >
                    {showAllTargets ? '收起' : `展开全部 (${targetList.length})`}
                  </button>
                )}
              </div>
            )}

            {taskType === 'batch_delete' && deleteAllNormal && (
              <Field label={`输入组织名 ${orgName}，确认删除全部普通用户`} required>
                <Input autoComplete="off" value={confirmOrg} onChange={e => setConfirmOrg(e.target.value)} />
              </Field>
            )}
            {taskType === 'batch_delete' && (
              <Checkbox
                checked={deleteConfirmed}
                onChange={(e) => setDeleteConfirmed(e.target.checked)}
                label={`已核对组织及 ${count} 个待删除账号`}
              />
            )}
          </div>
        )}
      </form>
    </Modal>
  )
}
