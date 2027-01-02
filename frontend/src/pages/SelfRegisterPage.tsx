import React, { useEffect, useMemo, useState } from 'react'
import { useNavigate, useSearchParams } from 'react-router-dom'
import { Check, Copy, CopyPlus, Download, ExternalLink, History, KeyRound, Link2, Plus, Power,
  RefreshCw, Trash2 } from 'lucide-react'
import { useOrg } from '../context/OrgContext'
import { OrgTargetPicker } from '../components/OrgTargetPicker'
import { CampaignModal } from './CampaignEditor'
import { RegistrationRecords } from './RegistrationRecords'
import { Pager } from '../components/OrganizationList'
import '../styles/registration.css'
import { api, downloadFile } from '../api/client'
import type {
  PaginatedResponse,
  RegistrationCampaign,
  RegistrationCode,
  RegistrationRecord,
} from '../api/types'
import { useToast } from '../components/Toast'
import { useDebouncedValue } from '../lib/hooks'
import { invalidate, useQuery } from '../lib/query'
import {
  Badge,
  Button,
  Card,
  Checkbox,
  ConfirmDialog,
  EmptyState,
  Field,
  IconButton,
  InlineProgress,
  Input,
  Menu,
  Modal,
  Notice,
  PageHeader,
  Select,
  TableSkeleton,
  Tabs,
  Textarea,
} from '../ui'
import { copyToClipboard, formatDateTime, localInputToIso } from '../utils/format'

type TabKey = 'campaigns' | 'codes' | 'records'

function normalizeTab(raw: string | null): TabKey {
  if (raw === 'codes' || raw === 'records') return raw
  return 'campaigns'
}

function campaignStatusTone(status: string): 'success' | 'warning' | 'danger' | 'neutral' {
  if (status === 'active') return 'success'
  if (status === 'not_started') return 'warning'
  if (status === 'exhausted' || status === 'expired' || status === 'org_missing' || status === 'verification_missing') return 'danger'
  return 'neutral'
}

function codeStatusTone(status: string): 'success' | 'primary' | 'warning' | 'danger' | 'neutral' {
  if (status === 'unused') return 'success'
  if (status === 'active') return 'primary'
  if (status === 'revoked' || status === 'expired') return 'danger'
  return 'neutral'
}

function publicUrlFor(slug: string): string {
  if (typeof window === 'undefined') return `/r/${slug}`
  return `${window.location.origin}/r/${slug}`
}

type CodeChange = {
  key: string; action: 'delete' | 'revoke' | 'restore'; rows: RegistrationCode[]; campaign: RegistrationCampaign
}
const codeAction = { delete: '永久删除', revoke: '作废', restore: '恢复' }

export function SelfRegisterPage() {
  const [searchParams, setSearchParams] = useSearchParams()
  const { showToast } = useToast()

  const tab = normalizeTab(searchParams.get('tab'))
  const selectedCampaignParam = searchParams.get('campaign') || ''

  const {
    data: campaigns = [],
    error: campaignsError,
    loading: campaignsLoading,
    fetching: campaignsFetching,
    refetch: refetchCampaigns,
  } = useQuery<RegistrationCampaign[]>('sr:campaigns', (sig) => api.selfRegister.listCampaigns(sig), {
    staleTime: 15_000,
  })

  const activeCampaignId = selectedCampaignParam || campaigns[0]?.id || ''
  const activeCampaign = useMemo(
    () => campaigns.find((c) => c.id === activeCampaignId) || null,
    [campaigns, activeCampaignId],
  )

  // Modals state
  const { orgs, loading: orgsLoading } = useOrg()
  const navigate = useNavigate()
  const [choosing, setChoosing] = useState(false)
  const [orgId, setOrgId] = useState('')
  const [toggleTarget, setToggleTarget] = useState<RegistrationCampaign | null>(null)
  const [campaignModalOpen, setCampaignModalOpen] = useState(false)
  const [editingCampaign, setEditingCampaign] = useState<RegistrationCampaign | null>(null)
  const [deleteTarget, setDeleteTarget] = useState<RegistrationCampaign | null>(null)
  const [writingCampaign, setWritingCampaign] = useState('')
  const [deletingCampaign, setDeletingCampaign] = useState(false)

  // Codes tab state
  const [codeStatus, setCodeStatus] = useState('')
  const [codeType, setCodeType] = useState('')
  const [codeSearchInput, setCodeSearchInput] = useState('')
  const codeSearch = useDebouncedValue(codeSearchInput.trim(), 250)
  const [codePage, setCodePage] = useState(1)
  const [selectedCodeIds, setSelectedCodeIds] = useState<number[]>([])

  const [sharedModalOpen, setSharedModalOpen] = useState(false)
  const [sharedForm, setSharedForm] = useState({ code: '', max_uses: '', expires_at: '', batch_note: '' })
  const [savingShared, setSavingShared] = useState(false)

  const [batchModalOpen, setBatchModalOpen] = useState(false)
  const [batchForm, setBatchForm] = useState({
    count: '20',
    prefix: '',
    code_length: '10',
    max_uses: '1',
    expires_at: '',
    batch_note: '',
  })
  const [generatingBatch, setGeneratingBatch] = useState(false)
  const [generatedCodes, setGeneratedCodes] = useState<string[] | null>(null)

  const [change, setChange] = useState<CodeChange | null>(null)
  const [changing, setChanging] = useState(false)
  const [issuance, setIssuance] = useState('')
  const [quotaTarget, setQuotaTarget] = useState<RegistrationCode | null>(null)
  const [quotaMode, setQuotaMode] = useState<'add' | 'set'>('add')
  const [quotaValue, setQuotaValue] = useState('5')
  const [quotaExpires, setQuotaExpires] = useState('')
  const [quotaNote, setQuotaNote] = useState('')
  const [savingQuota, setSavingQuota] = useState(false)
  const [quotaError, setQuotaError] = useState('')
  const codeWaiting = codeSearch !== codeSearchInput.trim()
  const codesKey =
    tab === 'codes' && activeCampaign && !codeWaiting
      ? `sr:codes:${activeCampaignId}:${codeStatus}:${codeType}:${codeSearch}:${codePage}`
      : null
  const {
    data: codesData,
    error: codesError,
    loading: codesLoading,
    fetching: codesFetching,
    refetch: refetchCodes,
  } = useQuery<PaginatedResponse<RegistrationCode>>(
    codesKey,
    (sig) =>
      api.selfRegister.listCodes(
        activeCampaignId,
        {
          status: codeStatus || undefined,
          code_type: codeType || undefined,
          search: codeSearch || undefined,
          page: codePage,
          page_size: 50,
        },
        sig,
      ),
    { staleTime: 10_000 },
  )

  useEffect(() => {
    if (codesData && codePage > Math.max(1, codesData.total_pages)) {
      setCodePage(Math.max(1, codesData.total_pages))
    }
  }, [codesData, codePage])

  // Records tab state
  const recCampaignId = tab === 'records' ? selectedCampaignParam : ''
  const recStatus = tab === 'records' ? searchParams.get('status') || '' : ''
  const filterRecords = (campaign = recCampaignId, status = recStatus) => {
    setRecPage(1)
    setSearchParams({ tab: 'records', ...(campaign && { campaign }), ...(status && { status }) }, { replace: true })
  }
  const [recSearchInput, setRecSearchInput] = useState('')
  const recSearch = useDebouncedValue(recSearchInput.trim(), 250)
  const [recPage, setRecPage] = useState(1)

  const recWaiting = recSearchInput.trim() !== recSearch
  const recKey =
    tab === 'records' && !recWaiting ? `sr:records:${recCampaignId}:${recStatus}:${recSearch}:${recPage}` : null
  const {
    data: recData,
    error: recError,
    loading: recLoading,
    fetching: recFetching,
    refetch: refetchRecords,
  } = useQuery<PaginatedResponse<RegistrationRecord>>(
    recKey,
    (sig) =>
      api.selfRegister.listRecords(
        {
          campaign_id: recCampaignId || undefined,
          status: recStatus || undefined,
          search: recSearch || undefined,
          page: recPage,
          page_size: 50,
        },
        sig,
      ),
    { staleTime: 10_000 },
  )

  useEffect(() => {
    if (recData && recPage > Math.max(1, recData.total_pages)) {
      setRecPage(Math.max(1, recData.total_pages))
    }
  }, [recData, recPage])

  useEffect(() => {
    if (tab !== 'codes' || issuance !== activeCampaignId) {
      setSharedModalOpen(false)
      setBatchModalOpen(false)
      setGeneratedCodes(null)
    }
  }, [activeCampaignId, issuance, tab])
  useEffect(() => {
    setSelectedCodeIds([])
    setChange(null)
    setQuotaTarget(null)
  }, [codesKey, codesData])

  const switchTab = (next: TabKey, campaign?: string, status?: string) => {
    const cid = campaign || (next === 'codes' ? activeCampaignId : '')
    setSearchParams({ tab: next, ...(cid && { campaign: cid }), ...(status && { status }) })
    setSelectedCodeIds([])
    setCodePage(1)
    setRecPage(1)
    setRecSearchInput('')
    if (cid !== activeCampaignId || next !== 'codes') {
      setCodeSearchInput('')
      setCodeStatus('')
      setCodeType('')
    }
  }

  const refreshAll = () => {
    invalidate('dashboard:')
    invalidate('sr:')
    refetchCampaigns()
    if (tab === 'codes' && activeCampaignId) refetchCodes()
    if (tab === 'records') refetchRecords()
  }

  const handleCopyUrl = async (slug: string) => {
    const ok = await copyToClipboard(publicUrlFor(slug))
    showToast(ok ? '已复制公开注册链接' : '复制失败，请手动复制', ok ? 'success' : 'error')
  }

  const newCampaign = (id: string) => {
    setOrgId(id)
    setChoosing(false)
    setEditingCampaign(null)
    setCampaignModalOpen(true)
  }

  const handleToggleEnabled = async (c: RegistrationCampaign) => {
    if (writingCampaign) return
    setWritingCampaign(c.id)
    try {
      await api.selfRegister.updateCampaign(c.id, { enabled: !c.enabled, expected_updated_at: c.updated_at })
      setToggleTarget(null)
      showToast(c.enabled ? '已停用入口' : '已启用入口', 'success')
      refreshAll()
    } catch (err: any) {
      showToast(err?.message || '操作失败', 'error')
      if (err?.status === 409) {
        setToggleTarget(null)
        refreshAll()
      }
    } finally { setWritingCampaign('') }
  }

  const handleCloneCampaign = async (c: RegistrationCampaign) => {
    if (writingCampaign) return
    setWritingCampaign(c.id)
    try {
      await api.selfRegister.cloneCampaign(c.id)
      showToast('已克隆入口（默认处于停用状态）', 'success')
      refreshAll()
    } catch (err: any) {
      showToast(err?.message || '克隆失败', 'error')
    } finally { setWritingCampaign('') }
  }

  const handleDeleteCampaign = async () => {
    if (!deleteTarget) return
    const deletedId = deleteTarget.id
    setDeletingCampaign(true)
    try {
      await api.selfRegister.deleteCampaign(deletedId)
      showToast('入口已删除（历史记录已保留快照）', 'success')
      setDeleteTarget(null)
      refreshAll()
    } catch (err: any) {
      showToast(err?.message || '删除失败', 'error')
    } finally {
      setDeletingCampaign(false)
    }
  }

  const handleCreateSharedCode = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!activeCampaign || issuance !== activeCampaignId || savingShared) return
    const cleanCode = sharedForm.code.trim()
    if (cleanCode.length < 3) {
      showToast('通用口令长度至少为 3 位', 'error')
      return
    }
    const maxUsesRaw = sharedForm.max_uses.trim()
    let maxUses: number | null = null
    if (maxUsesRaw) {
      const parsed = Number(maxUsesRaw)
      if (!Number.isInteger(parsed) || parsed < 1) {
        showToast('可用总次数上限需为大于 0 的整数', 'error')
        return
      }
      maxUses = parsed
    }
    setSavingShared(true)
    try {
      await api.selfRegister.createSharedCode(activeCampaignId, {
        code: cleanCode,
        max_uses: maxUses,
        expires_at: localInputToIso(sharedForm.expires_at),
        batch_note: sharedForm.batch_note.trim(),
      })
      showToast('通用口令已创建', 'success')
      setSharedModalOpen(false)
      setSharedForm({ code: '', max_uses: '', expires_at: '', batch_note: '' })
      refreshAll()
    } catch (err: any) {
      showToast(err?.message || '创建失败', 'error')
    } finally {
      setSavingShared(false)
    }
  }

  const handleBatchGenerate = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!activeCampaign || issuance !== activeCampaignId || generatingBatch) return
    const count = Number(batchForm.count.trim())
    const codeLen = Number(batchForm.code_length.trim())
    const maxUses = Number(batchForm.max_uses.trim())
    if (!Number.isInteger(count) || count < 1 || count > 500) {
      showToast('生成数量需为 1–500 的整数', 'error')
      return
    }
    if (!Number.isInteger(codeLen) || codeLen < 6 || codeLen > 24) {
      showToast('随机部分长度需为 6–24 的整数', 'error')
      return
    }
    if (!Number.isInteger(maxUses) || maxUses < 1) {
      showToast('单码可用次数需为大于 0 的整数', 'error')
      return
    }
    setGeneratingBatch(true)
    try {
      const res = await api.selfRegister.batchGenerateCodes(activeCampaignId, {
        count,
        prefix: batchForm.prefix.trim(),
        code_length: codeLen,
        max_uses: maxUses,
        expires_at: localInputToIso(batchForm.expires_at),
        batch_note: batchForm.batch_note.trim(),
      })
      setGeneratedCodes(res.codes)
      showToast(`已生成 ${res.created} 个独立邀请码`, 'success')
      refreshAll()
    } catch (err: any) {
      showToast(err?.message || '批量生成失败', 'error')
    } finally {
      setGeneratingBatch(false)
    }
  }

  const codeItems = codesData?.items || []
  const codesLocked = !codesKey || codesFetching || campaignsFetching || !!codesError || !!campaignsError || changing
  const openQuotaModal = (code: RegistrationCode) => {
    setQuotaTarget(code)
    setQuotaMode(code.max_uses == null ? 'set' : 'add')
    setQuotaValue(code.max_uses == null ? String(Math.max(code.used_count + 5, 10)) : '5')
    if (code.expires_at) {
      const dt = new Date(code.expires_at)
      const pad = (n: number) => String(n).padStart(2, '0')
      setQuotaExpires(
        Number.isNaN(dt.getTime())
          ? ''
          : `${dt.getFullYear()}-${pad(dt.getMonth() + 1)}-${pad(dt.getDate())}T${pad(dt.getHours())}:${pad(dt.getMinutes())}`,
      )
    } else {
      setQuotaExpires('')
    }
    setQuotaNote(code.batch_note || '')
    setQuotaError('')
  }
  const campaignRemaining = activeCampaign && activeCampaign.max_registrations != null
    ? Math.max(0, activeCampaign.max_registrations - activeCampaign.used_count)
    : null
  const quotaMaxAllowed = quotaTarget && campaignRemaining != null
    ? quotaTarget.used_count + campaignRemaining
    : null
  const parsedQuotaNum = Number(quotaValue.trim())
  const computedNewMax = (() => {
    if (!quotaTarget || !quotaValue.trim()) return null
    if (!Number.isInteger(parsedQuotaNum) || parsedQuotaNum < 1) return null
    if (quotaMode === 'add') {
      if (quotaTarget.max_uses == null) return null
      return quotaTarget.max_uses + parsedQuotaNum
    }
    return parsedQuotaNum
  })()
  const quotaExceedsCampaign =
    quotaTarget != null &&
    computedNewMax != null &&
    quotaMaxAllowed != null &&
    computedNewMax > quotaMaxAllowed
  const duplicateSharedCode = useMemo(() => {
    const clean = sharedForm.code.trim().toLowerCase()
    if (!clean || !sharedModalOpen) return null
    return codeItems.find((item) => item.code.toLowerCase() === clean) || null
  }, [codeItems, sharedForm.code, sharedModalOpen])

  const handleSaveQuota = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!quotaTarget || !activeCampaign || savingQuota) return
    setQuotaError('')
    const raw = quotaValue.trim()
    const payload: {
      add_uses?: number
      max_uses?: number | null
      clear_max_uses?: boolean
      expires_at?: string | null
      clear_expires_at?: boolean
      batch_note?: string
      version?: string
    } = {
      batch_note: quotaNote.trim(),
      version: quotaTarget.version,
    }
    if (quotaExpires.trim()) {
      payload.expires_at = localInputToIso(quotaExpires)
    } else if (quotaTarget.expires_at) {
      payload.clear_expires_at = true
    }

    if (quotaMode === 'add') {
      if (!Number.isInteger(parsedQuotaNum) || parsedQuotaNum < 1) {
        setQuotaError('新增额度需为大于 0 的整数')
        return
      }
      payload.add_uses = parsedQuotaNum
    } else {
      if (!raw) {
        payload.clear_max_uses = true
      } else if (!Number.isInteger(parsedQuotaNum) || parsedQuotaNum < 1) {
        setQuotaError('可用次数上限需为大于 0 的整数（留空表示不限）')
        return
      } else {
        payload.max_uses = parsedQuotaNum
      }
    }

    setSavingQuota(true)
    try {
      const updated = await api.selfRegister.updateCode(activeCampaign.id, quotaTarget.id, payload)
      showToast(`已更新「${updated.code}」额度上限为 ${updated.max_uses ?? '不限'}`, 'success')
      setQuotaTarget(null)
      refreshAll()
    } catch (err: any) {
      setQuotaError(err?.message || '更新失败，请重试')
    } finally {
      setSavingQuota(false)
    }
  }
  const selected = codeItems.filter(row => selectedCodeIds.includes(row.id))
  const requestChange = (rows: RegistrationCode[], action: CodeChange['action']) => {
    if (codesLocked || !activeCampaign || !codesKey) return
    const affected = rows.filter(row => action === 'delete' || row.is_revoked === (action === 'restore'))
    if (affected.length) setChange({ rows: affected, campaign: activeCampaign, action, key: codesKey })
  }
  const validChange = change && change.key === codesKey && change.campaign === activeCampaign &&
    change.rows.every(row => row.version && codeItems.includes(row))
  const commitChange = async () => {
    if (!change || codesLocked || !validChange) return
    const { rows, action, campaign } = change
    const ids = rows.map(row => row.id)
    const versions = Object.fromEntries(rows.map(row => [row.id, row.version]))
    setChanging(true)
    try {
      const count = action === 'delete'
        ? (await api.selfRegister.deleteCodes(campaign.id, ids, versions)).deleted
        : (await api.selfRegister.revokeCodes(campaign.id, ids, versions, action === 'revoke')).updated
      showToast(count ? `已${codeAction[action]} ${count} 个注册码` :
        '名单已变化，本次未处理。请刷新后重新选择。', count === rows.length ? 'success' : 'warning')
    } catch (err) {
      showToast((err as Error).message || '操作未完成，请刷新核实', 'error')
    } finally {
      setChange(null)
      setChanging(false)
      setSelectedCodeIds([])
      refreshAll()
    }
  }
  const codeActions = (rows: RegistrationCode[]) => {
    const canRevoke = rows.some(r => !r.is_revoked)
    const canRestore = rows.some(r => r.is_revoked)
    return <>
      <Button variant="ghost" size="sm" disabled={codesLocked}
        onClick={() => requestChange(rows, canRevoke ? 'revoke' : 'restore')}>
        {canRevoke ? '作废' : '恢复'}
      </Button>
      <Menu label="更多" size="sm" disabled={codesLocked} items={[
        ...(canRevoke && canRestore ? [{ label: '恢复已作废的码', onClick: () => requestChange(rows, 'restore') }] : []),
        { label: '永久删除', danger: true, icon: <Trash2 size={15} />, onClick: () => requestChange(rows, 'delete') },
      ]} />
    </>
  }

  const handleExportCodes = async (fmt: 'csv' | 'txt') => {
    if (!activeCampaignId) return
    const qs = new URLSearchParams({ format: fmt })
    if (codeStatus) qs.set('status', codeStatus)
    if (codeType) qs.set('code_type', codeType)
    if (codeSearch) qs.set('search', codeSearch)
    try {
      await downloadFile(
        `/api/self-register/campaigns/${activeCampaignId}/codes/export?${qs.toString()}`,
        `codes.${fmt}`,
      )
    } catch (err: any) {
      showToast(err?.message || '导出失败', 'error')
    }
  }

  const handleExportRecords = async () => {
    const qs = new URLSearchParams()
    if (recCampaignId) qs.set('campaign_id', recCampaignId)
    if (recStatus) qs.set('status', recStatus)
    if (recSearch) qs.set('search', recSearch)
    try {
      await downloadFile(`/api/self-register/records/export?${qs.toString()}`, 'self-register-records.csv')
    } catch (err: any) {
      showToast(err?.message || '导出失败', 'error')
    }
  }

  const recordsLocked = recFetching || !!recError || recWaiting
  const allPageCodesSelected = codeItems.length > 0 && selected.length === codeItems.length

  return (
    <div className="space-y-4 sr-page">
      <PageHeader
        title="自助注册"
        meta={campaigns.length > 0 ? `${campaigns.length} 个入口` : undefined}
        actions={
          <>
            <Button variant="secondary" size="sm" onClick={refreshAll}>
              <RefreshCw className="w-3.5 h-3.5" />
              刷新
            </Button>
            {!!orgs.length && <Button
              variant="primary"
              size="sm"
              onClick={() => orgs.length === 1 ? newCampaign(orgs[0].id) : setChoosing(true)}
            >
              <Plus className="w-3.5 h-3.5" />
              新建注册入口
            </Button>}
          </>
        }
      />

      <Tabs<TabKey>
        value={tab}
        onChange={(k) => switchTab(k)}
        items={[
          { key: 'campaigns', label: '注册入口', count: campaigns.length, icon: <Link2 className="w-4 h-4" /> },
          { key: 'codes', label: '注册码', icon: <KeyRound className="w-4 h-4" /> },
          { key: 'records', label: '注册记录', icon: <History className="w-4 h-4" /> },
        ]}
      />

      {campaignsError && <Notice tone="danger">{campaignsError}</Notice>}
      {campaignsLoading && <Card padding={false}><TableSkeleton /></Card>}
      {tab === 'campaigns' && !campaignsLoading && (
        <Card padding={false} className="sr-list relative divide-y divide-slate-100">
          <InlineProgress active={campaignsFetching} />
          {!orgsLoading && !orgs.length && <EmptyState title="接入第一个组织"
            description="接入后即可选择注册域名和许可。" actions={<>
              <Button variant="primary" onClick={() => navigate('/orgs?add=1')}>手动接入</Button>
              <Button onClick={() => navigate('/orgs?import=1')}>导入配置</Button>
            </>} />}
          {!!orgs.length && !campaigns.length && !campaignsError && <EmptyState title="还没有注册入口"
            description="先新建入口，再为它生成注册码。" />}
          {campaigns.map(c => (
            <div key={c.id} className="sr-campaign hover:bg-slate-50">
              <div>
                <div className="flex flex-wrap gap-2 items-center">
                  <span className="text-sm font-semibold text-slate-900">{c.name}</span>
                  <Badge tone={campaignStatusTone(c.status_code)}>{c.status_label}</Badge>
                </div>
                <p className="text-slate-500 mt-1">{c.org_exists ? c.org_name : '组织已移除'} · {c.default_domain}</p>
                {c.status_code === 'verification_missing' && <p className="text-amber-800">{c.status_reason}</p>}
                <a href={publicUrlFor(c.slug)} target="_blank" rel="noopener noreferrer" className="inline-flex items-center gap-1 text-blue-700 mt-1">
                  /r/{c.slug}<ExternalLink size={12} />
                </a>
              </div>
              <div className="leading-6">
                <p>已用名额　{c.used_count} / {c.max_registrations || '不限'}</p>
                <p className="text-slate-500">有效码　{c.active_codes} / {c.total_codes}</p>
                {c.expires_at && <p className="text-slate-500">{formatDateTime(c.expires_at)} 到期</p>}
              </div>
              <div className="flex flex-wrap gap-1 items-center">
                {!!c.pending_count && <Button size="sm" onClick={() => switchTab('records', c.id, 'review')}>
                  待核实 {c.pending_count}</Button>}
                <Button size="sm" variant="ghost" className="text-blue-700" onClick={() => switchTab('codes', c.id)}>注册码</Button>
                <Button size="sm" variant="ghost" disabled={!orgs.length || !!writingCampaign || campaignsFetching}
                  onClick={() => { setEditingCampaign(c); setCampaignModalOpen(true) }}>编辑</Button>
                <IconButton label={`复制 ${c.name} 注册链接`} onClick={() => handleCopyUrl(c.slug)}><Copy size={15} /></IconButton>
                <Menu size="sm" label="更多" disabled={!!writingCampaign || campaignsFetching || !!campaignsError} items={[
                  { label: '注册记录', icon: <History size={15} />, onClick: () => switchTab('records', c.id) },
                  { label: c.enabled ? '停用入口' : '启用入口', icon: <Power size={15} />, disabled: !c.enabled && !c.org_exists, onClick: () => setToggleTarget(c) },
                  { label: '复制为停用入口', icon: <CopyPlus size={15} />, onClick: () => handleCloneCampaign(c) },
                  { label: '删除入口', icon: <Trash2 size={15} />, danger: true, onClick: () => setDeleteTarget(c) },
                ]} />
              </div>
            </div>
          ))}
        </Card>
      )}

      {tab === 'codes' && !campaignsLoading && (
        <Card padding={false} className="relative sr-list">
          <InlineProgress active={codesFetching} />
          {!campaigns.length ? <EmptyState title="请先创建注册入口" /> : <>
            {activeCampaign && (
              <div className="flex flex-wrap items-center justify-between gap-2 px-4 py-2.5 bg-slate-50/70 border-b border-slate-100 text-xs">
                <div className="flex flex-wrap items-center gap-2 min-w-0">
                  <Badge tone={campaignStatusTone(activeCampaign.status_code)}>{activeCampaign.status_label}</Badge>
                  <span className="text-slate-600 tabular-nums">
                    入口总额度：<strong className="text-slate-900">{activeCampaign.used_count}</strong> / {activeCampaign.max_registrations ?? '不限'}
                    {campaignRemaining != null && (
                      <span className="ml-1.5 text-slate-500">（剩余可分配 {campaignRemaining}）</span>
                    )}
                  </span>
                </div>
                <div className="flex items-center gap-1.5 shrink-0">
                  <Button size="xs" variant="ghost" icon={<Copy size={13} />} onClick={() => void handleCopyUrl(activeCampaign.slug)}>
                    复制链接
                  </Button>
                  <Button
                    size="xs"
                    variant="secondary"
                    disabled={!orgs.length || !!writingCampaign}
                    onClick={() => { setEditingCampaign(activeCampaign); setCampaignModalOpen(true) }}
                  >
                    编辑入口
                  </Button>
                </div>
              </div>
            )}
            <div className="sr-filters border-b border-slate-100">
              <Select aria-label="注册码所属入口" value={activeCampaignId} onChange={e => switchTab('codes', e.target.value)}>
                {!activeCampaign && <option value={activeCampaignId}>原入口已移除，请重新选择</option>}
                {campaigns.map(c => <option key={c.id} value={c.id}>{c.name}（/r/{c.slug}）</option>)}
              </Select>
              <Input aria-label="搜索注册码或备注" value={codeSearchInput} placeholder="搜索注册码或备注"
                onChange={e => { setCodePage(1); setSelectedCodeIds([]); setCodeSearchInput(e.target.value) }} />
              <Select aria-label="注册码类型" value={codeType}
                onChange={e => { setCodePage(1); setSelectedCodeIds([]); setCodeType(e.target.value) }}>
                <option value="">全部类型</option>
                <option value="unique">独立邀请码</option>
                <option value="shared">通用口令</option>
              </Select>
              <Select aria-label="注册码状态" value={codeStatus}
                onChange={e => { setCodePage(1); setSelectedCodeIds([]); setCodeStatus(e.target.value) }}>
                <option value="">全部状态</option>
                <option value="unused">未使用</option>
                <option value="active">使用中</option>
                <option value="exhausted">已用完</option>
                <option value="revoked">已作废</option>
                <option value="expired">已过期</option>
              </Select>
              <div className="flex flex-wrap gap-2">
                <Button size="sm" disabled={!activeCampaign || !!campaignsError} onClick={() => {
                  setIssuance(activeCampaignId); setSharedForm({ code: '', max_uses: '', expires_at: '', batch_note: '' })
                  setSharedModalOpen(true)
                }}>通用口令</Button>
                <Button variant="primary" size="sm" disabled={!activeCampaign || !!campaignsError} onClick={() => {
                  setIssuance(activeCampaignId); setGeneratedCodes(null); setBatchModalOpen(true)
                }}>批量生成</Button>
                <Menu size="sm" label="导出" disabled={codesLocked || !codesData?.total} items={[
                  { label: 'CSV 表格', onClick: () => handleExportCodes('csv') },
                  { label: 'TXT 文本', onClick: () => handleExportCodes('txt') },
                ]} />
              </div>
            </div>
            {codesError ? <Notice tone="danger">{codesError}</Notice> :
              codesLoading || codeWaiting ? <TableSkeleton /> : activeCampaign && !codeItems.length ?
                <EmptyState title="没有匹配的注册码" /> : !!codeItems.length && <>
              <div className="flex flex-wrap gap-2 items-center px-4 py-2 bg-slate-50">
                <label className="flex gap-3 items-center">
                  <Checkbox checked={allPageCodesSelected} disabled={codesLocked} onChange={e =>
                    setSelectedCodeIds(e.target.checked ? codeItems.map(r => r.id) : [])} />
                  {selected.length ? `已选 ${selected.length} 项` : `全选本页 · 共 ${codesData?.total} 项`}
                </label>
                {!!selected.length && codeActions(selected)}
              </div>
              <div className="divide-y divide-slate-100">
                {codeItems.map(c => <div key={c.id} className="sr-code hover:bg-slate-50">
                  <label className="flex items-center gap-3">
                    <Checkbox aria-label={`选择 ${c.code}`} disabled={codesLocked}
                      checked={selectedCodeIds.includes(c.id)} onChange={e => setSelectedCodeIds(e.target.checked
                        ? [...selectedCodeIds, c.id] : selectedCodeIds.filter(id => id !== c.id))} />
                    <span className="min-w-0">
                      <span className="font-mono text-sm font-medium text-slate-900">{c.code}</span>
                      <span className="block text-slate-500">{c.code_type_label}{c.batch_note && ` · ${c.batch_note}`}</span>
                    </span>
                  </label>
                  <div className="flex flex-wrap gap-2 items-center">
                    <Badge tone={codeStatusTone(c.status)}>{c.status_label}</Badge>
                    <span>已用 {c.used_count} / {c.max_uses || '不限'}</span>
                    {c.expires_at && <span className="text-slate-500">{formatDateTime(c.expires_at)} 到期</span>}
                    {!!c.used_upns.length && <details className="basis-full">
                      <summary className="cursor-pointer text-blue-700">已用账号（{c.used_upns.length}）</summary>
                      <div className="mt-1 flex flex-wrap gap-1.5">
                        {c.used_upns.map(upn => (
                          <code key={upn} className="px-1.5 py-0.5 rounded bg-slate-100 text-slate-700 text-[12px] font-mono break-all">
                            {upn}
                          </code>
                        ))}
                      </div>
                    </details>}
                  </div>
                  <div className="flex gap-1 items-center">
                    <Button
                      size="xs"
                      variant={c.status === 'exhausted' ? 'primary' : 'secondary'}
                      disabled={codesLocked}
                      onClick={() => openQuotaModal(c)}
                    >
                      {c.status === 'exhausted' ? '新增额度' : '改额度'}
                    </Button>
                    <IconButton label="复制注册码" onClick={async () => {
                      const ok = await copyToClipboard(c.code)
                      showToast(ok ? '已复制' : '请手动复制', ok ? 'success' : 'error')
                    }}><Copy size={15} /></IconButton>
                    {codeActions([c])}
                  </div>
                </div>)}
              </div>
              <Pager total={codesData?.total || 0} size={50} page={codePage} change={n => {
                setSelectedCodeIds([]); setCodePage(n)
              }} />
            </>}
          </>}
        </Card>
      )}

      {tab === 'records' && (
        <Card padding={false} className="sr-list relative">
          <InlineProgress active={recFetching} />
          <div className="sr-filters border-b border-slate-100">
            <Select aria-label="注册记录入口" value={recCampaignId} onChange={e => filterRecords(e.target.value)}>
              <option value="">全部入口</option>
              {recCampaignId && !activeCampaign && <option value={recCampaignId}>原入口已移除</option>}
              {campaigns.map(c => <option key={c.id} value={c.id}>{c.name}</option>)}
            </Select>
            <Input aria-label="搜索注册记录" placeholder="查账号、注册码、IP 或原因" value={recSearchInput}
              onChange={e => { setRecPage(1); setRecSearchInput(e.target.value) }} />
            <Select aria-label="注册结果" value={recStatus} onChange={e => filterRecords(recCampaignId, e.target.value)}>
              <option value="">全部结果</option>
              <option value="review">待核实与待补配</option>
              <option value="pending">待核实</option>
              <option value="partial">待补配</option>
              <option value="success">成功</option>
              <option value="failed">失败</option>
            </Select>
            <Button size="sm" onClick={handleExportRecords} disabled={recordsLocked || !recData?.total}>
              <Download size={15} />导出{recData?.total ? ` ${recData.total} 条` : ''}
            </Button>
          </div>
          {recError ? <Notice tone="danger">{recError}</Notice> :
            recWaiting || recLoading ? <TableSkeleton /> : recData?.items.length ? <>
              <RegistrationRecords rows={recData.items} locked={recordsLocked} refresh={refreshAll} />
              <Pager page={recPage} size={50} total={recData.total} change={setRecPage} />
            </> : <EmptyState title="没有匹配的注册记录" />}
        </Card>
      )}

      {choosing && <OrgTargetPicker title="新建注册入口" onChoose={org => newCampaign(org.id)} onClose={() => setChoosing(false)} />}
      {toggleTarget && <ConfirmDialog open title={toggleTarget.enabled ? '停用注册入口' : '启用注册入口'}
        loading={!!writingCampaign} danger={toggleTarget.enabled}
        message={<div className="space-y-2 break-all">
          <strong>{toggleTarget.org_name} · {toggleTarget.name}</strong>
          <p>/r/{toggleTarget.slug} · {toggleTarget.allowed_domains.join('、')}</p>
          <p>{toggleTarget.enabled ? '将停止接受新注册。已注册账号不受影响。'
            : `开放时间内，持有效注册码的用户可创建账号。当前有 ${toggleTarget.active_codes} 个有效码。`}</p>
        </div>}
        onCancel={() => setToggleTarget(null)} onConfirm={() => handleToggleEnabled(toggleTarget)}
        confirmText={toggleTarget.enabled ? '确认停用' : '确认启用'} />}
      {campaignModalOpen && <CampaignModal open editing={editingCampaign} initialOrgId={orgId}
        onClose={() => setCampaignModalOpen(false)} onSaved={refreshAll} />}
      {change && <ConfirmDialog open title={`${codeAction[change.action]} ${change.rows.length} 个注册码？`}
        message={<div className="space-y-2 break-all">
          <div>{change.campaign.org_name} · {change.campaign.name}（/r/{change.campaign.slug}）</div>
          <div className="max-h-32 overflow-auto font-mono">{change.rows.map(row => row.code).join('、')}</div>
          {change.action === 'delete' ? (
            <div className="space-y-1.5">
              <div>删除后无法恢复。只需停止使用时，建议改为作废。</div>
              {change.rows.some(r => r.used_count > 0) && (
                <p className="text-amber-800 font-medium">
                  所选注册码已有 {change.rows.reduce((sum, r) => sum + r.used_count, 0)} 条注册记录！删除后将无法直接复用扩容；若需加名额请使用「新增额度」。
                </p>
              )}
            </div>
          ) : change.action === 'revoke' ? '作废后不可使用，可随时恢复。已注册账号不受影响。' : '恢复后，未过期且有余量的码可继续使用。'}
          {!validChange && <p role="alert">名单已变化，请取消后重新选择。</p>}
        </div>}
        disabled={!validChange || codesLocked} danger={change.action === 'delete'} loading={changing}
        onConfirm={commitChange} onCancel={() => setChange(null)} confirmText={codeAction[change.action]} />}

      <ConfirmDialog
        open={Boolean(deleteTarget)}
        title="删除自助注册入口"
        message={
          deleteTarget
            ? `确定删除入口「${deleteTarget.name}」（/r/${deleteTarget.slug}）吗？同时删除 ${deleteTarget.total_codes} 个注册码，历史注册记录保留。`
            : ''
        }
        requireText={deleteTarget?.slug}
        confirmText="确认删除"
        danger
        loading={deletingCampaign}
        onConfirm={handleDeleteCampaign}
        onCancel={() => setDeleteTarget(null)}
      />

      <Modal
        open={sharedModalOpen}
        size="sm"
        title={`新增通用口令${activeCampaign ? ` · ${activeCampaign.name}` : ''}`}
        busy={savingShared}
        onClose={() => setSharedModalOpen(false)}
        footer={
          <div className="flex justify-end gap-2">
            <Button variant="secondary" onClick={() => setSharedModalOpen(false)} disabled={savingShared}>
              取消
            </Button>
            <Button variant="primary" loading={savingShared} type="submit" form="shared-code-form">
              创建口令
            </Button>
          </div>
        }
      >
        <form id="shared-code-form" onSubmit={handleCreateSharedCode}>
          <fieldset disabled={savingShared} className="space-y-4">
          <Field label="通用口令" required hint="至少 3 位，不区分大小写匹配">
            <Input
              value={sharedForm.code}
              onChange={(e) => setSharedForm({ ...sharedForm, code: e.target.value })}
              placeholder="例如：TEAM2026"
              className="font-mono"
              minLength={3}
              required
            />
          </Field>
          {duplicateSharedCode && (
            <Notice
              tone="warning"
              action={
                <Button
                  size="xs"
                  variant="secondary"
                  onClick={() => {
                    setSharedModalOpen(false)
                    openQuotaModal(duplicateSharedCode)
                  }}
                >
                  去新增额度
                </Button>
              }
            >
              口令「{duplicateSharedCode.code}」已存在（已用 {duplicateSharedCode.used_count} / {duplicateSharedCode.max_uses ?? '不限'}），可直接复用并新增额度。
            </Notice>
          )}
          <Field label="可用总次数上限" hint="留空表示不限次数">
            <Input
              type="number"
              min={1}
              value={sharedForm.max_uses}
              onChange={(e) => setSharedForm({ ...sharedForm, max_uses: e.target.value })}
              placeholder="不限"
            />
          </Field>
          <Field label="过期时间（可选）">
            <Input
              type="datetime-local"
              value={sharedForm.expires_at}
              onChange={(e) => setSharedForm({ ...sharedForm, expires_at: e.target.value })}
            />
          </Field>
          <Field label="备注（可选）">
            <Input
              value={sharedForm.batch_note}
              onChange={(e) => setSharedForm({ ...sharedForm, batch_note: e.target.value })}
              placeholder="例如：内部群口令"
            />
          </Field>
          </fieldset>
        </form>
      </Modal>

      <Modal
        open={Boolean(quotaTarget)}
        size="sm"
        title={quotaTarget ? `调整注册码额度 · ${quotaTarget.code}` : '调整注册码额度'}
        busy={savingQuota}
        onClose={() => setQuotaTarget(null)}
        footer={
          <div className="flex justify-end gap-2">
            <Button variant="secondary" onClick={() => setQuotaTarget(null)} disabled={savingQuota}>
              取消
            </Button>
            <Button
              variant="primary"
              loading={savingQuota}
              disabled={quotaExceedsCampaign || (quotaMode === 'add' && campaignRemaining === 0)}
              type="submit"
              form="code-quota-form"
            >
              保存额度
            </Button>
          </div>
        }
      >
        {quotaTarget && activeCampaign && (
          <form id="code-quota-form" onSubmit={handleSaveQuota}>
            <fieldset disabled={savingQuota} className="space-y-4">
              <div className="rounded-xl bg-slate-50 border border-slate-200 p-3 text-xs space-y-1.5 tabular-nums">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-slate-500">当前注册码</span>
                  <span className="font-mono font-semibold text-slate-900">{quotaTarget.code}</span>
                </div>
                <div className="flex items-center justify-between gap-2">
                  <span className="text-slate-500">当前码已用 / 上限</span>
                  <span className="font-medium text-slate-900">
                    {quotaTarget.used_count} / {quotaTarget.max_uses ?? '不限'}
                  </span>
                </div>
                <div className="flex items-center justify-between gap-2">
                  <span className="text-slate-500">所属入口总额度</span>
                  <span className="font-medium text-slate-900">
                    {activeCampaign.used_count} / {activeCampaign.max_registrations ?? '不限'}
                    {campaignRemaining != null && (
                      <span className="ml-1.5 text-slate-500">（剩余可分配 {campaignRemaining}）</span>
                    )}
                  </span>
                </div>
              </div>

              {campaignRemaining === 0 && (
                <Notice
                  tone="warning"
                  action={
                    <Button
                      size="xs"
                      variant="secondary"
                      onClick={() => {
                        setQuotaTarget(null)
                        setEditingCampaign(activeCampaign)
                        setCampaignModalOpen(true)
                      }}
                    >
                      去上调入口总名额
                    </Button>
                  }
                >
                  当前入口总名额已满（{activeCampaign.used_count} / {activeCampaign.max_registrations}），请先上调入口总名额再新增注册码额度。
                </Notice>
              )}

              <div className="grid grid-cols-2 gap-2">
                <Button
                  size="sm"
                  variant={quotaMode === 'add' ? 'primary' : 'secondary'}
                  disabled={quotaTarget.max_uses == null}
                  onClick={() => {
                    setQuotaMode('add')
                    setQuotaValue('5')
                    setQuotaError('')
                  }}
                >
                  新增额度 (+N)
                </Button>
                <Button
                  size="sm"
                  variant={quotaMode === 'set' ? 'primary' : 'secondary'}
                  onClick={() => {
                    setQuotaMode('set')
                    setQuotaValue(quotaTarget.max_uses == null ? '' : String(quotaTarget.max_uses))
                    setQuotaError('')
                  }}
                >
                  直接设定上限
                </Button>
              </div>

              {quotaMode === 'add' ? (
                <Field
                  label="新增可用名额"
                  required
                  hint={
                    computedNewMax != null
                      ? `调整后上限：${quotaTarget.max_uses} → ${computedNewMax}${quotaMaxAllowed != null ? `（最高可设 ${quotaMaxAllowed}）` : ''}`
                      : '不能超过入口剩余可用总额度'
                  }
                >
                  <div className="space-y-2">
                    <div className="flex items-center gap-1.5">
                      {[5, 10, 20].map((n) => (
                        <Button
                          key={n}
                          size="xs"
                          variant={quotaValue === String(n) ? 'primary' : 'secondary'}
                          disabled={campaignRemaining != null && n > campaignRemaining}
                          onClick={() => {
                            setQuotaValue(String(n))
                            setQuotaError('')
                          }}
                        >
                          +{n}
                        </Button>
                      ))}
                    </div>
                    <Input
                      type="number"
                      min={1}
                      max={campaignRemaining != null ? Math.max(1, campaignRemaining) : undefined}
                      value={quotaValue}
                      onChange={(e) => {
                        setQuotaValue(e.target.value)
                        setQuotaError('')
                      }}
                      required
                    />
                  </div>
                </Field>
              ) : (
                <Field
                  label="总可用次数上限"
                  hint={
                    activeCampaign.max_registrations != null
                      ? `不可小于已用（${quotaTarget.used_count}），且不超过 ${quotaMaxAllowed}`
                      : `不可小于已用（${quotaTarget.used_count}），留空表示不限`
                  }
                >
                  <Input
                    type="number"
                    min={Math.max(1, quotaTarget.used_count)}
                    max={quotaMaxAllowed ?? undefined}
                    value={quotaValue}
                    onChange={(e) => {
                      setQuotaValue(e.target.value)
                      setQuotaError('')
                    }}
                    placeholder={activeCampaign.max_registrations != null ? String(quotaMaxAllowed) : '不限'}
                  />
                </Field>
              )}

              {quotaExceedsCampaign && campaignRemaining !== 0 && (
                <Notice
                  tone="warning"
                  action={
                    <Button
                      size="xs"
                      variant="secondary"
                      onClick={() => {
                        setQuotaTarget(null)
                        setEditingCampaign(activeCampaign)
                        setCampaignModalOpen(true)
                      }}
                    >
                      去上调入口总名额
                    </Button>
                  }
                >
                  超出入口总额度限制：入口总上限 {activeCampaign.max_registrations}，已用 {activeCampaign.used_count}，剩余可分配 {campaignRemaining}（当前码最多可设为 {quotaMaxAllowed}）。
                </Notice>
              )}

              <Field label="过期时间（可选，留空为永不过期）">
                <Input
                  type="datetime-local"
                  value={quotaExpires}
                  onChange={(e) => setQuotaExpires(e.target.value)}
                />
              </Field>
              <Field label="备注（可选）">
                <Input
                  value={quotaNote}
                  onChange={(e) => setQuotaNote(e.target.value)}
                  placeholder="例如：二次追加 5 个名额"
                />
              </Field>

              {quotaError && <Notice tone="danger">{quotaError}</Notice>}
            </fieldset>
          </form>
        )}
      </Modal>

      <Modal
        open={batchModalOpen}
        size="md"
        title={`批量生成独立邀请码${activeCampaign ? ` · ${activeCampaign.name}` : ''}`}
        busy={generatingBatch}
        onClose={() => setBatchModalOpen(false)}
        footer={
          generatedCodes ? (
            <div className="flex justify-end gap-2">
              <Button
                variant="secondary"
                onClick={async () => {
                  const ok = await copyToClipboard(generatedCodes.join('\n'))
                  showToast(ok ? '已复制全部邀请码' : '复制失败', ok ? 'success' : 'error')
                }}
              >
                <Check className="w-3.5 h-3.5" />
                复制全部
              </Button>
              <Button variant="primary" onClick={() => setBatchModalOpen(false)}>
                完成
              </Button>
            </div>
          ) : (
            <div className="flex justify-end gap-2">
              <Button variant="secondary" onClick={() => setBatchModalOpen(false)} disabled={generatingBatch}>
                取消
              </Button>
              <Button variant="primary" loading={generatingBatch} type="submit" form="batch-generate-form">
                立即生成
              </Button>
            </div>
          )
        }
      >
        {generatedCodes ? (
          <div className="space-y-3">
            <Notice tone="success">已成功生成 {generatedCodes.length} 个独立邀请码，可直接复制分发或稍后导出。</Notice>
            <Textarea
              readOnly
              rows={Math.min(12, Math.max(5, generatedCodes.length))}
              aria-label="已生成的邀请码"
              value={generatedCodes.join('\n')}
              className="font-mono text-xs"
            />
          </div>
        ) : (
          <form id="batch-generate-form" onSubmit={handleBatchGenerate}>
            <fieldset disabled={generatingBatch} className="space-y-4">
            <div className="grid grid-cols-2 gap-4">
              <Field label="生成数量 (1–500)" required>
                <Input
                  type="number"
                  min={1}
                  max={500}
                  value={batchForm.count}
                  onChange={(e) => setBatchForm({ ...batchForm, count: e.target.value })}
                  required
                />
              </Field>
              <Field label="单码可用次数" required>
                <Input
                  type="number"
                  min={1}
                  value={batchForm.max_uses}
                  onChange={(e) => setBatchForm({ ...batchForm, max_uses: e.target.value })}
                  required
                />
              </Field>
              <Field label="前缀（可选）">
                <Input
                  value={batchForm.prefix}
                  onChange={(e) => setBatchForm({ ...batchForm, prefix: e.target.value })}
                  placeholder="例如：VIP-"
                  className="font-mono"
                />
              </Field>
              <Field label="随机部分长度 (6–24)" required>
                <Input
                  type="number"
                  min={6}
                  max={24}
                  value={batchForm.code_length}
                  onChange={(e) => setBatchForm({ ...batchForm, code_length: e.target.value })}
                  required
                />
              </Field>
            </div>
            <Field label="过期时间（可选）">
              <Input
                type="datetime-local"
                value={batchForm.expires_at}
                onChange={(e) => setBatchForm({ ...batchForm, expires_at: e.target.value })}
              />
            </Field>
            <Field label="批次备注（可选）">
              <Input
                value={batchForm.batch_note}
                onChange={(e) => setBatchForm({ ...batchForm, batch_note: e.target.value })}
                placeholder="例如：2026-12 首批发放"
              />
            </Field>
            </fieldset>
          </form>
        )}
      </Modal>
    </div>
  )
}
