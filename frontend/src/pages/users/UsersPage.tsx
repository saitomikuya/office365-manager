import { useCallback, useEffect, useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import { Building2, Plus, Upload } from 'lucide-react'
import { api } from '../../api/client'
import type { DeletedUser, OrgMeta, RoleSummary, UserRow } from '../../api/types'
import { OrgFormModal, OrgImportModal } from '../../components/OrgModals'
import { useToast } from '../../components/Toast'
import { useOrg } from '../../context/OrgContext'
import { markUserCreated, useOrgOptimistic } from '../../lib/optimistic'
import { invalidate, useQuery } from '../../lib/query'
import { Button, Card, EmptyState, Notice, PageHeader, Tabs, TableSkeleton } from '../../ui'
import { CreateUserModal } from './CreateUserModal'
import { DeletedUsers } from './DeletedUsers'
import { ResetPasswordDialog } from './ResetPasswordDialog'
import { UserDrawer } from './UserDrawer'
import { UserList } from './UserList'

export function UsersPage() {
  const { activeOrgId, loading, error } = useOrg()
  if (!activeOrgId && loading) return <TableSkeleton rows={6} cols={4} />
  if (!activeOrgId && error) return null
  // A different tenant must never inherit the previous selection, forms or dialogs.
  return <TenantUsers key={activeOrgId} />
}

function TenantUsers() {
  const { activeOrgId, activeOrg, orgs } = useOrg()
  const { showToast } = useToast()
  const [searchParams, setSearchParams] = useSearchParams()
  const [orgFormOpen, setOrgFormOpen] = useState(false)
  const [orgImportOpen, setOrgImportOpen] = useState(false)

  const activeTab: 'active' | 'deleted' = searchParams.get('tab') === 'deleted' ? 'deleted' : 'active'
  const setTab = (next: 'active' | 'deleted') => {
    setSearchParams(next === 'deleted' ? { tab: 'deleted' } : {}, { replace: true })
  }

  const [totalUsers, setTotalUsers] = useState<number | null>(null)
  const [allRoles, setAllRoles] = useState<RoleSummary[]>([])
  const [needMeta, setNeedMeta] = useState(false)
  const [createRequested, setCreateRequested] = useState(false)
  const requestCreate = () => {
    setNeedMeta(true)
    setCreateRequested(true)
  }
  const [createOpen, setCreateOpen] = useState(false)
  const [drawerUserId, setDrawerUserId] = useState<string | null>(null)
  const [drawerSeed, setDrawerSeed] = useState<UserRow | null>(null)
  const [drawerRefreshNonce, setDrawerRefreshNonce] = useState(0)
  const [resetTarget, setResetTarget] = useState<{ id: string; display_name: string; user_principal_name: string } | null>(
    null,
  )

  const { data: meta, error: metaError, loading: metaLoading, refetch: refetchMeta } = useQuery<OrgMeta>(
    activeOrgId && needMeta && activeTab === 'active' ? `meta:${activeOrgId}` : null,
    (signal, refresh) => api.getOrgMeta(activeOrgId, refresh, signal),
    { staleTime: 300_000, keepPrevious: false },
  )

  const { data: deletedList } = useQuery<DeletedUser[]>(
    activeOrgId && activeTab === 'deleted' ? `recycle:${activeOrgId}` : null,
    (signal, refresh) => api.listDeletedUsers(activeOrgId, signal, refresh),
    { staleTime: 300_000, keepPrevious: false },
  )
  const optimistic = useOrgOptimistic(activeOrgId)
  const adjustedDeletedCount = deletedList
    ? Math.max(0, deletedList.filter((u) => !optimistic.removedDeletedIds.has(u.id)).length)
    : undefined

  const verifiedDomains = (meta?.domains || []).filter((d) => d.is_verified !== false)
  const defaultDomain = verifiedDomains.find((d) => d.id === meta?.default_domain)?.id || verifiedDomains[0]?.id || ''

  useEffect(() => {
    if (searchParams.get('new') !== '1' || !activeOrgId) return
    const intended = searchParams.get('org')
    setSearchParams({}, { replace: true })
    if (intended && intended !== activeOrgId) {
      showToast('当前组织已变更，请在目标组织内新建用户。', 'warning')
      return
    }
    requestCreate()
  }, [searchParams, activeOrgId, setSearchParams, showToast])

  useEffect(() => {
    if (!createRequested || metaLoading) return
    setCreateRequested(false)
    if (activeTab !== 'active' || metaError) return
    if (defaultDomain) setCreateOpen(true)
    else showToast('请先检查组织的已验证域名。', 'warning')
  }, [createRequested, activeTab, metaError, metaLoading, defaultDomain, showToast])

  const ensureAllRoles = useCallback(async () => {
    if (!activeOrgId || allRoles.length > 0) return
    try {
      const roles = await api.getOrgRoles(activeOrgId, false, false)
      setAllRoles(roles)
    } catch {
      showToast('角色列表读取失败', 'warning')
    }
  }, [activeOrgId, allRoles.length, showToast])

  if (!activeOrgId) {
    return (
      <div className="space-y-5 animate-fade-in">
        <PageHeader title="用户" />
        <Card>
          <EmptyState
            icon={<Building2 className="w-5 h-5" />}
            title="接入第一个组织"
            description="连接 Microsoft 365 后即可管理用户与许可。"
            actions={
              <>
                <Button variant="primary" icon={<Plus className="w-4 h-4" />} onClick={() => setOrgFormOpen(true)}>
                  手动接入
                </Button>
                <Button variant="secondary" icon={<Upload className="w-4 h-4" />} onClick={() => setOrgImportOpen(true)}>
                  导入配置
                </Button>
              </>
            }
          />
        </Card>
        <OrgFormModal open={orgFormOpen} editingOrg={null} orgs={orgs} onClose={() => setOrgFormOpen(false)} />
        <OrgImportModal open={orgImportOpen} onClose={() => setOrgImportOpen(false)} />
      </div>
    )
  }

  const metaErrNames = [
    meta?.errors?.domains ? '域名' : '',
    meta?.errors?.skus ? '许可' : '',
    meta?.errors?.roles ? '角色' : '',
  ].filter(Boolean)

  return (
    <div className="space-y-5 animate-fade-in">
      <PageHeader title="用户管理" actions={
        activeTab === 'active' && (
          <Button
            size="sm"
            variant="primary"
            className="shrink-0"
            loading={createRequested && metaLoading}
            icon={<Plus className="w-3.5 h-3.5" />}
            onClick={requestCreate}
          >
            {createRequested && metaLoading ? '读取域名' : '新建用户'}
          </Button>
        )
      } />
      <Tabs
        value={activeTab}
        onChange={setTab}
        items={[
          { key: 'active', label: '用户', count: totalUsers ?? undefined },
          { key: 'deleted', label: '已删除', count: adjustedDeletedCount },
        ]}
      />


      {activeTab === 'active' && needMeta && (metaError || metaErrNames.length > 0 || (!metaLoading && !defaultDomain)) && (
        <Notice
          tone="warning"
          action={
            <Button
              size="xs"
              variant="secondary"
              onClick={() => {
                void refetchMeta(true)
              }}
            >
              重新读取
            </Button>
          }
        >
          {metaError || (metaErrNames.length ? metaErrNames.join('、') + '暂不可用。' : '没有已验证的域名，暂时无法创建用户。')}
        </Notice>
      )}

      {activeTab === 'active' ? (
        <UserList
          orgId={activeOrgId}
          orgName={activeOrg?.name || ''}
          activatedRoles={meta?.roles || []}
          allRoles={allRoles}
          ensureAllRoles={ensureAllRoles}
          skus={meta?.skus || []}
          verifiedDomains={verifiedDomains}
          metaLoading={metaLoading}
          requestMeta={() => setNeedMeta(true)}
          onTotalChange={setTotalUsers}
          onMetaRefresh={() => {
            if (needMeta) void refetchMeta(true)
          }}
          onOpenUser={(u) => {
            setNeedMeta(true)
            setDrawerSeed(u)
            setDrawerUserId(u.id)
          }}
          onResetPassword={(u) => setResetTarget(u)}
          onOpenCreate={requestCreate}
        />
      ) : (
        <DeletedUsers orgId={activeOrgId} orgName={activeOrg?.name || ''} />
      )}

      {createOpen && <CreateUserModal
        orgName={activeOrg?.name || ''}
        open={createOpen}
        orgId={activeOrgId}
        domains={verifiedDomains}
        defaultDomain={defaultDomain}
        skus={meta?.skus || []}
        allRoles={allRoles}
        ensureAllRoles={ensureAllRoles}
        onClose={() => setCreateOpen(false)}
        onCreated={(created) => {
          if (created?.id) {
            markUserCreated(activeOrgId, {
              id: created.id,
              display_name: created.display_name,
              given_name: '',
              surname: '',
              user_principal_name: created.user_principal_name,
              mail: created.user_principal_name,
              account_enabled: true,
              usage_location: created.usage_location || '',
              created_at: new Date().toISOString(),
              roles: created.roles,
              roles_unknown: created.rolePending,
              licenses_unknown: created.licensePending,
              licenses: created.sku_ids.map((sid) => ({
                sku_id: sid,
                product_name: (meta?.skus || []).find((s) => s.sku_id === sid)?.product_name || sid,
              })),
            })
          }
          invalidate(`users:${activeOrgId}:`, false, !!created?.id)
          if (created?.sku_ids.length || created?.licensePending) invalidate(`meta:${activeOrgId}`)
          invalidate(`summary:${activeOrgId}`)
          invalidate('overview:', false, true)
          invalidate('dashboard:', false, true)
        }}
      />}

      {drawerUserId && <UserDrawer
        key={drawerUserId}
        open={Boolean(drawerUserId)}
        orgId={activeOrgId}
        userId={drawerUserId}
        initialUser={drawerSeed}
        skus={meta?.skus || []}
        allRoles={allRoles}
        ensureAllRoles={ensureAllRoles}
        onClose={() => {
          setDrawerUserId(null)
          setDrawerSeed(null)
        }}
        onChanged={(kind) => {
          invalidate(`users:${activeOrgId}:`, false, kind !== 'roles')
          if (kind === 'roles') invalidate(`badges:${activeOrgId}:`, true)
          if (kind === 'delete') invalidate(`recycle:${activeOrgId}`)
          if (kind === 'licenses' || kind === 'delete' || kind === 'roles') invalidate(`meta:${activeOrgId}`)
          invalidate(`summary:${activeOrgId}`)
          invalidate('overview:', false, true)
          invalidate('dashboard:', false, true)
        }}
        onResetPassword={(u) => setResetTarget(u)}
        refreshNonce={drawerRefreshNonce}
      />}

      {resetTarget && <ResetPasswordDialog
        open={Boolean(resetTarget)}
        orgId={activeOrgId}
        user={resetTarget}
        onClose={() => setResetTarget(null)}
        onDone={() => {
          if (drawerUserId && resetTarget.id === drawerUserId) {
            setDrawerRefreshNonce((n) => n + 1)
          }
        }}
      />}
    </div>
  )
}
