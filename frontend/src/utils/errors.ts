const ERROR_HINTS: Array<{ match: RegExp; hint: string }> = [
  {
    match: /AADSTS7000215/i,
    hint: '客户端密钥 (Client Secret) 无效或已过期，请在 Azure/Entra 中重新生成并更新组织密钥',
  },
  {
    match: /AADSTS700016/i,
    hint: '未找到该应用程序 (Client ID)，请核对 Client ID 与云环境（国际版/世纪互联）是否正确',
  },
  {
    match: /AADSTS90002/i,
    hint: '未找到指定租户 (Tenant ID)，请核对 Tenant ID 是否正确',
  },
  {
    match: /Authorization_RequestDenied|Insufficient privileges/i,
    hint: '应用权限不足，请确认已授予管理员同意（User.ReadWrite.All / Directory.ReadWrite.All / RoleManagement.ReadWrite.Directory）；若为重置密码失败，还需在 Entra ID 中为该应用分配「用户管理员」或「密码管理员」目录角色',
  },
  {
    match: /userPrincipalName already exists|Another object with the same value for property userPrincipalName/i,
    hint: '该登录名 (UPN) 已存在，请更换用户名',
  },
  {
    match: /LicenseNotAvailable|Subscription.*exceeded|not have any.*license/i,
    hint: '可用许可证不足或该订阅暂不可分配',
  },
  {
    match: /UsageLocation|usageLocation/i,
    hint: '该用户缺少国家/地区代码 (usageLocation)，填写后即可分配许可证',
  },
  {
    match: /Request_ResourceNotFound/i,
    hint: '目标资源不存在（可能已被删除）',
  },
  {
    match: /InvalidAuthenticationToken|Token.*expired/i,
    hint: 'Graph 访问令牌已失效，请重试操作',
  },
  {
    match: /NetworkError|Failed to fetch/i,
    hint: '网络连接异常，请检查服务器或网络状态后重试',
  },
  {
    match: /429|TooManyRequests|throttl/i,
    hint: '微软暂时限制了请求，请在等待时间结束后再试',
  },
  {
    match: /PasswordTooWeak|BannedPassword|PasswordContainsUsername|password does not meet|complexity/i,
    hint: '密码不符合微软安全策略（请勿包含用户名片段或常见弱口令），建议点击右侧按钮随机生成强密码',
  },
  {
    match: /unverified domain|domain.*not verified/i,
    hint: '所选域名尚未在 Microsoft 365 完成 DNS 验证',
  },
  {
    match: /does not exist or one of its queried reference-property objects/i,
    hint: '关联的目录对象已不存在或非用户主体，请刷新后重试',
  },
]

export function friendlyError(raw: string): string {
  if (!raw) return '操作失败，请稍后重试'
  const text = String(raw).trim()
  // Keep the server's scoped wait time and instructions about ambiguous writes.
  if (/结果待核实|请勿重复|勿重复提交|秒后恢复/.test(text)) return text
  for (const item of ERROR_HINTS) {
    if (item.match.test(text)) {
      if (/^[\u4e00-\u9fff]/.test(text) && text.length < 60) {
        return `${text}（${item.hint}）`
      }
      return item.hint
    }
  }
  return text
}
