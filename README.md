# Office365 Manager

现代化的 Microsoft 365 / Office 365 多租户管理与批量运维平台（`v2.7.7`），基于 **FastAPI + React 18 + TypeScript + Tailwind CSS** 构建，前后端打包为单容器多架构镜像（`linux/amd64` / `linux/arm64`）。

> 兼容原版 `office365-manager` 的 `config.json` 与 4 列 CSV 凭证一键导入，自动忽略旧密码哈希并使用 Fernet 加密存储租户密钥。

## 2.7.7 更新

- **公开注册页表单对齐修复**：修复邮箱前缀输入框（`h-9` + `!min-h-0`）与「检查可用性」按钮（`size="md"`）高度不一致的问题，统一水平居中对齐并清理表单控件上无效的 `h-10` 覆盖类，使全表单控件高度严格一致（`36px`）。

## 2.7.6 更新

- **重置密码细节修复**：
  - 单人重置密码前后端统一去首尾空格后再做复杂度校验、写入微软、展示与复制，避免账密不一致；补充复杂度提示与防双击提交。
  - 从用户详情抽屉重置密码后自动刷新详情（更新「上次改密时间」）；审计日志明确记录「重置用户密码」及目标 UPN。
  - 批量重置密码编辑未启动任务切换为「统一密码」时强制校验密码必填；敏感凭据导出支持「待核实（`uncertain`）」条目（含批量建号与重置密码）已落盘的新密码。
- **全盘安全与一致性加固（后端）**：
  - **管理员删除保护补齐**：扫描角色可分配组（PAG）与目录角色分配时同步拉取 `userPrincipalName`，防止按 UPN 绕过禁删保护。
  - **Graph URL 编码与 OData 转义**：统一校验并编码所有用户/对象 ID（兼容 B2B `#EXT#` 访客 UPN，拦截 `../` 路径注入），转义 OData `$filter` 单引号。
  - **自助注册稳定性与防刷**：修复部分更新 `starts_at`/`expires_at` 的时区对比 `500`；原子预扣补齐入口时间窗口校验；软删除未完成或建号 `WriteUncertain` 时保留注册码避免重复开通；断连/异常触发 `asyncio.shield` 清理与回滚；`/submit` 入口前置 IP 限流；自设密码禁止首尾空格；回收站查重识别 32 位十六进制软删除 UPN 前缀与 `mailNickname`。
  - **导出防公式注入**：所有 CSV/XLSX 导出（用户列表、注册码、注册记录、审计日志、任务结果非密码列）统一中和 `=`, `+`, `-`, `@` 等公式触发符。
  - **其他修复**：支持 `Warning` 宽限期订阅计算可用席位并优先取活跃订阅续订日期；清空 `given_name`/`surname` 发送 `null` 避免 Graph 400；`update_user_roles` 使用 `finally` 保证清缓存；批量组织检测隔离单组织错误；`create_task` 校验失败释放 `request_id`；`preview_delete` 坏 UPN 返 `400`；`edit_task` 补齐规则建号与许可编辑校验。
- **全盘交互与竞态修复（前端）**：
  - 公开注册页查重引入序号防竞态、修复 Turnstile 脚本加载失败死锁与清理旧 token、切换 `:slug` 重置全部表单状态。
  - 自助注册后台修复 `CampaignModal` 忽略 `meta.errors` 误清空已保存域名、三弹窗改为 `type="submit"` 严格校验与防重提交、切换筛选清空 `selectedCodeIds`、分页钳制与查询错误提示。
  - 系统设置 Turnstile 加载失败锁定保存防清空线上密钥、切回常用时区同步值、SKU 末页删除自动回退页码。
  - `CreateUserModal` / `TaskWizard` 允许取消勾选已归零的 SKU、补齐 CSV 许可错误提示与 `request_id` 失败重置；`TaskDetailPage` 复制账密改用统一 `requestText`。

## 2.7.5 更新

- **修复 `proxyAddresses` 冲突查重与提示**：自助注册查重同步检查 `mailNickname`、租户初始 `.onmicrosoft.com` 代理地址、邮件组/共享邮箱（`/groups`）及回收站；若许可分配仍触发代理地址冲突，自动撤销并回滚后明确提示更换其他邮箱前缀。
- **回滚清理加固**：延长刚创建账号软删除后从回收站彻底清除的退避重试窗口（`2–6s` 阶梯）。
- **公开注册页强制查重与排版优化**：合并邮箱前缀、`@域名` 与「检查可用性」按钮至同一行紧凑排布，仅在有结果或报错时展示状态行消除多余空白；提交前必须通过可用性检查，修改注册码/前缀/域名后需重新验证。

## 2.7.4 更新

- **修复编辑组织连接测试提示重复图标**：移除组织管理「编辑/新增组织」弹窗中连接测试结果 `<Notice>` 提示框内多余的 `<CheckCircle2>` / `<XCircle>` 图标，仅保留组件自带的状态图标。

## 2.7.3 更新

- **字号温和回升半档**：保留 `v2.7.2` 紧凑卡片留白，将全局字号略微上调约 `0.5–1px`（正文 `14.5px`、表格/表单 `14px`、辅助文字 `12.5px`、徽章/计数 `12px`、标题 `20–23px`），兼顾可读性与信息密度。
- **CI 多架构构建稳定性**：`Dockerfile` 前端构建阶段启用 `--platform=$BUILDPLATFORM`，避免 QEMU 模拟构建 Node/esbuild 偶发卡死。

## 2.7.2 更新

- **卡片留白与间距收紧**：保持字体大小不变，收紧全局卡片内边距、指标卡高度、组织概况卡（含超宽屏 4 列布局）、空状态、最近任务/活动列表及批量操作选择卡留白，提升屏幕信息密度。

## 2.7.1 更新

- **全站排版与信息密度优化**：温和下调全局字号、表格行高、按钮/输入框/下拉框高度、侧栏与顶栏尺寸以及页面与卡片留白，提升桌面端屏幕信息密度；移动端表单保持 `16px` 防止 iOS 自动缩放。

## 2.7.0 更新

- **多入口自助注册功能**：新增后台「自助注册」（`/self-register`）模块与独立公开注册页（`/r/{slug}`），支持创建多个入口并分别绑定目标租户、允许的已验证域名（单域名锁定/多域名下拉）、默认分配许可、密码策略（系统自动生成强密码一次性展示 / 用户自设并校验复杂度）、首次登录改密开关、显示名模式、邮箱前缀规则与保留词黑名单、总人数上限、生效起止时间与自定义文案。
- **双模式注册码管理**：每个入口均支持通用口令（自定义口令 + 可用上限/过期时间）与独立邀请码（单次批量生成 1–500 个、可配前缀/长度/单码次数/备注，支持作废/恢复/导出 CSV & TXT 及溯源已注册账号）。
- **防枚举查重与安全防护**：查重接口强制校验有效注册码，覆盖活跃用户与 30 天回收站；内置查重/试码失败/提交三组 IP 滑动窗口限流；支持在「系统设置 → 安全」中全局配置 Cloudflare Turnstile（密钥 Fernet 加密存储、永不回显），各入口按需开启。
- **许可余量预检与失败自动回滚**：提交前预检目标许可余量避免超发；若建号成功但许可分配重试后仍失败，自动软删除并彻底清除回收站中的刚创建账号、原子回滚注册码与入口名额计数，并提示用户可直接重新尝试。
- **注册记录与审计**：后台记录每次自助注册结果（绝不存储密码），支持筛选与 CSV 导出，全流程写入 `self_register` 审计日志。

## 2.6.5 更新

- **修复规则建号随机人名样例重复**：`TaskWizard` 预览样例现在会展示 3 个不同的随机人名 / 随机字母数字与离散数字后缀，并提供「换一批」按钮随时刷新样例。
- **Graph API 频次削减与防风控保护**：
  - `GraphClient` 新增租户级共享 `429` 冷却期与软并发闸门（每租户最多 16 并发），任一子请求触发限流时同租户其余并发请求自动退避等待，避免叠加风控；
  - 快捷批量分配/回收许可升级为乐观优先的 `POST /$batch`（仅对缺少 `usageLocation` 的账号批量 `PATCH` 后重试），50 人许可操作从 ~100 次 HTTP 请求降至 ~3–5 次；
  - 缓存 `get_tenant_country_code`（1 小时），`_get_sku_id_to_product_name` 直接复用 `{org_id}:skus` 缓存，上调角色/域名/SKU/概况缓存 TTL；
  - `test_organization` 与 `check_organization_permissions` 在组织本身正常时不再清空已有热缓存。
- **前端悬停防抖与无效刷新裁剪**：悬停预取增加 280ms 防抖并取消划过时的投机 `/users` 拉取；优化批量操作后的静默缓存标记与自动收敛节奏（`6s / 16s / 32s`），消除 0ms 无效重复请求；`revoke_sessions` 不再刷新列表/概况；回收站角标预加载延迟至 2.5s（5 分钟缓存）。

## 2.6.4 更新

- **组织连接与授权权限一键检测**：新增 `POST /api/orgs/{id}/check-permissions` 与 `POST /api/orgs/check-permissions-all`，组织管理页「检测连接与权限」可一次排查全部租户的 Graph 连通性、5 项应用程序权限与 2 项 Entra 目录角色（`User Administrator` / `Privileged Role Administrator`），并在弹窗中逐项展示缺失清单。
- **文档与指引补齐**：完善 GitHub `README.md` 与组织管理「如何获取凭证？」中的 Microsoft Entra ID 完整权限清单（5 项应用权限 + 2 项目录角色 + 超长有效期密钥 API 说明）。
- **高并发建号与回收站稳健性增强**：新建用户分配许可新增错峰初延时与 `409`/`412`/`423`/`Directory_ConcurrencyViolation` 重试，退避窗口扩展至 `(1.5, 2.5, 4, 5, 6, 7, 8)` 秒；`GraphClient.batch_request` 支持可选 `retry_404_attempts`，回收站批量恢复/彻底清除自动重试刚删除账号的短暂 `404`。
- **缓存精细化与并行预检**：新增 `invalidate_org_user_cache`，用户/许可/回收站写操作保留 `domains`、`role_defs`、`sku_names` 等低频元数据缓存，避免每次刷新触发额外 4–6 次 Graph 调用；删除前管理员角色扫描改为双路并发执行，缩短预检耗时。
- **零误解同步体验**：优化乐观更新收敛判断（结合 `expectedMaxTotal` 提前收起同步条）；同步期间空列表显示「数据同步中」而非误报「暂无用户/回收站为空」；工作台组织卡片在同步期间显示「同步中」标记并自动静默刷新；任务完成横幅补充目录同步说明。

## 2.6.3 更新

- **批量操作提速（Graph JSON Batch）**：新增 `GraphClient.batch_request`（`POST /$batch`，每批最多 20 条、3 路并发、仅重试 `429` 子请求），大幅加速用户列表快捷批量删除/启用/禁用/撤销会话与回收站批量恢复/彻底清除，消除逐人重复读取数据库与重复清缓存。
- **乐观更新与目录同步自动收敛 UX**：删除/创建/改状态/改许可/回收站操作成功后立即在前端更新列表与角标，并在「微软目录索引同步中」期间显示顶部轻提示与自动后台复核（4s/10s/20s/35s，收敛后自动收起）。
- **长时间操作反馈与任务提示**：确认弹窗与批量许可弹窗在耗时 ≥ 1s 时显示已耗时秒数与实时提示；大批量删除新增「批量删除（后台任务）」快捷入口；修复历史任务重试刚启动时短暂回退旧 `started_at` 计算速率/ETA 的问题；补充密码重置权限不足的 Entra ID 目录角色指引。

## 2.6.2 更新

- **修复批量创建与许可分配的 Entra ID 最终一致性报错**：新建用户或刚写入 `usageLocation` 后立即调用 `assignLicense` 时，新增有界退避重试（仅针对 `404 Request_ResourceNotFound` / `does not exist` / `not present` 及刚设置地区后的 `usageLocation` 延迟报错，支持终止信号即时中断），避免高并发批量建号出现大量「账号已创建，许可未分配」。
- **角色分配与 mailNickname 稳健性优化**：`assign_roles_with_retry` 在 `401`/`403` 永久权限错误下快速失败；`mailNickname` 自动清洗 UPN 特殊字符与首尾点号，兼容更多 CSV 导入登录名。
- **任务详情与体验修复**：运行中速率与预计剩余时间按本轮实际执行速率计算，避免重试历史任务时显示失真；任务详情「成功」筛选改为服务端精确查询；已终止且含失败项的任务开放「重试失败项」按钮；修复用户导出 `scope=selected` 空选择参数返回 409 的问题（改为 400）。

## 2.6.1 更新

- **组织完整迁移备份导出**：组织管理「导入 / 导出」支持导出含完整 `client_secret` 的 **CSV** 与 **JSON** 备份（表头与导入格式 100% 对齐，可直接一键导入还原迁移，全程写入审计日志）。常规列表接口依然绝不回显密钥。

## 2.6.0 更新

- **界面与体验精简**：修复全局下拉框双箭头、新建用户长域名横向溢出与角色加载空白；统一工作台卡片高度与底部操作栏布局；底部批量浮动栏不再遮挡分页器；桌面端用户筛选栏单行排布。
- **防误操作与工具补齐**：内置默认 SKU 映射受保护不可误删，已修改项支持一键恢复默认；常规设置切换标签前提醒未保存修改；新增审计日志 CSV 导出与刷新、SKU 拖拽导入弹窗；组织凭证输入自动去空白并支持密钥明文切换。
- **性能与切换流畅度**：工作台概况自动预热域名、许可与角色缓存，切换用户页秒开；列表翻页/筛选启用平滑保留过渡，消除白屏闪烁；导航悬停预取目标页面首屏数据；复用设置缓存消除重复请求；合并任务项读写事务降低 SQLite 锁竞争。
- **安全反代部署**：默认绑定 `127.0.0.1:5000`，配合 Caddy / Nginx HTTPS 反代并支持 CIDR `FORWARDED_ALLOW_IPS` 与 `COOKIE_SECURE=true`。

## 核心功能

- **双云多租户托管**：同时支持 **国际版 (Global)** 与 **世纪互联 (21Vianet)**；`client_secret` Fernet 加密落盘，常规页面永不回显明文；支持 CSV / JSON 批量导入与完整迁移备份导出（含审计记录）；一键并发检测全部租户 API 连通性、延迟与状态预警。
- **精细化用户与目录管理**：全局组织切换器、按显示名/UPN/邮箱/域名/目录角色/启用状态筛选、列表多选快捷批量操作（启用/禁用并踢下线/撤销会话/分配或回收许可/删除/Excel & CSV 导出）、单用户详情抽屉与 **30 天回收站**（支持批量恢复与彻底清除）。
- **异步批量任务引擎（6 类）**：规则批量创建、CSV 导入创建（在线校验预览）、批量删除用户（全分页扫描目录角色防误删管理员、白名单与二次核对）、批量重置密码、批量分配/回收许可、批量启用/禁用。支持暂停、继续、终止、服务重启断点续跑与失败原因归类统计。
- **敏感凭据保护**：常规导出不含密码，需要导出账号密码时需进入任务详情验证管理员密码后领取（支持 TXT 自定义分隔符 / CSV / Excel / 剪贴板），全程记录审计日志。
- **SKU 映射与审计**：内置 600+ 条 SKU 中文产品名映射，支持编辑、新增、导入 JSON/微软官方 Licensing CSV 与导出备份；可配置余量阈值、百分比阈值与到期预警天数；全量操作审计日志支持筛选与 CSV 导出。
- **深浅色主题**：支持跟随系统 / 浅色 / 深色模式，自适应桌面与移动端布局。

## 界面预览

以下截图取自生产环境真实运行界面（敏感租户名称、域名与用户账号信息已脱敏打码）：

| 工作台（深色） | 工作台（浅色） |
| :---: | :---: |
| ![工作台深色](docs/screenshots/dashboard-dark.png) | ![工作台浅色](docs/screenshots/dashboard-light.png) |

| 用户管理 | 用户详情与许可 |
| :---: | :---: |
| ![用户管理](docs/screenshots/users.png) | ![用户详情与许可](docs/screenshots/user-drawer.png) |

| 批量任务中心 | 组织管理 |
| :---: | :---: |
| ![批量任务中心](docs/screenshots/batch-tasks.png) | ![组织管理](docs/screenshots/organizations.png) |

| 系统设置 · SKU 映射 |
| :---: |
| ![系统设置 SKU 映射](docs/screenshots/settings-sku.png) |

## 快速部署（推荐：Docker Compose + 镜像）

```bash
mkdir -p office365 && cd office365
curl -fsSL https://raw.githubusercontent.com/saitomikuya/office365-manager/main/docker-compose.yml -o docker-compose.yml
docker compose up -d
```

默认镜像地址：
- GHCR：`ghcr.io/saitomikuya/office365-manager:latest`（同时提供 `:2.7.7`、`:2.7` 标签）
- Docker Hub：`saitomikuya/office365-manager:latest`（配置 GitHub Secrets `DOCKERHUB_USERNAME` 与 `DOCKERHUB_TOKEN` 后由 Actions 自动同步）

默认端口绑定为 `127.0.0.1:5000`，仅本机可访问，推荐配合 Caddy / Nginx 配置 HTTPS 反向代理：

```caddyfile
m365.example.com {
    encode zstd gzip
    reverse_proxy 127.0.0.1:5000 {
        header_up X-Real-IP {client_ip}
    }
}
```

> 如需直接通过局域网或公网端口访问，请在启动前设置环境变量 `PORT_BIND=0.0.0.0:5000` 并关闭 `COOKIE_SECURE`。新数据库默认账号和密码均为 `admin`，接入真实租户前请务必在「系统设置 → 安全」中修改密码。

## 环境变量

| 变量名 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `PORT` | `5000` | 容器内服务监听端口 |
| `DATA_DIR` | `/data` | SQLite 数据库、`.master.key` 与任务日志持久化目录 |
| `TZ` | `Asia/Shanghai` | 容器与默认显示时区 |
| `ADMIN_USERNAME` | `admin` | 初始管理员用户名（仅首次初始化生效） |
| `ADMIN_PASSWORD` | `admin` | 初始管理员密码（仅首次初始化生效） |
| `ENCRYPTION_KEY` | 自动生成 | Fernet 加密主密钥；未设置时持久化至 `$DATA_DIR/.master.key` |
| `SESSION_TTL_HOURS` | `24` | 登录会话有效期（小时） |
| `COOKIE_SECURE` | `false` | HTTPS 反代部署时建议设为 `true` |
| `FORWARDED_ALLOW_IPS` | `127.0.0.1` | 信任的反向代理 IP 或 CIDR（如 `127.0.0.1,172.16.0.0/12`） |

> 升级或备份时请停止服务并完整备份 `data` 目录（包含隐藏文件 `.master.key`、`app.db` 与 `tasks/`）。

## 所需 Microsoft Entra 应用权限与目录角色

### 1. 应用程序权限（Application Permissions，均需授予管理员同意）

在 Microsoft Entra 管理中心 → **应用注册** → 选择对应应用 → **API 权限** → 添加以下 Microsoft Graph **应用程序权限** 并点击「授予管理员同意」：

| 权限名称 | 用途说明 |
| :--- | :--- |
| `User.ReadWrite.All` | 创建/编辑/删除用户、启用与禁用、撤销登录会话、分配与回收许可证 |
| `Directory.ReadWrite.All` | 目录对象与回收站恢复/永久清除、读取角色成员 |
| `RoleManagement.ReadWrite.Directory` | 读取/分配/移除目录角色，以及删除前的管理员保护核验 |
| `Organization.Read.All` | 读取租户名称、国家/地区代码（自动填充 `usageLocation`）与订阅概况 |
| `Domain.Read.All` | 读取已验证域名与默认域名 |

### 2. 目录角色（Directory Roles，**重置密码必填**）

> 仅授予上述 API 应用权限时，应用级重置普通用户密码会返回 `Insufficient privileges`。请在 Entra 管理中心 → **角色和管理员** 中，将以下角色分配给该应用的**企业应用程序（Service Principal）**：

- **`User Administrator`（用户管理员）** — **必填**：用于应用级重置普通用户密码与管理用户。
- **`Privileged Role Administrator`（特权角色管理员）** — **推荐**：用于通过平台分配/移除目录角色。

### 3. 关于超长有效期客户端密钥

Microsoft Entra 管理中心网页端创建密钥时最长仅支持 **24 个月**。如需配置更长有效期（具体上限受租户应用管理策略 `appManagementPolicy` 约束），可通过 Microsoft Graph API `POST /v1.0/applications/{objectId}/addPassword` 并传入自定义的 `endDateTime`（例如 `2099-12-31T23:59:59Z` 或 `2299-12-31T23:59:59Z`）创建。建议定期审计并妥善保管密钥（本平台使用 Fernet 加密存储且常规界面永不回显明文）。

## 本地开发

```bash
# 后端
cd backend && python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt
DATA_DIR=$(pwd)/../data uvicorn app.main:app --reload --port 5000

# 测试
pytest -v backend/tests

# 前端
cd frontend && npm install && npm run dev
```

交互式 API 文档位于 `/docs`。
