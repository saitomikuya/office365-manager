# Office365 Manager

现代化的 Microsoft 365 / Office 365 多租户管理与批量运维平台（`v2.6.3`），基于 **FastAPI + React 18 + TypeScript + Tailwind CSS** 构建，前后端打包为单容器多架构镜像（`linux/amd64` / `linux/arm64`）。

> 兼容原版 `office365-manager` 的 `config.json` 与 4 列 CSV 凭证一键导入，自动忽略旧密码哈希并使用 Fernet 加密存储租户密钥。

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
- GHCR：`ghcr.io/saitomikuya/office365-manager:latest`（同时提供 `:2.6.3`、`:2.6` 标签）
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

## 所需 Microsoft Entra 应用权限

在 Entra 管理中心注册应用并添加以下应用程序权限（授予**管理员同意**）：

- `User.ReadWrite.All`
- `Directory.ReadWrite.All`
- `RoleManagement.ReadWrite.Directory`
- `User.EnableDisableAccount.All`（可选）
- `User.PasswordProfile.ReadWrite.All`（可选）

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
