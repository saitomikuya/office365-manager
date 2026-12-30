# Office365 Manager

现代化的 Microsoft 365 / Office 365 多租户管理与批量运维平台（`v2.7.10`），基于 **FastAPI + React 18 + TypeScript + Tailwind CSS** 构建，前后端打包为单容器多架构镜像（`linux/amd64` / `linux/arm64`）。

> 兼容原版 `office365-manager` 的 `config.json` 与 4 列 CSV 凭证一键导入，自动忽略旧密码哈希并使用 Fernet 加密存储租户密钥。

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
- GHCR：`ghcr.io/saitomikuya/office365-manager:latest`（同时提供 `:2.7.10`、`:2.7` 标签）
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
