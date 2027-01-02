# Office365 Manager

在一个管理台中维护多个 Microsoft 365 组织，支持国际版与世纪互联。v2.9.4 使用 FastAPI、React 18、TypeScript 和 SQLite，提供 Linux amd64 与 arm64 单容器镜像。

[版本变更与升级检查](docs/v2.9.4.md) · [Docker Hub](https://hub.docker.com/r/saitomikuya/office365-manager) · [GitHub Releases](https://github.com/saitomikuya/office365-manager/releases)

## 从这里开始

1. 首次使用时，选择「接入第一个组织」，手动填写或预览导入 CSV / JSON。完成后检测连接和权限。常用组织可以固定到侧栏。
2. 工作台展示用户总数、上次核对时间与各组织订阅余量，保留上次已知概况并支持单卡或一键「刷新全部」。需要同时同步概况与检测权限时，在「更多操作」中选择「同步全部组织」。
3. 在「用户管理」搜索账号，编辑个人资料、直接分配的许可和目录角色。选中用户后可以批量操作。超过 20 人的写入进入任务向导。
4. 在「自助注册」配置组织、域名、默认许可与注册码，支持对已用完的共享注册码在入口总额度内追加名额。先在设置中配置 Turnstile，再开放入口。遇到待核实记录，先检查账号和许可。
5. 在「设置」调整首次登录改密策略、SKU 映射与许可预警。审计日志可按条件完整导出。

## 日常操作

- **组织**　按名称、域名、备注或 ID 搜索。默认每页 25 条。可见的过期概况优先更新用户数和许可余量。角色、地区和续订保留上次核对时间。
- **用户**　支持按角色、域名和启用状态筛选。先用前缀搜索，找不到时可扩大搜索。支持导出所选、本页或全部匹配用户。
- **批量任务**　支持规则创建、CSV 创建、删除、重置密码、许可变更和启停账号。可暂停、继续或终止。重试会跳过待核实项。服务重启后，请在任务详情查看已处理的步骤，核对结果后再继续。
- **删除保护**　管理员身份或角色无法确认时停止删除。删除名单需复核，回收站中的永久清除需单独确认。
- **备份与密码**　普通组织清单不含密钥。「迁移备份」和任务密码导出均需重新验证管理员身份。迁移备份含明文应用密钥，请加密保存并限制访问。

## 界面预览

以下截图均来自隔离环境，组织、账号和任务为虚构示例。

| 工作台（深色） | 工作台（浅色） |
| :---: | :---: |
| ![工作台深色](docs/screenshots/dashboard-dark.png) | ![工作台浅色](docs/screenshots/dashboard-light.png) |

| 用户管理 | 用户详情与许可 |
| :---: | :---: |
| ![用户管理](docs/screenshots/users.png) | ![用户详情与许可](docs/screenshots/user-drawer.png) |

| 批量任务中心 | 组织管理 |
| :---: | :---: |
| ![批量任务中心](docs/screenshots/batch-tasks.png) | ![组织管理](docs/screenshots/organizations.png) |

| 自助注册 | 注册记录 |
| :---: | :---: |
| ![自助注册](docs/screenshots/registration.png) | ![注册记录](docs/screenshots/registration-records.png) |

| 手机组织页 | 手机用户页 | 手机注册记录 |
| :---: | :---: | :---: |
| ![手机组织页](docs/screenshots/organizations-mobile.png) | ![手机用户页](docs/screenshots/users-mobile.png) | ![手机注册记录](docs/screenshots/registration-mobile.png) |

[查看手机工作台](docs/screenshots/dashboard-mobile.png) · [查看任务详情](docs/screenshots/task-detail.png) · [查看系统设置与 SKU 映射](docs/screenshots/settings-sku.png)

## Docker Compose 部署

首次部署前请设置管理员初始密码。以下命令在 Bash 中运行，密码通过终端交互输入。

```bash
mkdir -p office365 && cd office365
curl -fsSL https://raw.githubusercontent.com/saitomikuya/office365-manager/v2.9.4/docker-compose.yml -o docker-compose.yml
read -rsp '管理员初始密码 ' ADMIN_PASSWORD && echo
ADMIN_PASSWORD="${ADMIN_PASSWORD:?初始密码不能为空}" O365_IMAGE=saitomikuya/office365-manager:2.9.4 docker compose up -d
unset ADMIN_PASSWORD
```

Compose 支持通过 `O365_IMAGE` 选择镜像。Docker Hub 仓库为 `saitomikuya/office365-manager`，默认 GHCR 仓库为 `ghcr.io/saitomikuya/office365-manager`。持久化固定版本时，将镜像完整引用写入本机 `.env` 的 `O365_IMAGE`，或在 Compose 中指定已核验的 `@sha256` 摘要。可用版本标签为 `2.9.4`、`2.9`、`latest`。

默认仅绑定 `127.0.0.1:5000`。通过 HTTPS 反向代理对外服务时，在 Compose 的环境配置中启用 `COOKIE_SECURE=true`，并按实际代理地址设置 `FORWARDED_ALLOW_IPS`。

```caddyfile
m365.example.com {
    encode zstd gzip
    reverse_proxy 127.0.0.1:5000 {
        header_up X-Real-IP {client_ip}
    }
}
```

首次初始化若使用默认账号，请在接入租户前进入「设置 → 安全」更改密码。已有数据库使用库内的账号和密码。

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

### 3. 应用密钥轮换

在密钥到期前创建新密钥，更新对应组织并检测连接和权限，确认新凭据可用后再按组织策略停用旧密钥。更新应用凭据后，旧版概况会失效。

## 本地开发

```bash
# 在仓库根目录运行
python3 -m venv backend/.venv
source backend/.venv/bin/activate
pip install -r backend/requirements-dev.txt
pytest -q backend/tests
DATA_DIR="$PWD/data" uvicorn app.main:app --app-dir backend --reload --port 5000

# 另开终端，在仓库根目录运行
cd frontend
npm ci
npm test
npm run dev
```

交互式 API 文档位于 `/docs`。
