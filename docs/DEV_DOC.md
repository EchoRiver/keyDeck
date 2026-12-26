# KeyDeck 开发文档

> **项目定位**：面向单台或多台服务器的轻量级 Web 可视化管理工具，将「密钥管理（含临时密钥生命周期）」与「受控的服务器文件浏览/编辑」收拢到浏览器中，替代高频且易出错的命令行操作。  
> **核心铁律**：**默认全局只读（Read-Only by Default）**，防止误触或误改线上配置与密钥文件。

---

## 1. 背景与目标

### 1.1 痛点
- 每次生成、查看、分发或吊销**临时密钥**都要 SSH 登录服务器敲命令行，步骤繁琐。
- 临时密钥缺乏集中视图和过期管理，容易忘记清理，形成安全隐患。
- 修改服务器配置文件（如 `.env`、服务配置、密钥相关文件）依赖 `vim`/`nano`，缺少可视化对比、备份和一键回滚，容易手滑改挂。

### 1.2 设计目标
- **一站式操作**：在 Web UI 内完成密钥生成、临时密钥签发/续期/吊销、白名单文件浏览与受控编辑。
- **防误触优先**：所有文件和敏感配置默认只读，必须显式解锁才能编辑，保存/切页/超时自动回锁。
- **可追溯、可回滚**：所有写入动作自动备份、支持 Diff 对比、支持一键回滚与完整审计日志。
- **轻量易部署**：低资源占用、少外部依赖，支持一键部署到 Linux 服务器。

---

## 2. 核心功能模块

### 2.1 密钥管理（Key Management）

采用可扩展的密钥类型模型，MVP 先覆盖最常用的 **临时密钥 / API Key / 随机 Secret / SSH 公私钥对**。

| 功能 | 说明 |
| :--- | :--- |
| 密钥列表与检索 | 按名称、类型、状态（有效/即将过期/已过期/已吊销）、标签筛选；密钥值默认掩码（如 `sk-****a9f2`）。 |
| 一键生成密钥 | 支持自定义长度/字符集（Hex、Base64URL、UUID、API Key 前缀如 `tmp_`）、SSH Ed25519/RSA 密钥对（**支持自定义密钥文件名/别名与注释**，如 `prod-deploy` 生成 `prod-deploy` 与 `prod-deploy.pub`，自动校验文件名合法性并防覆盖）；生成时支持明文一次性展示或受控查看。 |
| 临时密钥生命周期 | 创建时必填/可选过期时间（15m / 1h / 24h / 7d / 30d / 自定义时间）；支持到期自动标记失效（及可选的自动移除/写入目标文件钩子）。 |
| 快捷操作 | 一键复制、导出/下载（如 `.pem`/`.pub`/`.env` 片段）、延长有效期（续期）、一键吊销/作废、软删除。 |
| 关联同步（可选） | 支持将有效密钥按模板同步到指定服务器文件（如 `.env` 或 `authorized_keys`），写入前走与文件编辑相同的备份与 Diff 流程。 |
| 备注与用途 | 记录创建人、用途说明、关联服务/环境标签，避免“不知道这个 Key 是干嘛的”。 |
| **本地密钥管理** | 扫描并管理本机 SSH 密钥目录（Windows 默认 `%USERPROFILE%\.ssh`，Linux 默认 `~/.ssh`）：展示本地私钥/公钥文件（`id_ed25519`、`id_rsa`、`*.pub`）、指纹、算法、注释与修改时间；支持**新建本地密钥对、导入托管库、复制公钥、修改/备份与删除**（同样默认只读，修改/删除需先解锁编辑）。 |

### 2.2 服务器文件浏览与编辑（默认只读）

| 功能 | 说明 |
| :--- | :--- |
| 目录白名单沙箱 | 仅允许访问配置文件中声明的白名单目录（如 `/etc/app`、`/opt/configs`），严格拦截 `../` 路径穿越与越权软链接。 |
| 文件树与预览 | 浏览目录树、搜索文件名、查看文件元数据（大小、权限 `chmod`、修改时间、SHA-256 校验和）。 |
| **默认只读模式** | 打开任何文件默认锁定为**只读视图**（语法高亮、行号、搜索、折叠），输入框完全禁用，从交互层杜绝误触。 |
| **显式解锁编辑** | 点击「解锁编辑」按钮（支持配置是否需要二次确认或重新输入密码/TOTP），后端签发短期 `edit_lock` 令牌后前端切入编辑态。 |
| **自动回锁机制** | 出现以下任一情况立即退出编辑态并回锁：<br>1. 保存成功或点击「取消/锁定」<br>2. 切换文件或关闭/刷新标签页<br>3. 无操作超时（默认 5 分钟，可配置）<br>4. 用户手动触发全局只读开关 |
| 保存前 Diff 预览 | 点击保存时强制弹出变更对比（Unified/Split Diff），确认改动无误后再提交写入。 |
| 原子写入与并发冲突检测 | 保存时校验文件当前 SHA-256；若期间被命令行或其他人修改，提示冲突并拒绝静默覆盖。写入采用「同目录临时文件 + `sync_all` + `persist` 原子替换」（兼容 Windows 文件占用/替换语义与 Linux `rename`），尽量保留原文件权限。 |
| 自动备份与一键回滚 | 每次写入前自动备份原文件至受控备份目录（含时间戳、操作人、备注、哈希），支持查看任意历史版本并一键回滚（回滚前同样备份当前版本）。 |
| 新建/重命名/删除（默认关闭） | 需在编辑解锁状态下且显式开启相关权限才可执行，删除优先进入回收站而非直接 `rm`。 |

### 2.3 服务器连接信息与一键复制

| 功能 | 说明 |
| :--- | :--- |
| 服务器档案管理 | 维护服务器名称、环境标签（prod/staging/dev）、主机/IP、端口、用户名、**多方式登录配置**（支持**密钥登录 / 密码登录 / 密钥优先 + 密码回退**，可关联托管密钥、本机私钥路径或加密保存的密码）、跳板机（`ProxyJump`）、常用工作目录与备注。 |
| 远程服务器自定义生成密钥 | 针对已配置的远程服务器，支持**自定义生成 SSH 密钥对**：可自定义密钥文件名/别名、存放目录（默认 `~/.ssh`）、算法（`ed25519` / `rsa`）、RSA 位数（`2048` / `4096`）、注释（`comment`）、可选口令（passphrase）及过期备注；可选是否同时追加到 `authorized_keys` 或同步登记到托管库（需解锁编辑、默认禁止覆盖已有文件、记录审计日志）。 |
| **自动识别远程服务器密钥** | 连接远程服务器后自动**只读扫描**两类内容（**绝不自动回传私钥明文**）：<br>1. **`~/.ssh/` 密钥文件**：自动识别文件名、算法（`ed25519` / `rsa`）、指纹、注释与修改时间；<br>2. **`authorized_keys` 授权公钥列表**：解析每条允许登录的公钥，自动与本地/托管临时密钥指纹比对，一眼看清哪些临时密钥仍留在服务器上、是否过期，并支持解锁后一键移除。 |
| **服务器 SSH 配置选项化修改（禁直接改代码，防锁死）** | 通过**纯表单选项（单选/下拉/开关）**修改远程服务器的 `/etc/ssh/sshd_config`，**不向用户开放直接编辑代码**，避免手改配置出错（且同样**默认只读锁定**，解锁后才可切换选项）：<br>- 常用选项：登录方式策略（仅密钥 / 仅密码 / 密钥+密码）、`PermitRootLogin`（允许 / 仅密钥 / 禁止）、`KbdInteractiveAuthentication`（开 / 关）、监听端口 `Port`<br>- 后端按结构化字段精确更新对应指令，保留其余配置原样；保存前展示**文字版变更摘要**（如 `密码登录：开启 → 关闭`）<br>- **防锁死保护**：应用前强制自动备份并执行 `sshd -t` 语法校验；若准备关闭密码登录但未检测到有效公钥时弹出高危拦截提示；支持可选执行 `reload sshd` 与一键回滚 |
| **一键复制多种格式** | 在列表行或详情页提供一键复制下拉菜单：<br>1. **SSH 命令**：如 `ssh -i "<key_path>" -p 22 root@1.2.3.4`（Windows PowerShell / CMD / Bash 兼容引号）<br>2. **SSH Config 片段**：直接粘贴到 `~/.ssh/config`（含 `Host`、`HostName`、`User`、`Port`、`IdentityFile`）<br>3. **SCP / SFTP 命令模板**：快速上传下载文件<br>4. **连接摘要**：整理好的多行文本（地址/端口/用户/备注/有效期），方便临时发给协作人 |
| 敏感信息保护 | 默认**不**在复制摘要中包含明文密码或私钥内容；如关联临时密钥，可提示密钥过期时间。显式复制密码/私钥时需二次确认并写入审计日志。 |
| 默认只读防误触 | 服务器连接信息同样遵循**默认只读**规则，列表和详情页只能查看与一键复制，修改/删除需先点击「解锁编辑」。 |

### 2.4 效率与顺手度增强

| 功能 | 说明 |
| :--- | :--- |
| **一键测试连接** | 配完服务器或修改登录策略后一键测试连通性，展示耗时、命中的认证方式（密钥/密码），并将常见 SSH 错误翻译成人话提示（如公钥未下发、私钥不匹配、端口超时）。 |
| **公钥一键下发（替代 `ssh-copy-id`）** | 针对 Windows 缺少 `ssh-copy-id` 的痛点，选择本地/托管密钥与目标服务器后一键将 `.pub` 追加到远程 `authorized_keys`（自动去重并校验 `700`/`600` 权限，需解锁编辑）。 |
| **临时密钥到期提醒与一键清理** | 首页醒目提示「即将过期 / 已过期」的临时密钥；支持一键「吊销并从服务器移除」，自动清理对应的 `authorized_keys` 条目并记录审计日志。 |
| **一键打开本地终端** | 在服务器卡片上提供「打开终端」按钮，直接拉起 Windows Terminal / PowerShell 并带上目标连接参数（遵循本机白名单校验，防止命令注入）。 |
| **自定义复制模板** | 支持预设多套复制模板（如「Windows PowerShell」「Linux Bash」「协作群摘要（无密码）」），一键复制即得对应格式。 |
| **全局搜索（`Ctrl+K`）** | 快速搜索服务器名称/IP、密钥名称、标签或文件，回车直接复制 SSH 命令或跳转详情。 |
| **导入现有 `ssh/config`** | 扫描 `%USERPROFILE%\.ssh\config`（Linux 为 `~/.ssh/config`），一键解析并导入现有服务器清单，免去逐台手工录入。 |
| **配置变更验证窗口（倒计时）** | 改完 `sshd_config` 后立即弹出醒目提醒：“请在新终端验证能连上再点确认”，并启动可配置倒计时（如 120 秒）；确认后锁定生效，超时未确认时**高亮引导一键回滚**（彻底杜绝把自己锁在门外）。 |
| **快捷命令片段（Snippets，类 Termius）** | 保存常用运维命令（如查日志、看磁盘/端口、重启服务、部署脚本），支持分类标签、变量占位符（如 `{{service}}`）与风险分级（`只读安全` / `普通变更` / `高危`）：<br>- 支持在单台或多台服务器上**一键执行**，实时回显输出、退出码与耗时<br>- **默认只读保护**：新增/修改/删除 Snippet 需先「解锁编辑」；`高危`命令执行前弹窗确认**目标服务器 + 展开后的完整命令**并可选校验 `X-Edit-Lock-Token`；全程写入审计日志 |
| **一键备份与加密导出** | 支持将整套数据（服务器清单 + 托管密钥密文及元数据 + 分组置顶与复制模板）导出为口令加密的单文件备份包；换新 Windows 电脑时导入即可恢复使用。 |
| **服务器分组与置顶收藏** | 支持按项目/环境分组管理，并把天天连的 3~5 台常用服务器**置顶收藏**固定在列表顶部。 |

### 2.5 安全与防误触机制

1. **只读优先策略**
   - 前端：编辑器默认 `readOnly: true`，只读态视觉上有明确状态徽章（如绿色/灰色 `只读锁定`），编辑态显示醒目提示条（如琥珀色 `编辑中 · 剩余 04:32 自动锁定`）。
   - 后端：**双层校验**。所有写接口（保存文件、删除、吊销密钥等）除登录态外，文件写接口必须携带有效的 `edit_lock` 令牌；只靠前端改状态无法绕过只读保护。
2. **敏感信息保护**
   - 密钥明文落盘前采用 AES-256-GCM 加密存储（主密钥通过环境变量 `MASTER_KEY` 注入，不硬编码）。
   - 列表接口与审计日志中绝不记录完整密钥明文，仅记录指纹/前缀/后四位。
3. **身份认证与访问控制**
   - 面板登录支持**多种方式**：用户名 + 密码（Argon2 哈希）、可选 TOTP 二次验证，或基于管理密钥/Token 的登录方式。
   - Session Cookie 设置 `HttpOnly`、`SameSite=Strict`、`Secure`（HTTPS 下）。
   - 连续登录失败限流保护。
4. **路径与权限安全（兼容 Windows / Linux）**
   - 所有文件路径先经过规范化与真实路径解析（Rust `std::fs::canonicalize`，注意 Windows 下盘符、`\\?\` 前缀、大小写不敏感以及 junction/符号链接），再校验是否位于白名单根路径内。
   - Windows 与 Linux 权限模型不同：展示时兼容平台元数据（Windows 不强依赖 `chmod`/`chown`），编辑写入时尽量保留原文件属性。
   - 限制单文件在线编辑大小上限（如默认 `2 MB`），防止误开大日志拖垮服务或浏览器。
   - 禁止在浏览器内直接编辑二进制文件，仅提供元数据展示或受控下载。
5. **操作审计日志**
   - 记录所有关键操作：登录/登出、查看明文密钥、生成/续期/吊销密钥、解锁编辑、保存/回滚文件。
   - 字段包含：时间、操作人、来源 IP、动作类型、目标对象、结果（成功/失败）、变更摘要（文件保存存 Diff 哈希/行数变化）。

---

## 3. 推荐技术架构

### 3.1 技术选型（已确定：Rust + React 单二进制部署）

| 层级 | 选型 | 理由 |
| :--- | :--- | :--- |
| **后端** | Rust（`axum` + `tokio`） | 内存安全、性能与占用极佳（~10MB 级别），Windows 下可编译为单个 `.exe` 直接运行，零外部运行环境依赖。 |
| **前端** | React + Vite + TypeScript + Tailwind CSS | 开发效率高，通过 `rust-embed` 直接打包进后端二进制。 |
| **编辑器组件** | CodeMirror 6（推荐）或 Monaco Editor | 原生支持 `readOnly` 只读切换、语法高亮、Diff 对比视图（CodeMirror 更轻量）。 |
| **存储** | SQLite（`sqlx` + `sqlite`） | 零外部数据库依赖，备份只需拷贝单个 db 文件。 |
| **加密与密钥生成** | 纯 Rust：`aes-gcm`、`argon2`、`ssh-key`、`rand` | 避开 OpenSSL / C 编译依赖，在 Windows 上构建更顺畅。 |
| **文件原子写入** | `tempfile` + `sha2` | 统一兼容 Windows 与 Linux 的同目录临时文件原子替换和哈希校验。 |
| **定时任务** | `tokio::time::interval` 后台任务 | 自动扫描过期临时密钥并更新状态/触发通知或清理钩子。 |

### 3.2 Windows 优先与跨平台注意事项

- 路径统一使用 `std::path::Path` / `PathBuf` 处理，白名单比较前去除 Windows `\\?\` 长路径前缀，并在 Windows 上做大小写无关前缀匹配。
- 文件保存避免假设 Linux 独有语义（如 `chown`/`chmod`、`rename` 覆盖已打开文件），写入失败时返回清晰的占用/权限错误提示。
- 开发机为 Windows 时，优先纯 Rust 依赖，减少对额外 C/OpenSSL 工具链的依赖；若后续需部署到 Linux，可使用 Docker 或 `x86_64-unknown-linux-musl` 目标交叉编译。

### 3.3 系统结构

```text
浏览器（Web UI）
  │  HTTP / HTTPS (Cookie Session + Edit-Lock Token)
  ▼
KeyDeck 服务（Rust 单可执行文件：Windows .exe / Linux 二进制）
  ├── Auth & Edit-Lock 中间件（Axum Layer，全局只读拦截）
  ├── Key Service（生成 / aes-gcm 加密存储 / 临时过期调度 / 导出）
  ├── File Service（白名单沙箱 / tempfile 原子写入 / SHA-256 冲突检测 / 自动备份 / 回滚）
  ├── Audit Service（结构化审计日志）
  ├── SQLite（元数据、密钥密文、备份索引、审计日志）
  └── 本机白名单目录（只读查看 / 解锁后受控写入）
```

---

## 4. 数据模型设计（SQLite）

### 4.1 `users`（管理员账号）
| 字段 | 类型 | 说明 |
| :--- | :--- | :--- |
| `id` | INTEGER PK | 用户 ID |
| `username` | TEXT UNIQUE | 登录名 |
| `password_hash` | TEXT | Argon2id / bcrypt 哈希 |
| `totp_secret_enc` | TEXT NULL | 加密后的 TOTP 密钥 |
| `created_at` | DATETIME | 创建时间 |

### 4.2 `keys`（密钥主表）
| 字段 | 类型 | 说明 |
| :--- | :--- | :--- |
| `id` | TEXT PK | UUID |
| `name` | TEXT | 密钥名称/用途标识 |
| `key_type` | TEXT | `api_key` / `secret` / `ssh_ed25519` / `ssh_rsa` |
| `is_temporary` | BOOLEAN | 是否为临时密钥 |
| `secret_enc` | TEXT | AES-256-GCM 加密后的私钥/密钥内容 |
| `public_content` | TEXT NULL | 公钥内容（如 SSH `.pub`） |
| `masked_preview` | TEXT | 脱敏预览（如 `tmp_****9a2c`） |
| `fingerprint` | TEXT | SHA-256 指纹（用于检索与审计） |
| `status` | TEXT | `active` / `expired` / `revoked` |
| `expires_at` | DATETIME NULL | 过期时间（NULL 为永不过期） |
| `tags` | TEXT | JSON 数组标签 |
| `note` | TEXT | 备注 |
| `created_by` | INTEGER | 创建人 ID |
| `created_at` | DATETIME | 创建时间 |
| `updated_at` | DATETIME | 更新时间 |
| `revoked_at` | DATETIME NULL | 吊销时间 |

### 4.3 `file_backups`（文件备份记录）
| 字段 | 类型 | 说明 |
| :--- | :--- | :--- |
| `id` | TEXT PK | UUID |
| `file_path` | TEXT | 规范化后的原始文件绝对路径 |
| `backup_path` | TEXT | 备份文件存放路径 |
| `sha256_before` | TEXT | 修改前 SHA-256 |
| `sha256_after` | TEXT | 修改后 SHA-256 |
| `size_bytes` | INTEGER | 备份文件大小 |
| `operator_id` | INTEGER | 操作人 ID |
| `reason` | TEXT | 修改备注/来源（`manual_edit` / `rollback` / `key_sync`） |
| `created_at` | DATETIME | 备份时间 |

### 4.4 `edit_locks`（编辑解锁令牌）
| 字段 | 类型 | 说明 |
| :--- | :--- | :--- |
| `token` | TEXT PK | 随机高熵令牌 |
| `user_id` | INTEGER | 持有者 |
| `scope` | TEXT | 锁定范围（单文件路径或白名单根路径） |
| `expires_at` | DATETIME | 过期时间（默认 5 分钟，可续期/主动释放） |
| `created_at` | DATETIME | 创建时间 |

### 4.5 `audit_logs`（审计日志）
| 字段 | 类型 | 说明 |
| :--- | :--- | :--- |
| `id` | INTEGER PK | 日志 ID |
| `user_id` | INTEGER NULL | 操作人 |
| `ip` | TEXT | 来源 IP |
| `action` | TEXT | 动作（如 `key.create`, `key.reveal`, `key.revoke`, `file.unlock`, `file.save`, `file.rollback`） |
| `target` | TEXT | 目标对象（脱敏后的名称或文件路径） |
| `status` | TEXT | `success` / `denied` / `error` |
| `detail` | TEXT | JSON 摘要（严禁包含密钥明文） |
| `created_at` | DATETIME | 时间戳 |

### 4.6 `servers`（服务器连接档案）
| 字段 | 类型 | 说明 |
| :--- | :--- | :--- |
| `id` | TEXT PK | UUID |
| `name` | TEXT | 服务器名称/别名 |
| `env` | TEXT | 环境标签（`prod` / `staging` / `dev`） |
| `host` | TEXT | IP 或域名 |
| `port` | INTEGER | SSH 端口（默认 22） |
| `username` | TEXT | 登录用户名 |
| `auth_type` | TEXT | `key` / `password` / `key_and_password`（支持密钥/密码多方式登录） |
| `key_id` | TEXT NULL | 关联的 `keys.id`（可选） |
| `identity_file_path` | TEXT NULL | 本机私钥路径（如 `%USERPROFILE%\.ssh\id_ed25519`，用于生成 `ssh -i` 命令） |
| `password_enc` | TEXT NULL | AES-256-GCM 加密后的登录密码（默认掩码，显式查看/复制需记录审计日志） |
| `proxy_jump` | TEXT NULL | 跳板机配置（可选） |
| `default_dir` | TEXT NULL | 常用目录 |
| `group_name` | TEXT NULL | 分组名称（如 `核心生产` / `测试环境`） |
| `is_pinned` | BOOLEAN | 是否置顶收藏（默认 `false`） |
| `note` | TEXT | 备注 |
| `created_at` | DATETIME | 创建时间 |
| `updated_at` | DATETIME | 更新时间 |

### 4.7 `snippets`（快捷命令片段）
| 字段 | 类型 | 说明 |
| :--- | :--- | :--- |
| `id` | TEXT PK | UUID |
| `name` | TEXT | 命令名称（如 `查看 Nginx 错误日志`） |
| `category` | TEXT | 分类/标签（如 `日志` / `巡检` / `部署` / `重启`） |
| `command` | TEXT | 命令模板（支持 `{{var}}` 占位符） |
| `risk_level` | TEXT | `safe`（只读查询）/ `caution`（普通变更）/ `danger`（高危） |
| `description` | TEXT NULL | 说明/用途备注 |
| `created_at` | DATETIME | 创建时间 |
| `updated_at` | DATETIME | 更新时间 |

---

## 5. 核心 API 接口设计

统一前缀 `/api/v1`，除登录接口外均需认证 Cookie；文件写入类接口必须携带请求头 `X-Edit-Lock-Token`。

### 5.1 认证与编辑锁
- `POST /api/v1/auth/login` — 登录
- `POST /api/v1/auth/logout` — 登出并释放该会话的所有编辑锁
- `GET /api/v1/auth/me` — 获取当前用户信息与全局配置（如只读超时时间）
- `POST /api/v1/edit-locks` — **解锁编辑**（请求体 `{ scope, ttl_seconds? }`，返回 `{ token, expires_at }`）
- `DELETE /api/v1/edit-locks/{token}` — 主动回锁
- `POST /api/v1/edit-locks/{token}/heartbeat` — 编辑中续期（可选）

### 5.2 密钥管理
- `GET /api/v1/keys` — 列表与筛选（默认掩码，不返回明文）
- `POST /api/v1/keys` — 生成新密钥/临时密钥
- `GET /api/v1/keys/{id}` — 获取密钥详情（掩码态）
- `POST /api/v1/keys/{id}/reveal` — 显式查看明文（记录高危审计日志，前端倒计时隐藏）
- `POST /api/v1/keys/{id}/extend` — 临时密钥续期
- `POST /api/v1/keys/{id}/revoke` — 一键吊销
- `GET /api/v1/keys/{id}/download` — 下载密钥文件（记录审计日志）
- `GET /api/v1/local-keys` — 扫描并列出本机密钥目录（如 `%USERPROFILE%\.ssh`）中的密钥文件元数据与公钥
- `POST /api/v1/local-keys/generate` — 在本机密钥目录生成新 SSH 密钥对（需 `X-Edit-Lock-Token`；支持自定义文件名 `name`、算法 `ed25519|rsa`、注释 `comment` 与可选口令，后端校验文件名安全且默认禁止覆盖已有文件）
- `POST /api/v1/local-keys/import` — 将本机密钥导入托管库（需 `X-Edit-Lock-Token`）
- `DELETE /api/v1/local-keys` — 删除指定本机密钥文件（需 `X-Edit-Lock-Token`，先备份再移入回收站）

### 5.3 服务器文件（默认只读）
- `GET /api/v1/files/roots` — 获取允许访问的白名单目录列表
- `GET /api/v1/files/tree?root=...&path=...` — 浏览目录结构
- `GET /api/v1/files/content?path=...` — 只读获取文件内容、元数据与 `sha256`
- `POST /api/v1/files/diff` — 预览修改前后的 Diff（不落盘）
- `PUT /api/v1/files/content` — **保存文件**（需 `X-Edit-Lock-Token`；校验 `expected_sha256`；先备份后原子写入）
- `GET /api/v1/files/backups?path=...` — 获取某文件的历史备份列表
- `POST /api/v1/files/rollback` — **回滚文件**（需 `X-Edit-Lock-Token`；回滚前同样备份当前版本）

### 5.4 服务器连接信息
- `GET /api/v1/servers` — 列表与筛选（只读，不返回明文密码/私钥）
- `GET /api/v1/servers/{id}/copy?format=ssh|config|scp|summary` — 生成并一键复制对应格式的连接信息（如包含敏感字段需显式确认并记录审计日志）
- `POST /api/v1/servers` — 新增服务器档案（需 `X-Edit-Lock-Token`）
- `PUT /api/v1/servers/{id}` — 修改服务器档案（需 `X-Edit-Lock-Token`）
- `POST /api/v1/servers/{id}/test` — 一键测试服务器连通性与认证方式（返回耗时与中文错误提示）
- `POST /api/v1/servers/{id}/deploy-key` — 一键下发指定公钥到远程 `authorized_keys`（需 `X-Edit-Lock-Token`；自动去重与权限校验）
- `POST /api/v1/servers/{id}/open-terminal` — 安全拉起本机 Windows Terminal / PowerShell 连接该服务器
- `POST /api/v1/servers/import-ssh-config` — 扫描并导入本机 `~/.ssh/config` 中的服务器条目（需 `X-Edit-Lock-Token`）
- `GET /api/v1/servers/{id}/keys` — 自动只读扫描远程服务器 `~/.ssh/` 密钥元数据与 `authorized_keys` 授权公钥列表（绝不回传私钥明文，并自动关联匹配本地/托管密钥指纹）
- `DELETE /api/v1/servers/{id}/authorized-keys/{fingerprint}` — 从远程 `authorized_keys` 移除指定公钥（需 `X-Edit-Lock-Token`，先备份再原子替换）
- `POST /api/v1/servers/{id}/keys/generate` — 在指定远程服务器上自定义生成 SSH 密钥对（需 `X-Edit-Lock-Token`；支持 `name`、`target_dir`、`algorithm: ed25519|rsa`、`bits`、`comment`、`passphrase?`、`append_authorized_keys?`；默认禁止覆盖已有文件并记录审计日志）
- `GET /api/v1/servers/{id}/ssh-config` — 只读获取远程服务器 SSH 登录策略的结构化选项（密钥登录/密码登录/Root 策略/端口等）
- `POST /api/v1/servers/{id}/ssh-config/preview` — 预览选项变更摘要（如 `密码登录：开启 → 关闭`，不落盘、不下发代码编辑）
- `PUT /api/v1/servers/{id}/ssh-config` — 按结构化选项更新远程服务器 `sshd_config`（需 `X-Edit-Lock-Token`；仅精确替换对应字段 + 自动备份 + `sshd -t` 校验 + 原子写入，返回验证窗口过期时间，支持可选 `reload_sshd`）
- `POST /api/v1/servers/{id}/ssh-config/confirm` — 在验证窗口内确认新终端连接正常，结束倒计时并正式锁定生效
- `POST /api/v1/servers/{id}/ssh-config/rollback` — 回滚至变更前备份（验证窗口超时或连接失败时一键恢复）
- `PATCH /api/v1/servers/{id}/pin` — 置顶/取消置顶常用服务器（及更新分组）
- `DELETE /api/v1/servers/{id}` — 删除服务器档案（需 `X-Edit-Lock-Token`）

### 5.5 快捷命令片段（Snippets）
- `GET /api/v1/snippets` — 列表与按分类/关键词筛选（只读）
- `POST /api/v1/snippets` — 新增命令片段（需 `X-Edit-Lock-Token`）
- `PUT /api/v1/snippets/{id}` — 修改命令片段（需 `X-Edit-Lock-Token`）
- `DELETE /api/v1/snippets/{id}` — 删除命令片段（需 `X-Edit-Lock-Token`）
- `POST /api/v1/snippets/{id}/run` — 在指定单台/多台服务器上执行命令（支持传入变量值；`danger` 级别需 `X-Edit-Lock-Token` 与二次确认，返回输出、退出码与耗时并记录审计日志）

### 5.6 审计日志与备份迁移
- `GET /api/v1/audit-logs` — 分页查询与按动作/时间/对象筛选
- `POST /api/v1/backup/export` — 一键导出加密备份包（需用户设定备份口令，包含服务器清单 + 托管密钥元数据与密文）
- `POST /api/v1/backup/import` — 导入加密备份包（需 `X-Edit-Lock-Token` 与解密口令，校验完整性后合并/恢复）

---

## 6. 建议项目目录结构

```text
KeyDeck/
├── Cargo.toml                  # Rust 后端依赖与编译配置
├── src/
│   ├── main.rs                 # 服务入口、配置加载、优雅退出、内嵌静态资源
│   ├── config.rs               # 配置文件解析（白名单目录、监听端口、只读超时等）
│   ├── db.rs                   # SQLite 连接池与建表迁移
│   ├── crypto.rs               # AES-256-GCM 加解密、Argon2 密码哈希、密钥生成器
│   ├── auth.rs                 # 登录、Session、Edit-Lock 令牌管理与中间件
│   ├── keys.rs                 # 密钥生命周期与 tokio 过期调度
│   ├── files.rs                # Windows/Linux 白名单沙箱、原子写入、冲突检测、备份与回滚
│   ├── audit.rs                # 审计日志写入与查询
│   └── api/                    # Axum 路由与 Handler
├── migrations/                 # SQLite SQL 迁移脚本
├── web/                        # React + Vite + TS + Tailwind 前端
│   ├── src/
│   │   ├── pages/              # Login, KeysPage, FilesPage, AuditPage, SettingsPage
│   │   ├── components/         # ReadOnlyBanner, EditUnlockDialog, DiffModal, KeyRevealModal
│   │   └── lib/                # API 客户端、自动回锁 hook
│   └── package.json
├── configs/config.example.yaml # 示例配置
└── docs/DEV_DOC.md             # 本文档
```

---

## 7. 配置示例（`config.example.yaml`）

```yaml
server:
  listen: "127.0.0.1:8080"      # 建议前置 Nginx/Caddy 做 HTTPS 反代
  session_ttl_hours: 12

security:
  master_key_env: "KEY_MANAGER_MASTER_KEY"
  default_read_only: true       # 启动与打开任意页面默认只读
  edit_lock_ttl_seconds: 300    # 解锁编辑后默认 5 分钟无操作自动回锁
  require_confirm_on_unlock: true
  max_edit_file_bytes: 2097152  # 单文件最大 2MB

files:
  backup_dir: "./data/backups"
  max_backups_per_file: 30
  allowed_roots:
    - name: "应用配置"
      path: "/etc/myapp"
      read_only: false          # 允许显式解锁后编辑
    - name: "SSH 目录"
      path: "/root/.ssh"
      read_only: true           # 强制永只读示例（按需开启）
```

---

## 8. 分阶段开发里程碑

### Phase 1：MVP（可用闭环）
- [ ] 项目脚手架搭建（Rust `axum` 后端 + SQLite + React/Vite 前端）
- [ ] 管理员登录与 Session 认证
- [ ] 密钥管理：随机 Secret / API Key / 临时密钥生成、掩码列表、显式查看、过期自动标记、续期、吊销；**本机密钥目录（`%USERPROFILE%\.ssh`）扫描、新建、导入与受控管理**
- [ ] 服务器连接信息：支持**密钥/密码多方式登录**配置（密码加密存储、默认只读、解锁后编辑）、分组置顶、一键复制（含自定义模板：PowerShell / Bash / Config / 摘要）、导入 `~/.ssh/config` 与一键打开终端
- [ ] 文件管理：白名单浏览、**默认只读视图**、显式解锁编辑（含后端 `edit_lock` 校验）、自动回锁、保存前 Diff、原子写入与自动备份/回滚
- [ ] 全局搜索（`Ctrl+K`）与首页临时密钥到期提醒
- [ ] 基础审计日志页面

### Phase 2：安全性与体验增强
- [ ] SSH Ed25519 / RSA 密钥对生成与 `.pub` 预览/下载
- [ ] 一键测试服务器连接（含中文错误诊断）与公钥一键下发（替代 `ssh-copy-id`）
- [ ] 临时密钥一键「吊销并从服务器移除」
- [ ] 远程服务器密钥自动扫描（只读识别 `~/.ssh/` 密钥元数据与 `authorized_keys` 授权公钥、指纹比对及一键移除）
- [ ] 快捷命令片段（Snippets，类 Termius）：分类管理、变量占位符、风险分级、单台/多台一键执行与结果回显
- [ ] 远程服务器自定义生成 SSH 密钥对（自定义名字、目录、算法/位数、注释、口令、可选追加 `authorized_keys`）
- [ ] 远程服务器 `sshd_config` 选项化配置（纯下拉/开关选择，禁直接改代码；切换密钥登录 / 密码登录 / Root 策略、默认只读、`sshd -t` 校验、防锁死提示、验证窗口提醒、自动备份与回滚）
- [ ] 加密备份包导出与导入（换机迁移）
- [ ] 密钥与服务器文件模板同步（如受控写入 `.env` 或 `authorized_keys`）
- [ ] TOTP 二次验证、解锁编辑时可选二次验密
- [ ] 到期前提醒（Webhook / 邮件 / 钉钉通知）

### Phase 3：多机与运维扩展（按需）
- [ ] 多服务器纳管（通过 SSH Agent / 独立部署密钥连远程主机，统一管理多机密钥与配置）
- [ ] 密钥定时自动轮换策略
- [ ] 角色权限细化（只读审计员 vs 管理员）

---

## 9. 验收标准（MVP）

1. 未登录无法访问任何 API；无有效 `X-Edit-Lock-Token` 时，即使直接调用 `PUT /api/v1/files/content` 也必须返回 `403`。
2. 打开任意文件默认只读且不可输入；解锁编辑后，保存/切换文件/超时均能自动恢复只读。
3. 尝试通过 `../` 或符号链接访问白名单外文件必须被后端拒绝并记录审计日志。
4. 文件被外部修改后再保存必须触发 SHA-256 冲突拦截，不发生静默覆盖；每次成功写入都能找到备份并成功回滚。
5. 临时密钥到达过期时间后自动变为 `expired` 状态，列表默认掩码，日志中无明文泄漏。

---

## 10. 开工前待确认项

1. **首版密钥类型**：先覆盖 `API Key / 随机 Secret / SSH 密钥对`，还是有特定格式要求（如 TLS 证书、GPG、特定业务前缀）？
2. **管理范围**：首版仅管理**本机文件（Windows）**，还是需要直接支持**远程多台服务器**（SSH 连接）？
3. **部署方式**：Windows 本机 `.exe` 直接运行、后台服务，还是后续也要同步部署到 Linux（Docker / `linux-musl`）？
