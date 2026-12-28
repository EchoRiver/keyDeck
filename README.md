# KeyDeck

面向 Windows 的 SSH 桌面客户端。把常用主机、分屏终端、SFTP 传输和端口转发放在同一个工作台里。主机配置和操作记录保存在本机。

[下载正式版](https://github.com/EchoRiver/keyDeck/releases) · [使用说明书](docs/使用说明书.md) · [查看构建进度](https://github.com/EchoRiver/keyDeck/actions/workflows/windows-release.yml) · [Windows 验收说明](docs/Windows-RC.md)

![KeyDeck 主机工作台，展示按环境和分组筛选的模拟主机](docs/screenshots/hosts.png)

## 安装与更新

Windows x64 需要 WebView2 Runtime 和 Windows OpenSSH 客户端。打开上方发布页选择对应安装包（以 `v0.1.7` 为例）：

| 文件 | 用途 |
| --- | --- |
| `KeyDeck-v0.1.7-windows-x64-setup.exe` | 安装或升级桌面客户端 |
| `KeyDeck-v0.1.7-windows-x64.exe` | 免安装直接运行，仍使用本机用户数据 |
| `latest.json` / `*.sig` | 供应用内签名自动更新校验使用 |
| `SHA256SUMS.txt` | 用 PowerShell 的 `Get-FileHash 文件名 -Algorithm SHA256` 核对下载结果 |

桌面端内置 **Tauri 官方签名自动更新**，默认每天从 GitHub Release CDN（`latest.json`）检查一次正式版（不受 `api.github.com` 限流影响，请求不附带任何主机清单、凭据或会话内容）。点击标题栏右侧版本号，可手动检查、关闭自动检查或跳过某个版本。

发现带签名的新版本后，建议先保存工作并结束传输，再点击 **「立即更新」**——应用将自动下载安装包、校验非对称签名、静默安装并重启。如网络受限，也可点击 **「查看发布页」** 手动下载升级。

## 从工作台开始

- **连接主机**　点击「新增主机」或「导入 SSH 配置」，用环境和分组筛选。双击主机发起连接，首次连接时请通过可信渠道核对主机指纹。
- **切换会话**　按 `Ctrl+K` 快速查找主机。多标签和递归分屏适合同时查看多台机器。保存工作空间可复用布局，恢复布局后再选择连接。

![多标签与分屏终端界面](docs/screenshots/split.png)

- **执行命令**　在「常用命令」维护分类命令模板，支持右键快捷操作、多主机选择执行以及一键复制结果给 AI 排障。
- **托管密钥**　支持生成带有效期的临时 Ed25519 密钥、一键「复制给 AI」连接说明，以及在「公钥管理」扫描/撤销远端授权公钥。
- **管理转发**　在「端口转发」保存规则，需要时手动启动，完成后停止监听。
- **远程文件与断点恢复**　打开顶部「远程文件」使用双栏 SFTP 传输，或在「恢复中心」继续未完成的上传/下载任务。确认后才会发起续传连接。

![SFTP 双栏远程文件管理](docs/screenshots/sftp.png)

![离线模拟的上传和下载断点，各完成一半](docs/screenshots/recovery.png)

- **操作审计**　本机记录所有连接、密钥、文件与策略变更（自动滚动保留最新 5,000 条），支持按分类、状态与关键词筛选。

![Termius 风格操作审计日志](docs/screenshots/audit.png)

只有已经保存的断点可以恢复。下载缓存占用本机存储，清除应用数据可能使断点失效。关键文件应另行核对完整校验值。以上截图均来自离线模拟测试，不含任何真实主机信息。

## 本地构建

准备 Git、Node.js 22.22 或更新的兼容版本、npm、Rust stable MSVC 工具链、Visual Studio C++ Build Tools 和 Windows SDK。以下命令使用 PowerShell。

```powershell
git clone https://github.com/EchoRiver/keyDeck.git
cd keyDeck
npm.cmd ci --prefix web
npm.cmd --prefix web run build
cargo build --locked --release --manifest-path src-tauri/Cargo.toml --features custom-protocol
.\src-tauri\target\release\keydeck-desktop.exe
```

桌面端会启动内嵌的 Rust 后端，无需单独运行 API 服务。修改前端后应重新构建前端和桌面程序。仅执行本地构建不会触发 GitHub 发布。

### 离线回归

在已安装依赖并完成前端构建的工作区运行。界面测试另需 Python、Playwright 和 Microsoft Edge，使用模拟 API 和 WebSocket。

```powershell
cargo test --offline --locked
node --experimental-strip-types --test web/tests/*.test.mjs
python -B -X utf8 web/tests/offline_ui.py
```

## 维护者发版

将要发布的提交推送至 GitHub 后，在该提交上创建并推送一个新标签。下例会触发实际发布，请按需要替换版本号。

```powershell
git tag v0.1.1
git push origin v0.1.1
```

[Windows 发布工作流](.github/workflows/windows-release.yml) 接受 `v主版本.次版本.修订号`，每段为 0 至 65535 的整数，不能有多余前导零。请递增版本号，避免重复使用旧标签。

1. Windows runner 在临时工作区用标签设置应用版本，构建前端，运行 Node 和 Rust 测试。
2. Tauri 生成 x64 EXE 和 NSIS 安装包，计算 SHA256。
3. 独立发布任务复核校验值，通过 GitHub Actions 自带的令牌创建 Release 并附上文件。仓库需启用 Actions 并允许发布任务写入仓库内容。

普通分支推送不会发布版本。请限制发布标签的创建权限。若发布失败，先查看 Actions 日志和现有 Release，再决定重试或发布修订版。

## 项目结构

| 路径 | 内容 |
| --- | --- |
| [web/src](web/src) | React、TypeScript、xterm.js、传输队列和更新提示 |
| [src](src) | Rust、Axum、SQLite、SSH 和文件服务 |
| [src-tauri](src-tauri) | 桌面窗口、内嵌服务和打包配置 |
| [web/tests](web/tests) | 终端模型、版本判断和离线 UI 测试 |
| [configs/config.example.yaml](configs/config.example.yaml) | 示例配置 |

提交前请检查暂存文件。不要将真实主机清单、密钥、数据库、备份、传输缓存或包含敏感信息的截图加入仓库。
