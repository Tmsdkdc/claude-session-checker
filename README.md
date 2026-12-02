# Claude Session Checker

本地运行的 Claude Session Key 检测工具，提供网页工作台和命令行。用于查询本人或已获授权账号的会话状态、订阅 KYC 要求，以及 Portal 的限制通知与身份验证记录。

Python 后端直接请求固定的 Claude / Anthropic Portal 域名，前端无需 Node 构建，也不依赖第三方 CDN。服务只监听 `127.0.0.1`。

> **最常用的功能是“当前是否需要订阅 KYC”**，对应 `/api/organizations/{org_id}/kyc_status`。Portal 的“未标记”只代表当前没有限制通知，不能当成“已经通过身份验证”。Portal RPC 功能为实验性：REST 登录成功时，RPC 仍可能返回 401，工具会显示“无法确认”。

## 功能与完成程度

| 功能 | 当前行为 |
| --- | --- |
| 会话检测 | 区分存活、受限、失效、网络/接口错误；临时 403、限流等不直接当作 Key 失效 |
| 订阅 KYC | 查询指定组织的状态，区分当前无需验证、待验证、审核中、已通过、拒绝或过期 |
| Portal 限制 | 读取组织 bootstrap 的 `hold_notice`，显示需验证、未标记或未知 |
| Portal 通过记录 | 只读查询明确属于身份 KYC 的记录；与 Portal 限制分列显示，检查状态和有效期 |
| 订阅链接刷新 | 显式请求 `refresh_session=true`，仅使用上游实际返回的链接 |
| Portal 独立链接获取 | 实验性调用 `GetPortalPassport → ListOpenHolds → StartHoldCheck`；需要 RPC 认证通过，成功获取新链接尚未完成真实账户验证 |
| 批量工作台 | 输入解析与去重、文件导入、进度、筛选、排序、停止续测、错误重试 |
| 导出 | 21 个字段、CSV / TXT / JSON、拆分 ZIP、结果 PNG；完整凭据导出需主动勾选 |

页面启动为空，结果来自实际请求。测试中的合成响应只供隔离测试使用，不会注入生产页面。

## 快速开始

需要 Python **3.10 或更高版本**，以及可以访问 `claude.ai` 和 `portal.anthropic.com` 的网络。运行网页工具不需要 Node.js。

```bash
git clone https://github.com/Tmsdkdc/claude-session-checker.git
cd claude-session-checker
```

### Windows PowerShell

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe server.py
```

也可以在安装 Python 后双击 `start.bat`；它会检查 `requests`，缺少时安装到当前 Python 环境，然后启动服务。

### macOS / Linux

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python server.py
```

启动后打开：

- 会话检测：<http://127.0.0.1:8765/>
- KYC 查询与链接工具：<http://127.0.0.1:8765/kycrefresh>

终端按 `Ctrl+C` 停止。下文的 `python` 指已安装项目依赖的 Python；使用虚拟环境时可替换为对应的 Python 可执行文件路径。

## 网页怎么用

### 检测“需不需要 KYC”

1. 打开会话检测页，在本地输入本人账号的 Session Key。支持每行一条、Cookie 文本和包含 Key 的记录。
2. 保持“检测订阅与 Portal KYC”勾选。若只关心当前是否需要验证，可取消“查询 Portal 通过记录（只读）”，减少实验性 RPC 查询。
3. 点击“开始测试”，查看“订阅 KYC”列；展开记录可看实际状态码及诊断原因。

“查询 Portal 通过记录”在网页中默认勾选，但它与订阅 KYC 是独立检查。单批最多 1,000 条；导入 TXT / CSV 文件最多 2 MB。多组织账号当前选择返回列表中的第一个 `chat` 组织，没有 `chat` 组织时选择第一个可用组织，并显示多组织提示。

### 三种结果不要混淆

| 检查 | 例子 | 能说明什么 |
| --- | --- | --- |
| 订阅 KYC | `not_required` / 当前无需 | 当前没有该项订阅 KYC 要求；不证明曾经完成验证 |
| Portal 限制 | `not_flagged` / 未标记 | 已匹配组织，且本次 `hold_notice` 明确为 `null` |
| Portal 通过记录 | `verified` / 已通过 | 查到明确的身份 KYC 通过记录，当前未过期且没有已识别的冲突 |

通过记录还可显示审核中、待验证、已过期、未通过、已撤销、未查到记录、无法确认。**401、未知类型或缺少证据不会被转换成“已通过”或“未通过”**。`currentVerified: null` 表示不能确认当前是否有效通过；未查到记录也不代表“从未通过”。

### 查询记录或获取链接

在 KYC 页面选择目标：

- **订阅 KYC 链接**：需要验证时刷新订阅会话。成功响应仍缺链接，最多补发 4 次；HTTP/网络错误不自动补发。
- **Portal KYC 独立刷新**：读取实际允许的动作，只对 KYC 的 `START` / `CONTINUE` 获取链接。每个 verification ID 最多提交一次，不自动执行 `START_AGAIN`。
- **Portal 通过记录（只读）**：只查询记录，不创建或刷新验证会话。

可选 Portal Cookie 只用于当前单条会话，需要与输入 Key 属于同一账户。它只保存在内存中，不进入结果或历史记录。修改输入、导入文件或恢复历史时会清空该字段。

链接只取上游返回的 `vendor_inquiry_url`、`remediation_url` 或 `providerFlow.hostedUrl`，并检查 HTTPS 和主机。只返回 inquiry ID / token 时不拼接验证 URL。失败后保留的旧链接标记为 `stale`，不进入当前链接导出。

## 命令行

Key 从标准输入读取，**不要放在命令行参数里**。交互粘贴后，Windows 按 `Ctrl+Z`、Enter 结束输入；macOS / Linux 按 `Ctrl+D`。

```bash
python cli.py                       # 会话 + 订阅 KYC + Portal 限制
python cli.py --skip-kyc            # 仅基础会话
python cli.py --usage               # 同时读取用量
python cli.py --portal-verification # Portal 通过记录，只读
python cli.py --refresh-kyc          # 显式刷新订阅链接
python cli.py --refresh-kyc --extra-rounds 0
python cli.py --refresh-portal-kyc   # 实验性 Portal 链接获取
```

需要临时 Portal Cookie 时，可用 `--portal-json`：

```bash
python cli.py --portal-verification --portal-json
```

随后在标准输入粘贴一个 JSON 对象，字段为 `sessionKey` 和可选 `portalCookie`。刷新模式与 `--usage` / `--skip-kyc` 不能组合；`--portal-verification` 是独立只读模式。命令行输出 NDJSON，每行一个 `result`，最后一个 `done`；会话状态和 Portal 子检查结果需分别读取。

只排查认证层时运行：

```bash
python tools/probe_portal_auth.py
```

探针读取一枚 Key，只做账户、bootstrap 和 `GetPortalPassport` 查询，不调用 `StartHoldCheck`。输出不包含 Cookie 值。

## 配置

```bash
python server.py --port 8766 --workers 2 --timeout 20
```

| 参数 | 默认值 | 范围 / 含义 |
| --- | --- | --- |
| `--port` | `8765` | 本机端口；占用时换一个 |
| `--workers` | `3` | 并发数 1–8 |
| `--timeout` | `15` | 单次连接/读取超时秒数，3–60；不是整个批次的总时间上限 |

网络请求使用 `requests` 的正常代理配置，例如 `HTTPS_PROXY`；代理也可能接触会话凭据，应使用可信代理。TLS 校验保持开启，请求不跟随重定向。

## 已知限制

- 这是非官方工具，使用的是网页内部接口，不是有稳定兼容承诺的公开 API。
- Portal REST 返回 200 不代表 RPC 认证通过。已有测试会话出现过“REST 有效 / RPC 401”；当前没有已验证的、只凭该类 Session Key 消除 RPC 401 的通用方法。
- Portal 链接刷新与“已通过”成功分支目前主要由隔离测试覆盖，**没有完成真实待 KYC / 已通过账户的端到端成功验证**。程序会保留未知和错误，不承诺每个账号都能读到记录或生成链接。
- 检查范围是选定组织；同一账号的其他组织可能有不同状态。
- 停止后不再排队或发送后续请求，已发出的请求可能继续到超时。
- 不上传证件、不提交认证表单、不代替用户完成 KYC，也不把未标记或空记录解释为身份验证通过。

接口细节见 [本地与上游 API](docs/API.md)，状态判定见 [KYC 判定说明](docs/KYC.md)。

## 隐私与公开版本

公开仓库只包含应用源码、合成测试和通用文档。原始 HAR、真实 Key / Cookie、账户与组织标识、实测响应、截图、个人路径、下载的第三方 JS 和旧压缩包均不随仓库发布。

运行时不主动把 Key、结果或访问日志写入磁盘，也不使用 localStorage / IndexedDB。批次历史仅在当前页面内存中。页面默认脱敏；用户主动复制完整 Key、勾选完整凭据导出、显示敏感信息后截图，仍会得到对应的敏感内容，请自行保管。

服务校验 Host、Origin、Fetch Metadata 和每次启动生成的本地 API token。它是本机工具，不提供公网多用户登录或托管配置。

## 测试

应用运行只需 Python 与 `requests`。前端逻辑测试另需 Node.js 18+；ZIP 测试还会调用 `python`，请确保它指向已安装的 Python。

```bash
python -m unittest discover -s tests -v
node --test tests/test_core.mjs tests/test_zip.mjs
```

公开版本发布前验证：**98 项 Python 测试、11 项 Node 测试通过**。测试不请求真实账号，测试中类似 Key 的字符串和 `example.invalid` 邮箱都是虚构值。

## 目录

```text
checker.py               会话、组织、账户和普通 KYC 检测
kyc.py                   KYC 状态与链接解析
kyc_refresh.py           订阅链接刷新、退避与取消
portal_refresh.py        固定 Portal RPC、认证初始化与链接获取
portal_verification.py   Portal 身份验证记录的只读判定
server.py                本机网页与流式 API
cli.py                   标准输入 / NDJSON 命令行
web/                     原生 HTML、CSS、JavaScript 工作台
tests/                   隔离测试
tools/probe_portal_auth.py 只读认证探针
docs/                    接口与判定说明
```
