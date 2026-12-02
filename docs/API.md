# 本地与上游 API

本文描述当前代码实际使用的路径。它们不是 Anthropic 对外承诺稳定的 API 合约；服务器返回无法识别的数据时，保留未知或错误。

## 本地服务

默认地址 `http://127.0.0.1:8765`。`GET /` 为会话工作台，`GET /kycrefresh` 为 KYC 工具。

本地 API 都要求 `X-Local-Token`，token 每次启动随机生成，写入页面的 `meta[name="local-token"]`。还检查 Host、Origin 和 Fetch Metadata；不要把 token 或页面快照公开。

| 方法与路径 | 用途 |
| --- | --- |
| `GET /api/session` | 服务能力、批量与并发限制 |
| `POST /api/test` | 普通会话 / KYC 检测 |
| `POST /api/refresh-kyc` | 显式订阅链接刷新 |
| `POST /api/refresh-portal-kyc` | 实验性 Portal 独立链接获取 |
| `POST /api/check-portal-verification` | Portal 通过记录只读查询 |
| `POST /api/stop` | 停止匹配的当前批次 |

POST 使用 `Content-Type: application/json`，请求体上限 2 MiB。除 stop 外，检测请求包含：

| 字段 | 说明 |
| --- | --- |
| `items` | 1–1,000 个对象，含唯一非负整数 `index` 和字符串 `sessionKey` |
| `batchId` | 可选批次 ID，1–64 位字母、数字、`_` 或 `-` |
| `includeKyc` | 普通检测默认 `true` |
| `includeUsage` | 普通检测默认 `false` |
| `includePortalVerification` | 普通 API 默认 `false`；网页默认启用，且需 `includeKyc=true` |
| `extraRounds` | 订阅刷新缺链接补发轮数，0–4，默认 4 |
| `portalCookie` | 仅 Portal 刷新/通过记录路由接受；只允许单条 items，临时用于同一账户 |

检测响应为 `application/x-ndjson`，逐行返回 `result`、`progress`，最后为 `done`。`result.data.index` 对应输入索引；`progress` 含 `tested` / `total`；`done` 含 `summary` 与 `stopped`。执行中断也可能返回 `fatal`。HTTP 非 2xx 属于本地请求失败；HTTP 200 的流中仍可能有子检查错误，应读取每条实际结果。

`POST /api/stop` 接收 `batchId`，只停止匹配批次。每次服务只允许一个批次，冲突返回 409。断开流后不再排队，正在执行的请求受单次超时约束。

## Claude 上游

固定 origin：`https://claude.ai`。使用 `sessionKey` Cookie，禁止任意 URL 与重定向。

| 方法与路径 | 作用 |
| --- | --- |
| `GET /api/organizations` | 可访问组织，优先选择第一个 `chat` 组织 |
| `GET /api/account` | 账户、组织会员关系及可用套餐信息 |
| `GET /api/organizations/{org_id}/kyc_status` | 订阅 KYC 状态与现有验证链接 |
| `GET /api/organizations/{org_id}/kyc_status?refresh_session=true` | 显式刷新订阅验证会话 |
| `GET /api/organizations/{org_id}/usage` | 可选用量 |
| `GET /edge-api/bootstrap/{org_id}/app_start?statsig_hashing_algorithm=djb2&growthbook_format=sdk&include_system_prompts=false` | Portal 限制通知，核对账户与组织 |

订阅响应解析 `status`、`check_kind`、`vendor_inquiry_id`、`vendor_inquiry_url`、`should_poll`、`created_at`。链接只取实际 URL，不用 inquiry ID 拼接。未放行 `attempt_retry=true`。

## Portal 上游

固定 origin：`https://portal.anthropic.com`。每个输入独立使用内存 Cookie jar。正常初始化读取 `/api/account` 与 `/api/bootstrap/{org_id}/app_start`，后者使用上表同样的固定查询参数；核对 Claude / Portal 账户及组织，接收服务端正常更新的 Cookie。

Connect RPC 的服务前缀为：

```text
/anthropic.passport.api.v1alpha.PassportVerificationPortalService/
```

使用 POST、`Content-Type: application/json`、`Connect-Protocol-Version: 1` 和 `X-Organization-Uuid`。

| 方法 | JSON 请求字段 | 使用方式 |
| --- | --- | --- |
| `GetPortalPassport` | `olid.orgId` | 读取 Passport 并核对组织链接 |
| `ListVerifications` | `passportId` | 只读获取验证记录 |
| `ListOpenHolds` | `passportId` | 只读获取待办及 KYC / KYB 类型 |
| `StartHoldCheck` | `passportId`、`holdId`、`verificationId` | 仅显式 Portal 刷新模式使用，可能开始/恢复验证会话 |

只读通过记录检查不会调用 `StartHoldCheck`。链接获取仅对服务端实际允许的 KYC `START` / `CONTINUE` 执行一次，不自动执行 `START_AGAIN` 或重复提交超时请求。等待、次数限制和拒绝等状态保留诊断。

REST 200 / RPC 401 会分别记录为 `restAuthenticated: true`、`rpcAuthenticated: false`，诊断为 `portal_rpc_auth_rejected`。这不等于 Claude Key 失效，也不能凭此判定 KYC 通过与否。

## 结果中的关键字段

| 字段 | 说明 |
| --- | --- |
| `status` | 本条操作结果；普通检测区分存活、受限、失效、错误；刷新模式另有 `ok` / `cancelled` |
| `detectionStatus` | 刷新模式中单独保留的基础会话状态 |
| `kyc` | 订阅 KYC 状态 |
| `portalKyc` | 当前组织的 Portal 限制通知 |
| `portalVerification` | 独立的 Portal 通过记录判定 |
| `kycAssessment` | 订阅和限制通知的汇总，`clear` 不代表已完成 Portal KYC |
| `statusCode` | 当前操作对应 HTTP 状态；刷新时可为最后一次刷新/RPC 状态 |
| `sessionStatusCode` | 刷新模式中基础会话查询 HTTP 状态 |
| `checks` / `reason` | 子检查记录和诊断原因 |
| `links[].stale` | 旧链接标记，不作为新获取的链接导出 |

默认不会返回完整 Key、Cookie 或 Persona session token。结果可能包含账户邮箱、组织 ID 和验证 URL；这些内容仍需谨慎保管。
