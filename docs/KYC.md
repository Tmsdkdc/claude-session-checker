# KYC 状态如何判定

## 订阅 KYC：当前是否有要求

数据来自 `/api/organizations/{org_id}/kyc_status`，作用域为选中的组织。

| 原始状态 | 解读 |
| --- | --- |
| `not_required` | 当前无需该项 KYC；不说明曾经通过 |
| `approved` / `verified` / `completed` | 该项订阅检查已通过或完成 |
| `created` / `in_progress` | 尚需进行验证 |
| `pending` / `needs_review` / `marked_for_review` | 尚未清除的待处理/审核状态，不代表必须重新提交 |
| `expired` / `denied` / `declined` / `failed` | 已过期或未通过，按上游状态显示 |
| 未知值 / 请求失败 | 无法确认，保留原始诊断 |

## Portal 限制：是否报告当前 hold

`portalKyc.state` 根据组织 bootstrap 判断。

- `not_flagged` / **未标记**：明确存在 `hold_notice` 字段且为 `null`，账户与组织范围可确认。
- `required` / **需验证**：匹配组织的 withheld 项明确包含 `kyc` 或 `both`。
- `unknown` / **未知**：缺字段、错配、非身份 hold、未知结构或请求失败。

“未标记”不使用绿色通过样式。一个只携带 `org` 参数的 Portal `/verify` 地址也只是入口，不是通过证明或一次性认证 token。

## Portal 通过记录：是否有明确的身份认证证据

`portalVerification` 使用只读 RPC 读取 Passport、ListVerifications 和 ListOpenHolds；先核对账户、组织及 Passport 链接。

只有明确属于身份 KYC 的记录才参与判定。类型依据是官方 hold 的 `kind=KYC` 与 ID/类型的关联，或响应中明确的 `kyc` / `VERIFICATION_TYPE_KYC` 类型字符串。后两个是本地精确识别规则，不保证所有真实账户使用同样的字符串。类型无法识别时保留未知。

不能据以下信息认定已通过：

- 没有限制通知，或没有 open hold。
- 订阅 KYC 已通过。
- `account.is_verified` 或一般账户验证时间。
- 使用了 Persona 服务商。
- KYB 业务验证、用途表单或其他计划申请已获批准。

确认身份类型后，Portal 记录的 `VERIFIED`、有效期以及当前 hold 状态共同决定结果。已知过期时间不会被后续缺少有效期的响应抹掉。当前审核中或拒绝状态不会被更旧的通过记录覆盖。

| 显示 | `status` | `currentVerified` |
| --- | --- | --- |
| 已通过 | `verified` | `true` |
| 审核中 | `in_review` | `false` |
| 待验证 | `action_required` | `false` |
| 已过期 / 未通过 / 已撤销 | `expired` / `denied` / `revoked` | `false` |
| 未查到记录 | `no_record` | `null` |
| 无法确认 | `unknown` | `null` |
| 未检测 | `not_checked` | `null` |

`everVerified` 只在查到历史通过证据时为 `true`，没有证据时保留 `null`，不会据空记录断言从未通过。多个当前记录冲突、未知类型或结构、401、账户/组织/Passport 错配，都不会变成已通过。

## 验证范围

解析和错误分支通过隔离测试覆盖。Portal 成功读取已通过身份记录、真实待 KYC 账户成功刷新新链接的端到端分支尚未实测。已有会话可以读取 REST，但 RPC 返回 401；此时应显示“未标记 / 无法确认”，不是“已通过”或“未通过”。
