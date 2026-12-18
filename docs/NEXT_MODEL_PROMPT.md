# 给接手模型的启动提示词

将以下内容复制到新模型；让它访问同一工作区或克隆仓库。提示词后不用再粘贴完整聊天历史。
> 注（2026-12-09）：本提示词停留在 M 阶段。当前状态与阶段进度见 `docs/PARITY.md`（S0–S8），规范覆盖与未覆盖项见 `docs/CONFORMANCE.md`，交接细节以 `docs/HANDOFF.md` 顶部的状态更新为准。

---

你接手 MoonOIDC（https://github.com/xiaobai718-ab/moon-oidc）。这是 MoonBit 十二月黑客松项目，参赛者刘明杰，GitHub ID xiaobai718-ab。用户已确认初审通过，现在继续做至本期完整验收，不需要重新选题。目标是参考 node-oidc-provider 的通用 OAuth/OIDC 授权服务器，可复用库 + 独立运行服务；主要实现必须使用 MoonBit。

请先阅读仓库适用的 AGENTS.md 等指令，以及 README.md、docs/HANDOFF.md、flow.mbt、cmd/server/main.mbt、测试和 scripts/client_demo.py。检查 git status 和最新提交，不覆盖用户改动。交接基线是 7389a62，之后可能有文档或后续开发提交，以实际仓库为准。

已有 M1：登录与授权同意、一次性授权码、PKCE S256 交换、RS256 ID Token、Access Token、Discovery/JWKS/UserInfo。交接时 22 个单元测试及 16 项 HTTP 检查通过，Ubuntu/Windows CI 通过。账号/客户端仍为硬编码演示配置，状态与私钥不持久化，没有 SSO、Refresh Token、撤销/内省/退出协议。不要把这个 MVP 当最终完整产品，也不要丢弃基线重写。

先按 HANDOFF 的命令复现基线，再按 M2→M3→M4→M5 逐阶段推进：可配置多用户/客户端和适配接口；原子持久化与密钥持续性/轮换；会话、刷新、撤销、内省与退出；真实回调与两个应用接入、现成 OIDC 客户端互操作和验收材料。每阶段按文档中的完成条件落地，不只做方案或空接口。

正常实现选择自主完成，保持用户可理解的进度说明，避免频繁询问是否继续。每个切片完成必要测试、更新支持矩阵、提交推送并确认 CI。涉及异步存储时必须重新保证 code/refresh 的原子消费；身份资料不能继续固定为 Alice。密码算法优先复用当前 MoonBit 生态依赖，Python 只做外部验证。

不要编造测试、凭据、移植率或生产安全承诺，不删测试掩盖失败，不为了万行而填充代码。当前目标是完成约定的通用、功能成套、可运行可测试项目，通过本期验收；不要求移植上游所有扩展，也不以季度奖为优先目标。截止日期和正式材料要求以用户及赛事通知为准。

现在先简要汇报你核对到的实际状态，复现基线，然后直接开始 M2 的第一个可运行切片。若某阶段实际已完成，则验证后从下一未完成项接续，不重复已做工作。

---

## 2026-12-17 状态（双边差分已跑通）

上游参考实现已经真正跑起来：`.reference/node-oidc-provider` 是 gitignored 的
`oidc-provider@9.16.1`（commit `6b5d64a`），`npm ci` 已装好；
`tests/differential/upstream/server.mjs` 用与 `run.mbtx` 相同的逻辑配置启动它，
`tests/differential/upstream/drive.mjs` 用同一套步骤分别打两边并逐成员比对。

首次双边比对 42/58 一致，暴露出 7 个此前未被发现的真实分歧（D-026..D-032），均已修复：
授权响应应为 303；refresh token 仅在 `offline_access` + `prompt=consent` + 客户端允许
`refresh_token` grant 时签发（device/CIBA 同规则）；`auth_time`/`sid` 只在请求要求时进入
ID Token；`client_credentials` 只看客户端 grant 而不要求 confidential；JWT access token 的
`typ` 是 `at+jwt` 而 ID Token 不带 `typ`；discovery 不发布 `check_session_iframe` 且需补
`claim_types_supported`、CIBA 两个成员与 `authorization_details_types_supported`；JSON 错误
响应带 `charset=utf-8`。

修复后双边比对 47/58，测试 381/381，`docs/parity/capabilities.json` 中 17 项能力从
`implemented-unverified` 提升为 `verified`（PARITY.md 由生成器重写，`--check` 通过）。
剩余未一致的观测是部署配置差异（密钥清单、RAR types、encryption 成员），不是行为分歧。

下一步：继续扩大 `drive.mjs` 的场景覆盖（PAR、JAR、动态注册管理、device、CIBA、token
exchange、DPoP、mTLS、UserInfo JWT、introspection JWT 等），每覆盖一块就把对应能力标为
`verified`；再处理 DIVERGENCES 里仍为 `in-progress` 的 D-011（动态 TTL 回调与结构化
`interactions.policy`）。
