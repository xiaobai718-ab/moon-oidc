# 与 node-oidc-provider 的功能对齐计划

> **2026-12-14 起：单一事实来源已迁移。** 当前目标是把 node-oidc-provider **v9.16.1**
> （commit `6b5d64a`）的功能与外部行为完整移植。能力清单、状态与缺口以
> [`docs/parity/PARITY.md`](parity/PARITY.md)（由 `docs/parity/capabilities.json`
> 渲染、`moon run tools/parity_report.mbtx --check` 校验）、
> [`docs/parity/DIVERGENCES.md`](parity/DIVERGENCES.md) 与
> [`docs/parity/upstream-baseline.json`](parity/upstream-baseline.json) 为准。
> 本文件以下的分阶段记录（S0–S48）保留为历史实现日志，其中“已知限制/边界”多数已被
> 新目标取代，不再作为范围依据。


本文是协议能力对齐（功能、机制、逻辑一致）的路线图，不是“已完成”声明。
参考实现：`panva/node-oidc-provider`，本地只读克隆在 `.reference/node-oidc-provider`（不进 Git）。

## 0. 实现语言约束（硬性）

- 所有协议端点、状态机、令牌与密钥处理、模型/存储层，**必须用 MoonBit 实现**；
- 上游 JS 代码只作为**只读参考**，不运行、不引入 Node 运行时、不作为服务端依赖；
- Python 仅用于外部客户端验证（含第三方库互操作），不实现任何服务端逻辑；
- 新增依赖必须来自 MoonBit 生态并记录来源与许可证；生态缺失的算法（JWE/ECDSA 等）也要用 MoonBit 实现，不得在运行时调用外部程序。

## 1. 目标与非目标

对齐目标（按语义，不按 JS API）：

- 同一请求在上游与我们这里得到相同的接受/拒绝结论与错误码；
- 相同的状态机：交互 → 授权码 → 令牌 → 刷新/撤销/内省 → 会话/退出；
- 相同的可插拔点：客户端、会话、授权、令牌、交互、重放检测都能换后端；
- Discovery 只发布实际启用的能力。

非目标：兼容上游 JS 模块 API、逐行移植其内部辅助函数、复刻其视图模板。

## 2. 上游结构（克隆实测）

| 目录 | 规模 | 作用 |
| --- | --- | --- |
| `lib/actions/` | 36 文件 4,777 行 | 端点：authorization（含 PAR/request object/resume/session/device/CIBA）、token、userinfo、jwks、registration、revocation、introspection、discovery、end_session、code_verification、challenge、credential |
| `lib/models/` | 24 文件 2,576 行 | client、session、grant、interaction、payload、access/refresh/id token、authorization_code、device_code、replay_detection、registration_access_token 等 |
| `lib/helpers/` | 87 文件 11,039 行 | JWT/JWK/JWE、client_auth（6 种）、响应模式、错误语义、claims、requests |
| `lib/adapters/` | 1 文件 180 行 | 内存 adapter 接口（其余后端由生态提供） |
| `lib/consts/` | 6 文件 | 客户端属性、参数白名单、算法 |
| `lib/views/` | 4 文件 | 交互页面 |
| grant | 6 种 | authorization_code、refresh_token、client_credentials、device_code、CIBA、pre_authorized_code |

## 3. 差距矩阵

| 能力 | 上游 | 当前 MoonOIDC | 优先级 |
| --- | --- | --- | --- |
| grant | 6 种 | 4 种（code、refresh、client_credentials、device_code） | P1（S3 完成） |
| 客户端认证 | none / secret_basic / secret_post / secret_jwt / private_key_jwt / tls_* | 6 种（`tls_client_auth` 需显式信任代理头） | P1（S1 完成） |
| 响应类型 | code、hybrid 三种 | code + 三种 hybrid | P2（S2 完成） |
| 响应模式 | query、fragment、form_post、JARM | query / fragment / form_post（无 JARM） | P2（S2 完成） |
| 端点 | 13 类（含 registration、PAR、device、CIBA、credential） | 核心端点 + PAR、device、registration | P1（S5 完成） |
| 模型/存储 | 全模型可替换 adapter | 引擎内 Map + 文件快照 | **P0（前置）** |
| 会话 | session 模型、backchannel logout、session_bound_tokens | 浏览器会话 + sid ID Token + backchannel logout（无 session_bound_tokens） | P2（S6 完成） |
| 令牌格式 | JWT AT、JWE IDT、JWT introspection、DPoP、mTLS | JWT AT + DPoP（ES256）；JWE IDT / mTLS cnf 未完成 | P3（部分 S7） |
| 注册 | 动态注册 + 管理端点 + 策略 | 动态注册 + 管理端点（无注册策略） | P2（S5 完成） |
| 合规 | OpenID 认证、FAPI/DPoP 套件 | 一致性覆盖矩阵 + 负向用例清单（未做认证） | P4（部分 S8） |

## 4. 分阶段实施（每阶段一次提交、CI 双平台绿、更新支持矩阵）

### S0 模型与存储抽象（前置，所有后续阶段的依赖）

- 抽出 `model.mbt`：`ClientRecord`、`SessionRecord`、`GrantRecord`、`TokenRecord`、`InteractionRecord`、`ReplayRecord`；
- 定义 `Store` 端口（get/put/delete/list + 原子 take），提供内存实现与现有文件实现；
- `AuthorizationServer` 改为只依赖 `Store`，禁止直接持有 Map；
- 验收：现有 59 项测试 + 39 项端到端全部保持通过；新增“换 Store 实现不改引擎”的测试；重启语义不变。

### S1 客户端认证补齐

- `client_secret_jwt`（HS256）、`private_key_jwt`（RS256 客户端 JWKS）、`tls_client_auth`（仅在明确信任代理头时）；
- 验收：每种方法的成功/错误密钥/受众不符/过期断言；`/token` 401 与 `WWW-Authenticate` 语义与上游一致。
- 已完成（2026-12-09）：`client_secret_jwt`（HS256 共享密钥）、`private_key_jwt`（RS256 + 内联 JWKS）、`tls_client_auth`（`trust_proxy_client_cert` + `X-Client-Cert-Subject`）；断言校验 `iss`/`sub`/`aud`/`exp`/`jti` 并在内存中拒绝重放；配置与测试覆盖成功、错密钥、错 `kid`、错算法、错受众、过期和重放。

### S2 响应类型与响应模式

- `code id_token`、`code token`、`code id_token token`；`fragment`、`form_post`；
- 验收：混合流下 token 只在 fragment/form_post 返回；`response_mode` 与 `response_type` 不匹配时 `invalid_request`。
- 已完成（2026-12-09）：响应类型按无序集合校验并规范化；hybrid 默认 `fragment`，`query` 被拒绝；授权端点签发 front-channel access token 和 `c_hash`/`at_hash` 绑定的 ID Token；`form_post` 使用自提交表单；consent 拒绝也按请求的响应模式返回。

### S3 新 grant：client_credentials 与 device_code

- `/token` 增加 `client_credentials`（仅 confidential，sub=client_id）；
- `/device_authorization` + `urn:ietf:params:oauth:grant-type:device_code` + `/device` 验证页；
- 验收：device 轮询的 `authorization_pending`/`slow_down`/`expired_token`/`access_denied` 全部分支。
- 已完成（2026-12-09）：`client_credentials` 仅限 confidential client，subject 为 client_id，不签发 ID Token/refresh token；RFC 8628 的 `/device_authorization`、`/device` 验证页和 `device_code` 轮询；轮询间隔在 `slow_down` 后递增；device grant 为短期状态，不写入 snapshot。

### S4 PAR 与 request object

- `/par`（`request_uri` 引用、一次性消费、过期）；
- JAR：`request` 参数验签（客户端密钥），与 `request_uri` 组合规则；
- 验收：重复使用 `request_uri` 拒绝；签名错误拒绝；PAR 后参数不可篡改。
- 已完成（2026-12-09）：`POST /par` 认证客户端后推送并校验授权请求，返回 90 秒一次性 `request_uri`；`/authorize?request_uri=` 只使用存储参数，重复消费或换客户端均拒绝；JAR `request` 用客户端 HS256 共享密钥或 RS256 JWKS 验签，校验 `iss`/`aud`/`exp`/`client_id` 后作为授权请求。

### S5 动态注册与管理

- `/register`（initial access token 可选）、`/register/:id`（registration access token）；
- 客户端元数据校验、`redirect_uris`/`grant_types`/`response_types` 一致性；
- 验收：注册→使用→读取→更新→删除闭环；未授权访问 401。
- 已完成（2026-12-09）：`POST /register` 动态注册并校验 redirect_uris/grant_types/response_types；`GET/PUT/DELETE /register/:id` 用 registration access token 管理；注册客户端进入 Provider 动态注册表并可立即用于授权/令牌流程；`MOON_OIDC_INITIAL_ACCESS_TOKEN` 可选保护注册入口。动态注册表为进程内状态，暂不写入 snapshot。

### S6 会话与退出对齐

- `session` 模型持久化、`sid` 进入 ID Token、`backchannel_logout`（注销令牌）；
- `end_session` 支持 `id_token_hint` 校验与 `post_logout_redirect_uri` 绑定；
- 验收：后通道注销使会话失效；`id_token_hint` 与客户端不匹配时拒绝。
- 已完成（2026-12-09）：会话仍在 snapshot 中持久化；浏览器会话的 `sid` 进入授权码/刷新流程签发的 ID Token；`/end_session` 支持 `id_token_hint` 验签、issuer/expiry/客户端绑定校验，并向配置了 `backchannel_logout_uri` 的客户端发送带 `sid`/`sub`/`events` 的 back-channel logout token；会话随后失效。

### S7 令牌格式与发送方约束

- JWT access token（含 `aud`/`scope`/`client_id`）、JWE ID Token；
- DPoP（`DPoP` 头、`jkt` 绑定）、mTLS 证书绑定（`cnf`）；
- 依赖评估：MoonBit 生态当前缺 ECDSA/JWE/JWK 解析，需先补算法包或引入第三方实现并记录来源与许可证；
- 验收：重放 DPoP 拒绝、令牌绑定不匹配拒绝、JWKS 轮换仍可验签。
- 已完成（2026-12-09）：access token 改为 RS256 JWT，含 `iss`/`sub`/`aud`/`client_id`/`scope`/`iat`/`exp`/`jti`（会话流带 `sid`）；token 端点校验 ES256 DPoP proof（`htm`/`htu`/`iat`/`jti`/`jwk`），计算 RFC 7638 `jkt` 并写入 `cnf`，access/refresh token 绑定；`/userinfo` 要求匹配的 DPoP proof（含 `ath`），重放 proof 拒绝。mooncrypt 已提供 ECDSA P-256/AES-GCM；JWE ID Token、mTLS `cnf` 和 DPoP nonce 仍待后续。JWKS 轮换继续覆盖 ID Token 验签。

### S8 合规与材料

- 覆盖上游 `certification/` 与关键负向用例清单；
- 形成“规范条款 → 测试”的映射表，明确未覆盖项。
- 已完成（2026-12-09）：`docs/CONFORMANCE.md` 按 RFC 6749 / 7636 / OIDC Core / Discovery / 7009 / 7662 / 8628 / 9126 / 9101 / 7591 / 7592 / back-channel logout / 9449 / 7523 分组，给出「规范条款 → 测试名」映射（✅/◐/✗）与负向用例清单；补齐发现的真实缺口：UserInfo 现在要求令牌含 `openid` scope（缺失返回 `insufficient_scope`，HTTP 403 并在 `WWW-Authenticate` 中声明所需 scope），并新增跨客户端换码、ID Token claims 集、DPoP refresh 绑定、重放缓存上限、错误状态映射等断言（111 项测试）。未覆盖项与原因（`prompt`/`max_age`、JWE IDT、mTLS `cnf`、DPoP nonce、JARM、RFC 8707、UserInfo `scope`/`claims`、CIBA/VCI）在文档 §4 中逐条列出；未运行 OIDF conformance suite，也未取得任何认证。

### S9 交互语义补充：prompt 与 max_age

- `prompt=none` 在无会话或 `max_age` 过期时返回 `login_required`，有会话但未记住同意返回 `consent_required`，两者都经 `redirect_uri` 回给客户端，不再落到本地 400；
- `prompt=login` 强制重新认证（`select_account` 按重新认证处理），`prompt=consent` 强制同意页；未知值、空值或 `none` 与其他值并用为 `invalid_request`；
- `max_age` 使 `auth_time` 过期的会话强制重认证，负数拒绝；两个参数都经 PAR 与 request object 传递；
- 已完成（2026-12-09）：请求模型新增 `prompt`/`max_age`，`AuthorizationOutcome` 新增 `Denied` 分支携带错误响应；9 条新断言覆盖上述分支（`s9_wbtest.mbt`），合计 120 项测试。当时的遗留问题（其他参数错误仍以本地 400 返回）由 S10 修复。

### S10 授权错误的重定向语义

- 校验拆成两阶段：先确认 `client_id` 与 `redirect_uri`（`AuthorizedClient`），再校验其余参数；
- 第二阶段失败用 `AuthorizationFailure::Reported` 携带可直接发送的 `AuthorizationResponse`（含 `state`；响应模式按响应类型重新判定，非法模式不能决定错误通道），与正常响应走同一发送路径；
- 第一阶段失败（未知客户端 / 未登记回调）保持 `Untrusted`，宙主只回本地 400，绝不向未验证地址发错误；
- 已完成（2026-12-09）：`AuthorizationOutcome` 与 `AuthorizationFailure` 分开“决定”与“拒绝”；`begin_session` 仍把失败折成 `OAuthError` 以兼容既有调用，宙主改用 `authorize`；5 条新断言（`s10_wbtest.mbt`），合计 125 项测试。
- 同阶段补充：必需参数缺失不再在 HTTP 层提前 400——`client_id`/`redirect_uri` 以空值进引擎并在第一阶段报 `client_id is required`/`redirect_uri is required`（仍本地 400，因为没有可信接收方），`response_type`/`scope`/`code_challenge`/`code_challenge_method` 缺失则报 `invalid_request` 并回跳，与“存在但非法”的 `unsupported_response_type`/`invalid_scope` 区分；合计 128 项测试。

### S11 证书绑定的 access token（RFC 8705 §3.1）

- 新增 provider 选项 `certificate_bound_access_tokens`（要求同时开启 `trust_proxy_client_cert`，否则配置阶段拒绝）；
- 代理转发 base64 DER 的 `X-Client-Cert`，服务自己算 SHA-256 得到 `x5t#S256`，既不依赖代理算哈希，也不需要解析证书结构；
- 绑定的 access/refresh token 写入 `cnf["x5t#S256"]`（与 DPoP 的 `jkt` 共用同一个 `cnf`），`/userinfo` 与刷新要求同一证书，`/introspect` 返回 `cnf`，Discovery 发布 `tls_client_certificate_bound_access_tokens`；
- 已完成（2026-12-09）：6 条新断言（`s11_wbtest.mbt` 与 thumbprint 单测），合计 135 项测试。

### S12 DPoP nonce（RFC 9449 §8）

- 新增 provider 选项 `require_dpop_nonce`（配置文件同名键）；开启后没有 `DPoP` 头的请求不受影响，带 proof 的请求必须携带服务当前发布的 `nonce`；
- 服务持有单个轮换 nonce（5 分钟）：过期或被替换后，旧 nonce 的 proof 会收到 `use_dpop_nonce`——token 端点回 400，受保护资源回 401 并在 `WWW-Authenticate` 里声明方案，两者都带 `DPoP-Nonce` 供客户端重试；
- 已完成（2026-12-09）：3 条新断言（nonce 必需/可选、轮换与 challenge、配置解析），合计 138 项测试。仍未做：DPoP 的 `RS256`/`PS256` proof（仅 ES256）。

### S13 JARM（JWT Secured Authorization Response Mode）

- 新增四种响应模式：`query.jwt`、`fragment.jwt`、`form_post.jwt` 与裸 `jwt`（按响应类型取签名默认）；`query.jwt` 与 `query` 一样不得承载 hybrid；
- 引擎把全部响应参数（含错误）封装进签名 JWT：`iss`/`aud`（client_id）/`iat`/`exp` 加每个参数，由单一 `response` 参数按普通模式传送；
- `AuthorizationServer::set_response_signer` 让宙主用带 `typ: oauth-authz-resp+jwt` 的签名器，其余令牌仍用 `sign`；
- 拒绝时保持 JARM 通道：非法模式回落到该响应类型的签名默认，不会静默降级为明文；
- Discovery 发布 `response_modes_supported`（含 `.jwt`）与 `authorization_signing_alg_values_supported: ["RS256"]`；
- 已完成（2026-12-09）：6 条新断言（`s13_wbtest.mbt` 5 条 + 宙主 typ 单测），合计 145 项测试。已知差异：不要求客户端预注册 `authorization_signed_response_alg`。

### S14 UserInfo 的 scope 参数

- `userinfo` 新增可选 `scope`：按空格拆分、逐项校验字符集，只返回这些 scope 对应的 claims；不传时仍返回令牌授予的全部 claims；
- 请求未授予的 scope 返回 `insufficient_scope`（HTTP 403），描述里点名缺失项；含非法字符或为空返回 `invalid_request`（HTTP 400）；非 401 的错误不再伪装成 `invalid_token`；
- 宿主在 `/userinfo` 解析查询串的 `scope` 并传入；403 的 `WWW-Authenticate` 改为通用挑战（具体缺失项在 JSON 描述里）；
- 已完成（2026-12-09）：3 条新断言（`s14_wbtest.mbt`）与宿主错误映射断言更新，合计 148 项测试。仍未做：`claims` 请求参数。

### S15 资源指示符（RFC 8707）

- 新增 provider 选项 `resources`（配置文件同名数组），列出本部署愿意为之签发令牌的资源；启动时逐个校验为绝对 URI 且无 fragment；
- `resource` 经授权请求（含 PAR/JAR）传递：无效或未登记 → `invalid_target`，仍经可信 `redirect_uri` 返回；令牌的 `aud` 改为该资源（未指定时仍是 client_id）；
- token 请求可以重中已授予的资源但不得换成另一个（`invalid_target`）；刷新保留 audience，同样禁止换资源；`client_credentials` 直接在 token 请求里指定；
- 资源令牌不是身份令牌：`/userinfo` 直接拒绝；`/introspect` 返回 `aud`；绑定随 snapshot 持久化；
- 已完成（2026-12-09）：6 条新断言（`s15_wbtest.mbt` 与配置解析），合计 155 项测试。已知限制：device 流暂不接受 `resource`，单一 audience（不支持数组 `aud`）。

### S16 加密 ID Token（JWE）

- 依赖评估结论更新：MoonBit 生态已有 `moonbitstack/mooncred`（0.9.0，Apache-2.0）提供 RFC 7516/7518 的 JWE，包括紧凑序列化、`RSA-OAEP`/`RSA-OAEP-256` 与 `A256GCM`，因此无需自写 JWE 算法；
- 客户端新增 `id_token_encrypted_response_alg` / `id_token_encrypted_response_enc`（配置文件），开启后签发的 ID Token（token 端点、device、hybrid 前通道）都作为 JWE 返回；
- 内容密钥、AES-GCM nonce 与 OAEP seed 全部来自引擎的熵源（对 `random` 输出做 SHA-256），JWE 库不自行取随机数；
- 配置阶段校验：仅 `RSA-OAEP`/`RSA-OAEP-256` 与 `A256GCM`，必须有注册公钥，`RSA1_5` 拒绝（policy）；Discovery 发布 `id_token_encryption_*_values_supported`；
- 顺带放宽：`client.jwks` 是密钥材料（加密、request object）而非凭据，除 `private_key_jwt` 外的认证方式也可携带，但所有公钥都会被校验；
- 已完成（2026-12-09）：4 条新断言（`s16_wbtest.mbt`，用私钥解开 JWE 后校验 claims），合计 159 项测试。已知限制：动态注册暂不能声明加密 ID Token。

### S17 补齐遗留项（device resource、注册加密声明、UserInfo claims）

- RFC 8707 覆盖 device 流：`/device_authorization` 的 `resource` 存入 device grant，`device_token` 用它做 `aud`，未登记仍为 `invalid_target`；
- RFC 7591 动态注册接受 `id_token_encrypted_response_alg`/`_enc`（需同时提供 `jwks`），响应元数据回显，弱算法与无密钥仍在注册阶段拒绝；
- OIDC Core 5.5 的 UserInfo `claims` 参数：只返回 `userinfo` 成员里点名的 claim（`sub` 总是返回），`essential` 且无法提供时 `invalid_request`，形状错误同样拒绝；
- 已完成（2026-12-09）：3 条新断言（`s5`/`s14`/`s15`），合计 164 项测试。CONFORMANCE §4 只剩“数组 audience”与明确不做的项目。

### S18 多资源指示符（RFC 8707 数组 audience）

- 请求模型从单个 `resource : String?` 改为 `resources : Array[String]`，授权请求（含 PAR/JAR）、device 授权、`client_credentials`、过滤后的 `ValidatedAuthorization` 与 code/refresh/device 记录全部跟随；
- 新增共享助手（`config.mbt`）：`normalize_resources`（按请求顺序去重，任一条不合法或未登记即整单 `invalid_target`）、`audience_claim`（0 个 → client_id 字符串，1 个 → 字符串，多个 → 数组）、`same_resource_set`（顺序无关集合比较）、`write_resources`/`read_resources`（快照里单资源仍写字符串，多资源写数组，读取两者都接受）；
- `aud` 变为数组时仍遵循 RFC 7519 §4.1.3；ID Token 的 `aud` 不变（恒为 client_id），资源 audience 只出现在 access token；
- token 请求与刷新请求重复的资源集合必须与授权时一致，只重复一部分也是“换成另一个 audience”（`invalid_target`）；集合比较忽略顺序与重复；
- 顺带修掉一个 S17 遗留 bug：device 流签发的 refresh token 过去没有携带资源，轮换后 access token 的 `aud` 会退回 client_id；现在 refresh grant 复制 device 授权的资源列表；
- HTTP 层：`parse_form` 返回 `Form`（值 + 资源列表），`resource` 是唯一允许重复的参数（RFC 8707 §2），其余参数重复仍是 400；
- 已完成（2026-12-09）：6 条新断言（`s15_wbtest.mbt` 与 `cmd/server`），合计 170 项测试。CONFORMANCE §4 只剩 JWE 的 CBC-HS `enc` 族与明确不做的项目。

### S19 JWE 的 CBC-HMAC 内容加密族

- `enc` 从只支持 `A256GCM` 扩到 RFC 7518 的四档：`A256GCM`、`A128CBC-HS256`、`A192CBC-HS384`、`A256CBC-HS512`；依赖 `mooncred/jwe` 已实现的 `cbc_encrypt`/`cbc_tag`，没有新增依赖；
- 内容密钥与 IV 长度随算法变化（CEK 32/48/64 字节，CBC 族 IV 为一个 128 位块），熵来自引擎自己的熵源：`random_bytes` 把连续的 SHA-256 输出拼接后截取，短密钥不会被截断成弱密钥；
- Discovery 的 `id_token_encryption_enc_values_supported` 发布四档；`RSA1_5` 与其它 `enc` 仍在配置阶段拒绝；
- 已完成（2026-12-09）：1 条新断言（`s16_wbtest.mbt` 三档 CBC 各解一次），合计 171 项测试。


### S20 补齐矩阵最后两处未覆盖行

- 注册入口的 `initial access token`（RFC 7591 §3）从读环境变量的内联判断抽成 `initial_access_ok`，可断言：未设置/空值不限制，设置后只接受完全相同的 bearer；
- RP-Initiated Logout 的 `post_logout_redirect_uri` 校验抽成 `post_logout_target_allowed`：登记值放行，未登记值、未知客户端、只给其中一项都拒绝；
- 之所以要抽出来：这两条以前只有 HTTP 路径，`docs/CONFORMANCE.md` 里是 ✗；现在它们是可单测的纯函数，矩阵不再有未覆盖行；
- 已完成（2026-12-09）：2 条新断言（`cmd/server`），合计 173 项测试。

### S21 会话绑定的令牌（`session_bound_tokens`）

- 新增 provider 选项 `session_bound_tokens`（配置同名布尔，默认关闭）：开启后，带 `sid` 的 access/refresh 令牌随浏览器会话结束而失效；
- 判定点三处，都复用 `session_alive`：`/userinfo` → `invalid_token`；刷新 → `invalid_grant`（且**不消耗**该令牌）；`/introspect` → `active:false`；
- 关闭时保持旧语义（退出只结束浏览器会话，已签发 JWT 按自身有效期生效），两条断言分别锁住开与关的行为；
- 已完成（2026-12-09）：2 条新断言（`s21_wbtest.mbt`），合计 175 项测试。

### S22 CIBA（交付模式 poll）

- 新文件 `ciba.mbt`：`backchannel_authenticate` 开一个 120 秒的请求（`requested_expiry` 只能缩短），`ciba_approve` 记录离开通道的审批，`ciba_token` 在 `/token` 上轮询；
- 语义与 device 流一致：`authorization_pending`、`slow_down`（间隔 +5s）、`access_denied`、`expired_token`，`auth_req_id` 绑定请求它的客户端；
- `issue_device_tokens` 改名为 `issue_grant_tokens`，device 与 CIBA 共用同一段"签发 access/refresh/ID token"的实现；
- HTTP 层新增 `POST /bc-authorize`（客户端认证后返回 `auth_req_id`），`/token` 接受 `urn:openid:params:grant-type:ciba`；Discovery 发布端点、`["poll"]` 与 grant；
- 已完成（2026-12-09）：5 条新断言（`s22_wbtest.mbt`）+ 1 条 Discovery 断言（`provider_wbtest.mbt`），合计 180 项测试。已知限制：只做 `poll`，`ping`/`push` 需要客户端通知端点，未做。

### S23 Token exchange（RFC 8693）

- 新文件 `token_exchange.mbt`：`grant_type=urn:ietf:params:oauth:grant-type:token-exchange`，subject token 只接受 access token，且必须属于发起交换的客户端；
- 只能变窄：`scope` 必须是原令牌的子集（空集也拒绝），`audience` 必须是本部署登记的资源，否则 `invalid_target`；新令牌不附 refresh token，交换链无法比原始授权活得更久；
- 新增 `live_access_grant`：一次查询同时判断存在、未过期与会话未结束，token exchange 与后续调用共用；
- `/token` 接受该 grant，Discovery 发布；`scripts/client_demo.py` 的 grant 集合断言同步；
- 已完成（2026-12-09）：5 条新断言（`s23_wbtest.mbt`），合计 185 项测试。已知限制：无 `actor_token`/委托链、无 JWT subject token。

### S24 安全 profile（FAPI 风格的收紧）

- 新增 provider 选项 `fapi`（配置同名布尔），只做引擎自己能判定的三条：只接受非对称客户端认证、只接受纯 `code` 响应类型、access token 必须发送方受限；
- 发送方约束由一个 `require_sender_constraint` 统一判定，插在六条签发路径上：授权码兑换、刷新、client_credentials、device、CIBA、token exchange；
- 明确没做也不声称：PAR-only、响应模式限制、证书绑定 refresh token 属宿主层策略；一致性认证需要 OIDF 套件，不在本仓库内；
- 已完成（2026-12-09）：3 条新断言（`s24_wbtest.mbt`），合计 188 项测试。

### S25 注册元数据的外部文档（jwks_uri / sector_identifier_uri）

- 引擎不做网络 IO：新增 `registration_fetch_targets(json)` 告诉宿主该拉哪些 URL，宿主把字节放进 `documents` 再交给 `parse_client_registration`；
- `jwks_uri`：必须是 https、无 fragment 的 URL；文档必须是含至少一个合法 RSA 公钥的 `{"keys":[...]}`；`jwks` 与 `jwks_uri` 互斥；
- `sector_identifier_uri`：文档必须是字符串数组，且列出该客户端的每个 `redirect_uri`；
- 宿主侧（`cmd/server`）的拉取是唯一出网处：https、无 fragment、单次 GET、上限 64 KiB，失败即注册失败；
- 已完成（2026-12-09）：4 条新断言（`s25_wbtest.mbt`），合计 192 项测试。已知限制：不跟随跳转、不缓存文档、无 per-host 超时（由运行时套接字层决定）。

### S26 CIBA 的 ping / push 交付模式

- 客户端新增 `client_notification_endpoint`（配置与动态注册都支持，动态注册里按重定向 URI 的规则校验）；provider 新增 `ciba_delivery_modes`（`poll`/`ping`/`push`，默认 `["poll"]`），Discovery 如实发布；
- `/bc-authorize` 接受 `client_notification_token`：只有部署支持 ping/push **且**客户端登记了端点才接受，否则 `invalid_request`；
- `ciba_approve` 改为返回 `CibaDelivery`：`PollOnly`、`Ping(endpoint, notification)`、`Push(endpoint, notification, document)`。通知是一个短命的签名 JWT（`iss`/`aud`/`iat`/`exp`/`jti`/`auth_req_id`）；
- push 在审批时直接签发令牌（无发送方约束，因为客户端不轮询），请求随即作废；拒绝则推 `access_denied` 文档；ping 不动请求，客户端随后轮询；
- 投递是宿主的责任：参考宿主默认只开 `poll`，开启 ping/push 的部署要自己发那个带通知令牌的 POST；
- 已完成（2026-12-09）：3 条新断言（`s22_wbtest.mbt`），合计 195 项测试。

### S27 OID4VCI 最小可用（pre-authorized code + JWT-VC）

- 新文件 `vci.mbt`：`credential_offer`（宿主发放 pre-authorized code）、`pre_authorized_code_token`（`/token` 的第七种 grant，返回带 `c_nonce` 的 access token）、`issue_credential`（校验 proof 后签发 JWT-VC）；
- proof 复用 DPoP 的内联 JWK 验签（RS256/PS256/ES256），并额外要求 `aud` 为本 issuer、`nonce` 未用过；nonce 单次使用、5 分钟过期；
- `Provider` 新增 `credentials` 配置（id/vct/scope/claims）与 `/.well-known/openid-credential-issuer` 元数据；`cmd/server` 新增该元数据端点与 `POST /credential`；
- 已完成（2026-12-09）：4 条新断言（`s26_wbtest.mbt`），合计 199 项测试。已知限制：无 authorization_code 变体、无 `credential_offer_uri`、无 deferred issuance、只做 `jwt_vc_json`（无 SD-JWT/mdoc）。

### S28 token exchange 的委托链（`actor_token` + `act`）

- `token_exchange` 接受 `actor_token`/`actor_token_type`：必须成对出现、类型是 access token、actor 令牌必须仍然可用且属于同一客户端；
- 签发的令牌 `sub` 仍是原主体，`act.sub` 是行动方；再次委托时链路下移一层（`act.act`），所以多跳委托读起来就是一段嵌套；
- `CodeGrant`/`RefreshGrant` 新增 `act`，随快照与 store 记录持久化，刷新时保留，内省时如实返回；
- 已完成（2026-12-09）：4 条新断言（`s23_wbtest.mbt`），合计 203 项测试。已知限制：只接受本部署签发的 access token 作为主体/行动方，不接受外部 JWT。

### S29 加密的 request object（RFC 9101 §5.3）

- 引擎新增解密端口 `request_decrypt`：五段式的 `request` 先交给宿主解开，内层签名 JWT 再走原有验签；未接端口时返回 `invalid_request`（而不是把加密值当畸形参数）；
- `open_request_object` 统一处理两种形态，`/authorize` 与 `/par` 两条入口都先经过它；
- 参考宿主把加密密钥单独存在 `data/enc.json`（不参与签名密钥轮换），在 JWKS 里以 `use:"enc"` + `alg:"RSA-OAEP-256"` 发布，并用 `RSA-OAEP-256`/`A256GCM` 解密；
- Provider 选项 `request_object_encryption`（配置同名键）控制 Discovery 是否发布两行 `request_object_encryption_*_values_supported`；
- 已完成（2026-12-09）：3 条新断言（`s27_wbtest.mbt`，含真实 JWE 的封装→解密→验签），合计 206 项测试。已知限制：只做 `RSA-OAEP-256` + `A256GCM`，不支持 ECDH-ES。

### S30 SD-JWT 格式的可选择性披露凭证

- `CredentialConfiguration` 新增 `selective`（配置同名键）：列出的声明不再内联，而是每份凭证生成独立盐、`[salt, name, value]` 披露、对**base64url 编码后的披露串**做 SHA-256，摘要进 `_sd`，并发布 `_sd_alg: "sha-256"`；
- 响应格式随内容自动选择：有披露时 `format = "vc+sd-jwt"`，凭据是 `<issuer-jwt>~<disclosure>~`；没有披露时仍是 `jwt_vc_json`；
- 验证方可以公开展示任意子集：摘要只覆盖披露串，持有披露即可自证；
- 已完成（2026-12-09）：2 条新断言（`s26_wbtest.mbt`），合计 208 项测试。已知限制：无 `kb-jwt` 密钥绑定（由 S31 补齐）、无 mdoc。

### S31 SD-JWT 的 `kb-jwt` 密钥绑定与展示校验

- 签发侧把凭证绑定到钱包：`vci.mbt` 的 proof 校验现在把内联 JWK 一并交回，`cnf.jwk` 随凭证一起签名，所以每份凭证都指向一把具体的持有者密钥；
- 新文件 `sd_jwt.mbt`（验证方）：`verify_sd_jwt_presentation` 依次检查 issuer 签名（由宿主注入的 `verify_issuer` 回调完成，本模块自身不持有任何密钥）、每条展示的披露的摘要命中 `_sd`、`kb+jwt` 自身签名、`sd_hash` 恰好覆盖 `<issuer-jwt>~…~`、`aud`/`nonce` 与验证方要求一致、`iat` 在 ±300 秒内，以及签名密钥等于 `cnf.jwk`；
- `sd_hash` 与披露摘要都是对**base64url 编码后的字符串**做 SHA-256；`same_jwk` 只比较 `kty` 与 `n`/`e`（或 `crv`/`x`/`y`），`kid`、`use` 不参与比较；
- 测试里的 issuer 用真 RSA 密钥签出紧凑 JWS，验证方的回调也用公钥真验签，所以正例走的是一条完整的签发→展示→校验链，而不是桩数据；
- 已完成（2026-12-09）：3 条新断言（`s28_wbtest.mbt`），合计 211 项测试。已知限制：无 mdoc（由 S32 补齐）；`kb-jwt` 只接受 RS256/PS256/ES256 的内联 JWK，不校验 `x5c` 证书链或凭证状态列表。

### S32 mdoc 凭证格式（ISO/IEC 18013-5）

- 新文件 `cbor.mbt`：按 RFC 8949 手写的最小 CBOR 编解码（整数、字节串、文本串、数组、map、tag、布尔、null）；map 按编码后的键排序，同一份文档每次编码出的字节一致。没有引入第三方 CBOR 依赖，因为签名覆盖的正是这些字节，编码必须和签名代码放在一起看得懂；
- 新文件 `mdoc.mbt`：`mso_mdoc` 的签发与校验。签发时每条声明一个带独立盐的 `IssuerSignedItem`（tag 24），摘要进 MSO 的 `valueDigests`；MSO 由 COSE_Sign1（tag 18，`alg=-257`）签名，签名输入是 `["Signature1", protected, h'', payload]`；`deviceKeyInfo.deviceKey` 是钱包在 proof 里证明的持有者密钥（COSE_Key），`validityInfo` 用 CBOR `tdate`；
- 校验方 `verify_mdoc` 先验 issuer 签名（宿主注入回调，模块自己不持有密钥），再对每条元素重算 SHA-256 并比对 MSO 中的摘要；
- 引擎新增 `mdoc_sign` 端口；配置新增 `doc_type`（非空即走 mdoc，与 `vct` 互斥，namespace 取 doc_type 去掉最后一段），发现文档按配置如实发布 `mso_mdoc`/`vc+sd-jwt`/`jwt_vc_json`；参考宿主用现有签名密钥接上 `mdoc_sign`；
- 已完成（2026-12-09）：3 条新断言（`s29_wbtest.mbt`），合计 214 项测试。已知限制：无 `DeviceAuth`/`DeviceResponse`（那是钱包的签名）、无 `x5c` 证书链与状态列表。

### S33 JAR 的 ECDH-ES 密钥协商（RFC 7518 §4.6）

- 引擎不再把密钥管理算法写死在发现文档里：具备加密密钥时同时发布 `RSA-OAEP-256` 与 `ECDH-ES`；
- 新文件 `request_encryption.mbt`：`open_request_object` 从 JWE 头读 `alg`/`enc`，选 RSA 还是协商密钥来开，并把明文解成 UTF-8；不支持的算法、或者头部要的密钥本部署没有，都是明确的 `Err`，不去猜；
- `keystore.mbt` 新增 `AgreementKey`（P-256）：只存私标量不存种子（协商密钥不靠重放熵旋转），恢复时重建公钥并验它仍匹配，`jwk()` 只输出公开那一半（`use: enc`、`alg: ECDH-ES`）；
- 参考宿主把 EC 密钥存在 `data/enc-ec.json`，与签名密钥轮换完全分开，发布在 JWKS 里，解密时把 RSA 与协商两把密钥都交给同一个端口；
- 测试用真临时标量封出 `ECDH-ES` 的紧凑 JWE，再由协商密钥打开、经 `/authorize` 入口解析成授权请求；负例包括封给另一把 EC 密钥、只有协商密钥却收到 RSA 封装、头部声明不支持的算法；
- 已完成（2026-12-09）：3 条新断言（`s30_wbtest.mbt`），合计 217 项测试。已知限制：只做直接协商 `ECDH-ES`，不做 `ECDH-ES+A128KW` 等带包装的形式；曲线固定 P-256。

### S34 OID4VCI 的 `credential_offer_uri`

- 引擎新增 `credential_offer_uri(configuration, subject)`：先照常生成一份 offer（同一个 pre-authorized code 流程），再把它存在不可猜的 id 下，返回 `<issuer>/credential_offer/<id>`；
- 新端口 `credential_offer_at(id)` 兑现一次：记录在读到时即刻删除，所以被读过的 URI 再被看见也没用；生命周期独立于 pre-authorized code（默认 120 秒），过期未读也不再能兑现；
- 参考宿主新增 `GET /credential_offer/<id>`，失败走与其它端点相同的错误映射；offer 记录与 pre-authorized code 共用现有 `Store` 前缀计数上限；
- 已完成（2026-12-09）：2 条新断言（`s31_wbtest.mbt`），合计 219 项测试。已知限制：offer 只以 URI 或内联二选一交付（不做两者同时），也不会在授权请求里接受 `credential_offer_uri`（本部署不做 authorization_code 变体）。

### S35 OID4VCI 的 authorization_code 变体

- 不再需要单独的凭证端点：普通授权码流程换到的 token，只要其 scope 覆盖了某个凭证的 scope，token 响应就带上 `c_nonce`/`c_nonce_expires_in`（OID4VCI §6.1），钱包据此构造 proof，`/credential` 与 pre-authorized 变体走同一条路径；
- 实现落在 token 响应的构造处（`add_credential_nonce`）：code 兑换与 refresh 轮换两处都会加，授予不到凭证 scope 的 token 一个字段都不多；`c_nonce` 仍是单次使用、300 秒过期；
- 凭证发行方元数据新增 `authorization_servers`，明确由哪个授权服务器签发这些 token；
- 已完成（2026-12-09）：2 条新断言（`s32_wbtest.mbt`），合计 221 项测试。已知限制：不做 RFC 9396 `authorization_details`（用 scope 选择凭证）；deferred issuance 仍未实现。

### S36 OID4VCI 的 deferred issuance

- 引擎新增三个入口：`defer_credential`（受理但不签发）、`release_deferred`（宿主在条件满足时放行）、`deferred_credential`（轮询，返回 `DeferredOutcome`：`Pending` 或 `Ready`）；
- 受理时把 token、scope、configuration 与 **proof** 一条不漏地查一遍 —— proof 当场花掉，持有者密钥随事务保存，所以后续轮询不需要（也不能带）proof；`issue_credential` 因此多了一个可选的 `holder` 参数，两条路最终签的是同一份文档，不会出现「延时签发的凭证和立即签发的不一样」；
- 轮询要求 token 仍授予该凭证 scope、且与事务同客户端同主体；未就绪时把同一个 `transaction_id` 连同 `interval` 再回一遍（而不是报错），就绪时签发一次并删掉事务；事务 600 秒过期，`release_deferred` 对过期/不存在的事务返回 false；
- 参考宿主在 `/credential` 上按请求体分流：带 `transaction_id` 走轮询，`Pending` → 202、`Ready` → 200；
- 已完成（2026-12-09）：2 条新断言（`s33_wbtest.mbt`），合计 223 项测试。已知限制：何时延期由宿主决定（库只提供三个入口），参考宿主默认不延期；不做 `authorization_details`。

### S37 可替换的 Store 后端

- `store.mbt` 从“一个内存实现”变成“一个端口 + 三个适配器”：`memory_store`（进程内）、`journal_store`（同样在内存，但把每次 put/delete 记成有序操作日志，由宿主自己决定怎么落地）、`cached_store(front, back)`（写穿缓存：读穿透并回填、写两边、删两边、`take` 两边都清，列目录取并集）；
- 配套 `JournalOp`/`Journal::drain`/`apply_journal`：把日志回放到任意 store，就是“增量持久化”的完整路径 —— 引擎不需要知道落地发生在哪里；`take` 命中才记日志，“取一个不存在的 key”不会污染日志；
- 测试里抽出 `store_contract(store)`（命名空间隔离、覆盖写、`take` 只成功一次、删除幂等、`clear` 只清一种、列目录排序），**跑在内存、日志、以及“缓存叠在日志上”三种后端上**；另外一条集成用例让真实授权码流程跑在日志 store 上，`drain` 后回放进空 store，第二个引擎用回放后的 store 仍能内省到那个 access token —— 即“换后端不换引擎”是被验证的，不是声称的；
- 为什么没有文件/Redis 适配器：`Store` 是同步端口，而本运行时的文件系统是异步的，直接在端口里做阻塞 IO 会把这个不变量破掉；真正的外部后端应该实现成 `cached_store` 后面的那个 `back`（或其它的五个闭包），本地需要一个宿主用异步 IO 把日志落盘/落库；
- 已完成（2026-12-09）：4 条新断言（`s34_wbtest.mbt`），合计 227 项测试。已知限制：参考宿主仍用内存 + 整快照；多实例一致性仍需共享后端。

### S38 可观测性（metrics / 事件）

- 引擎新增 `observe~` 端口：在每个“它自己做了决定”的地方上报一个命名事件 —— `token.issued`（code 兑换）、`refresh.issued`、`credential.issued`、`credential.deferred`、`credential.pending`；延时签发的交付走 `issue_credential`，所以只计一次，不会重复；
- 新文件 `events.mbt`：`EventCounter` 提供 `record/count/total/snapshot/prometheus`，Prometheus 文本是单一家族 `moon_oidc_events_total{event="..."}`（HELP/TYPE 齐全），缺失的事件就不出时间序列；
- 分工写清楚：引擎上报**它做出的决定**，宿主上报**它给出的回答** —— 参考宿主在 `respond_error` 里记 `oauth.error.<code>`，两者相加才是完整的“成功 + 失败”视角；
- 参考宿主新增 `GET /metrics`（`text/plain; version=0.0.4`），并把 `observe` 接到同一个计数器上；
- 已完成（2026-12-09）：3 条新断言（`s35_wbtest.mbt`），合计 230 项测试。已知限制：没有 span/分布式 tracing（只有事件名，没有 trace id 与时间戳），没有直方图/耗时指标。

### S39 RFC 9396 的 `authorization_details`（OID4VCI §5.1）

- 授权请求新增 `authorization_details`：只接受 OID4VCI 定义的一种 type `openid_credential`，且 `credential_configuration_id` 必须是本部署会签发的配置；其它 type、未知配置、缺字段一律 `invalid_authorization_details`，不静默忽略；
- 结果沿授权码流程传递：`ValidatedAuthorization` → `CodeTicket` → `CodeGrant`（快照里序列化，重启后仍在）→ token 响应按 RFC 9396 §7 回显 `authorization_details`；带 detail 的 token 同时得到 `c_nonce`（它确实是一次凭证授权）；
- 凭证端点与延时签发都接受两种授权：scope 覆盖，或 details 点名该配置（`authorization_details_grant`）；
- 参考宿主从查询参数里解析 `authorization_details`（JSON 数组），格式不对即 `BadInput`；
- 已完成（2026-12-09）：2 条新断言（`s36_wbtest.mbt`），合计 232 项测试。已知限制：刷新得到的 token 不携带 details（由 S40 补齐）；同意页不单独渲染 details；只支持 `openid_credential` 一种 type。

### S40 刷新携带 `authorization_details`

- `RefreshGrant` 新增 `details`，在 `refresh_entry`/`refresh_restore` 里随记录序列化，所以**重启后仍在**；code 兑换时从 `CodeTicket` 带入，轮换时原样传给新 grant；
- 刷新签发的 **access token** 也带上同一份 details（`ValidatedAuthorization` 不再置空），否则刷新后的 token 在凭证端点会被当成 `insufficient_scope` —— 这是实现时被测试抓住的一个真实缺口（s37 首次运行就 panic 在 `issue_credential` 的 `unwrap` 上）；
- 刷新响应按 RFC 9396 §7 回显 `authorization_details`，并且因为仍是一次凭证授权，也会带新的 `c_nonce`；
- 已完成（2026-12-09）：2 条新断言（`s37_wbtest.mbt`），合计 234 项测试。已知限制：device 流签发的 refresh 不带 details（它本来就没有授权请求）。

### S41 ECDH-ES 的 AES 密钥包装族

- 之前只做直接协商（`ECDH-ES`）；现在 `ECDH-ES+A128KW`/`A192KW`/`A256KW` 也能开：协商出 KEK 后解开发送方选的 CEK，与上游经 jose 支持的算法集对齐；
- `open_request_object` 的分支从“算法等于 `ECDH-ES`”改成“前缀是 `ECDH-ES`”，发现文档同步发布这五个算法，且与 `request_object_encryption_algs` 同源（测试直接比对这个常量与元数据）；
- 测试对三种包装各封一个真实的 JWE：先断言头部声明的确实是那个算法，再用部署的 EC 密钥开回内层 JWT；另一条断言封给另一把密钥时打不开；
- 已完成（2026-12-09）：2 条新断言（`s38_wbtest.mbt`），合计 236 项测试。已知限制：仍不支持 `PBES2` 与 `RSA1_5`（后者是故意拒绝的）。

### S42 交互策略引擎

- 把原本硬编码在 `decide` 里的判定（无会话、`prompt=login`/`select_account`、`max_age` 过期、`prompt=consent`/未记住同意）改成**数据**：`interaction.mbt` 定义 `InteractionContext`（请求 + 会话 + 是否已同意 + 时钟）、`InteractionCheck`（名字 + 谓词，命中时返回一个 `InteractionReason`）、`default_interaction_checks()`（就是 OIDC Core 3.1.2.1 那四条）；
- `evaluate_interaction` 不短路：命中几条就报几条，所以宿主可以一次告诉用户“要重新登录**且**要重新同意”；`InteractionDecision` 同时带**命中的检查名**（宿主渲染用）与**理由**（路由用）；
- 引擎新增 `set_interaction_checks`（替换策略）与 `interaction_reasons(id)`（取某个待交互的命中名字）；`decide` 只负责按理由分派：需要登录 → `NeedsLogin`，只需要同意 → `NeedsConsent`，都不需要 → 直接发码，`prompt=none` → 按同一套理由返回 `login_required`/`consent_required`；
- 默认集与旧行为**逐条等价**：重构后原有 236 条测试全部通过、未改一条断言，新行为只来自宿主新增的检查；
- 已完成（2026-12-09）：3 条新断言（`s39_wbtest.mbt`），合计 239 项测试。已知限制：没有上游那样按“每个 prompt 一套 checks”分组，也不支持自定义 prompt 名；交互页面仍是宿主固定视图。

### S43 claims 框架（`claims` 参数的 ID Token 半）

- 新文件 `claims.mbt`：`parse_claims_parameter` 把 OIDC Core 5.5 的 `claims` 参数解成 `id_token`/`userinfo` 两个成员（每项 `null` 或带可选 `essential` 的对象）；`select_claims` 把“账号能说什么”按“客户端要什么”过滤，必需的缺失就报 `invalid_request` 而不是少发；`merge_id_token_claims` 把结果合进已构建的 ID Token，**已注册声明优先**，客户端不能改 `sub`；
- `authorize`/`begin`/`begin_session` 新增可选 `claims~` 参数：在授权时**先校验**（畸形参数当场 `invalid_request`），原样存进 `ValidatedAuthorization`，经 `CodeTicket` 与 `grant_snapshot` 持久化，重启后仍在；
- ID Token 在 code 兑换与混合响应的前通道两条路径上都应用它（`id_token_for` 与 `redeem` 内联的两处）；
- 已完成（2026-12-09）：3 条新断言（`s40_wbtest.mbt`），合计 242 项测试。已知限制：刷新路径不重发 ID Token（因此 claims 也不重新应用）；`value`/`values` 未支持；`/userinfo` 仍用它自己的查询参数解析，未改成共用 `claims.mbt`。

### S44 Session Management 1.0

- 新文件 `session_management.mbt`：`session_state(client, origin, opbs, salt)` 算出 `<base64url sha256(client+origin+opbs+salt)>.<salt>`，`origin_of(redirect_uri)` 取 scheme://host[:port]；`opbs` 就用浏览会话 id（本设计的“会话”就是它）；
- `check_session_state(state, client, origin, opbs)`：用当前状态重算，答 `Unchanged`/`Changed`/`Error`；未登录、换了会话、或别的 client 拿同一个值来问，都是 `Changed`；形状不对是 `Error` 而不是猜；
- 授权响应在带 `sid` 时多一个 `session_state`（每个响应一个新盐）；发现文档发布 `check_session_iframe: <issuer>/session/check`；
- 已完成（2026-12-09）：3 条新断言（`s41_wbtest.mbt`），合计 245 项测试。已知限制：**iframe 页面与 cookie 属宿主**（引擎只算值、只答检查，与 CIBA 投递同一处理方式）；参考宿主尚未提供该页面。

### S45 注册策略

- 新文件 `registration_policy.mbt`：`RegistrationRule`（名字 + `decide`，返回 `Accept` 或 `Reject(reason)`）、`RegistrationContext`（client_id、客户端送的元数据、是否更新）与 `evaluate_registration`（**第一条拒绝生效**，理由是 `名字: 原因`）；
- `Provider::new` 新增 `registration_rules~`（默认空 = 无意见）；`register_dynamic_client` 与 `update_dynamic_client` 在协议校验**之后**、写入之前跑规则，拒绝报为 `InvalidConfig`，与上游 `features.registration` policies 的位置一致；
- 已完成（2026-12-09）：2 条新断言（`s42_wbtest.mbt`），合计 247 项测试。已知限制：策略只能接受/拒绝，**不能改写**元数据（上游可以）；策略只看元数据，不接宿主回调。

### S46 JWT 化的 introspection

- `Client` 新增 `introspection_signed_response_alg`：配置文件、静态客户端与动态注册（RFC 7591）都认这个键，注册响应按 §3.2.1 回显；
- 新文件 `introspection.mbt`：`introspection_signing_alg_values()`（本部署可签的算法集，目前 `RS256`）与 `introspect_for(token, client)` —— 返回 `Plain(Json)` 或 `Signed(String)`，把 RFC 7662 的对象原样交给宿主注入的签名器；
- 发现文档新增 `introspection_signing_alg_values_supported`，所以“客户端可以要求签名”这件事是可查的，不是暗号；
- 不认识的算法在**配置/注册阶段**就拒绝（`InvalidClient` / `unsupported introspection_signed_response_alg`），而不是运行时假装签过或悄悄退回明文 —— 这是本轮与初版实现的一处修正：先前的“其它算法退回明文”等于对客户端失约；
- 参考宿主按结果选 content type：`application/json` 或 `application/jwt`；
- 顺带修掉一个新用例抓出来的真实缺口：注册客户端的存储序列化（`client_entry`）之前不写 `id_token_encrypted_response_alg`/`_enc`，所以动态注册的“加密 ID Token”在 `/token` 按 id 取客户端时就丢了一件配置；现在三个响应形状字段都随记录往返（`s5_wbtest.mbt` 增加了存储往返断言）；
- 已完成（2026-12-09）：本轮新增 2 条断言（`s43_wbtest.mbt` 一条新增、一条原本“退回明文”的用例改写为“拒绝不支持的算法”，另在 `config_file_wbtest.mbt` 新增 1 条配置加载用例），合计 251 项测试。已知限制：不支持加密的 introspection 响应（只做签名侧）；签名算法集固定为 `RS256`（与 ID Token 同源）。

### S47 `/userinfo` 与授权端点共用同一个 `claims` 解析器

- `/userinfo` 原来自己维护一份解析（`parse_userinfo_claims`），与 `claims.mbt` 的 `parse_claims_parameter` 有两处真实分歧：`id_token` 成员里的畸形内容在这里被忽略、在授权端点却是 `invalid_request`；`{"userinfo": null}` 在这里被拒绝、在授权端点被当成“没点名”；
- 现在两个入口都走 `parse_claims_parameter`，`/userinfo` 只取 `userinfo` 成员，过滤交给 `select_claims`（与 ID Token 同一条“点名就给、必需的缺了就报错”的规则），重复实现整个删除；
- 语义随之对齐：`{}` / `{"userinfo": {}}` / `{"userinfo": null}` 都是“没点名”，答案仍是令牌 scope 决定的那一套（以前空成员会退化成只剩 `sub`）；点名才收窄，`sub` 永远返回；`id_token` 成员只影响 ID Token，不再顺手改变 `/userinfo`；
- 已完成（2026-12-09）：2 条新断言（`s44_wbtest.mbt`），合计 253 项测试。已知限制：仍未支持 5.5.1 的 `value`/`values`；`acr` 等“等价声明”不做特殊处理；刷新时重新应用 `claims` 由 S48 补齐。

### S48 刷新签发的 ID Token（`nonce` 与 `claims` 随 refresh token 走）

- 三个缺口一起补：授权码兑换时把 `nonce` 和 `claims` 参数丢掉了，所以刷新签出的 ID Token 既没有 `nonce`、也不重新应用 `claims`；而且不管 scope 里还有没有 `openid`，刷新一律签发 ID Token（上游 `issueIdToken` 在 scope 无 `openid` 时返回 undefined，我们自己的 device/CIBA 路径也只在该 scope 下签发）；
- `RefreshGrant` 新增 `claims` / `nonce`，随记录序列化（`refresh_entry`/`refresh_restore`），代码兑换时从 `CodeTicket` 带入，轮换时原样传给下一个 grant，快照/恢复后仍在（device/CIBA 没有授权请求，两处都是 `None`）；
- 刷新路径改为“先签名、再轮换”：ID Token 的声明集（注册声明 + `auth_time` + `sid` + `nonce` + `claims` 点名的声明，`sub` 仍不可覆盖）在被花费之前构造并签出，所以“必需声明在当前 scope 下取不到”这类拒绝**不会吃掉客户端的 refresh token**，客户端可以原样重试；
- scope 不含 `openid` 时不再签发 ID Token，响应里也就没有 `id_token` 字段；
- 已完成（2026-12-09）：4 条新断言（`s45_wbtest.mbt`），合计 257 项测试。已知限制：`acr`/`amr` 仍未签发；`c_hash`/`at_hash` 不适用于刷新；刷新签出的 ID Token 仍与 access token 同寿（600 秒），没有独立的 ID Token 有效期。

## 5. 风险与约束

- **算法依赖**：JWE、ECDSA、JWK 解析已由 mooncrypt 与 mooncred 覆盖，不再是阶段阻塞项；需要关注的是新增依赖面（JWE 库）带来的供应链与行为差异风险，因此所有新依赖都记录来源与许可证。
- **规模**：上游 `lib/` 21k 行 + 50k 行测试；对齐到“机制一致”预计需要数倍于当前 3.4k 行生产代码，且测试量必须同步增长。
- **不做的事**：不为了行数填充；不复制上游 JS 代码结构；不声称未通过的认证。

## 6. 工作方式

每一阶段：写代码 → 单元测试 → 端到端检查 → `moon fmt`/`check --deny-warn`/`test`/`build` → 更新 README 支持矩阵与 HANDOFF → 推送并确认双平台 CI。阶段未绿不进入下一阶段。
