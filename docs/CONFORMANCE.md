# 一致性覆盖矩阵（S8）

本文回答两个问题：**每个规范条款由哪条测试守住**，以及**哪些条款还没守**。它不是“已通过认证”的声明——本仓库没有第三方一致性认证，也尚未执行 OpenID Foundation 的 conformance suite（原因见 §4）。

## 1. 目标 profile

| 维度 | 取值 | 说明 |
| --- | --- | --- |
| 授权流程 | authorization code + PKCE（仅 S256） | 唯一受支持的授权类型组合 |
| hybrid | `code id_token`、`code token`、`code id_token token` | 响应模式 fragment（默认）/ form_post / query（仅纯 code） |
| grant | authorization_code、refresh_token、client_credentials、device_code、CIBA、token exchange、pre-authorized_code | 无 authorization_code 的 VCI 变体 |
| 客户端认证 | none、client_secret_basic、client_secret_post、client_secret_jwt、private_key_jwt、tls_client_auth | 见 `client_auth_wbtest.mbt` |
| 令牌 | ID Token = RS256 JWT；Access Token = RS256 JWT；Refresh Token = 不透明且每次轮换 | DPoP（ES256）可绑定 |
| 扩展 | PAR（RFC 9126）、JAR（RFC 9101）、JARM、动态注册（RFC 7591/7592）、device（RFC 8628）、撤销/内省、RP 发起退出、back-channel logout、DPoP（RFC 9449）、mTLS 绑定、资源指示符（RFC 8707）、加密 ID Token | 无（JWE 已接入） |

**不做（本期边界）**：implicit 单独响应类型、VCI/credential 端点、CIBA ping/push 的实际投递（引擎给出 `CibaDelivery`，投递属宿主）、CIBA 的 `ping`/`push` 交付模式（只做 `poll`）、token exchange 的 `actor_token`/委托链与 JWT subject token。`prompt` 支持 `none`/`login`/`consent`，并把 `select_account` 按重新认证处理（没有账号选择页）；`max_age` 支持强制重认证；开启 `certificate_bound_access_tokens` 时 access/refresh token 会绑定到代理转发的客户端证书；JARM 的四种签名响应模式均已实现。逐条原因见 §4。

## 2. 规范条款 → 测试

状态：✅ 有断言覆盖；◐ 部分覆盖（场景缺失或只有 HTTP 路径）；✗ 未覆盖。

### 2.1 OAuth 2.0（RFC 6749）

| 条款 | 要求 | 证据 | 状态 |
| --- | --- | --- | --- |
| §4.1.2.1 | 客户与回调可信时，错误必须经 `redirect_uri` 返回（带 `state` 与合适的响应模式） | `a parameter error is reported through the trusted redirect_uri`、`a rejected request answers where its response type expects`（`s10_wbtest.mbt`） | ✅ |
| §4.1.2.1 | 未登记 `client_id` / `redirect_uri` 绝不重定向（不得向未验证地址发错误） | `an untrusted client or redirect is answered locally` | ✅ |
| §4.1.2.1 | 非法 `response_mode` 不能决定自身错误通道；未知 `response_type` 回到 query | `a rejected request answers where its response type expects` | ✅ |
| §4.1.2.1 | 缺失 `response_type`/`scope`/`code_challenge`/`code_challenge_method` → `invalid_request`（与“存在但非法”区分），仍经 `redirect_uri` 返回 | `a missing required parameter is invalid_request, not a local error`、`missing and malformed values keep different codes` | ✅ |
| §4.1.2.1 | 缺失 `client_id`/`redirect_uri` 没有可信接收方，只能本地 400 | `a missing client_id or redirect_uri stays local` | ✅ |
| §2.3.1 | 认证方式必须与登记的凭据一致 | `client authentication method and secret record must agree` | ✅ |
| §2.3.1 | 同时给出两种凭据时拒绝 | `resolve_client refuses two credential kinds at once` | ✅ |
| §2.3.1 | 认证失败不消耗授权码也不泄露 | `wrong client secret burns the code instead of leaving it usable` | ✅ |
| §3.1.2 | 回调地址精确匹配，不做前缀/通配 | `callback matching is exact rather than prefix host or wildcard matching` | ✅ |
| §3.1.2.1 | 未知 `client_id` 不创建交互 | `unknown clients fail before an interaction can be created` | ✅ |
| §3.1.2.1 | 拒绝不安全或非 loopback 回调 | `client registration rejects unsafe callback addresses and scopes` | ✅ |
| §3.1.2.2 | 错误响应回带 `state` | `response_mode is preserved for form_post and denied consent` | ✅ |
| §4.1.2 | 授权码 60 秒后失效 | `code expires before token exchange` | ✅ |
| §4.1.3 | 码绑定客户端、回调与 PKCE | `an authorization code cannot be redeemed by another client`（`s8_wbtest.mbt`） | ✅ |
| §4.5 | `client_credentials` 仅 confidential，不签发 ID Token/refresh | `client_credentials issues an access token only for confidential clients` | ✅ |
| §5.1 | 声明 `token_type` | `client_credentials can bind its token to a DPoP key`、`a DPoP-bound refresh token requires the same key` | ✅ |
| §5.2 | 一次性 code；重放撤销关联令牌 | `authorization code replay revokes its access token` | ✅ |
| §6 | refresh 按上游 `rotateRefreshToken` 默认策略轮换（公共且未发送方约束的令牌每次轮换，其余在 70% TTL 后轮换、链满一年后停止；策略不轮换时不消耗令牌）并保留原 scope | `refresh rotates the token and keeps the original scope`、`default rotation policy rotates public clients and keeps confidential tokens until 70%` | ✅ |
| §6 | refresh 重放撤销整个 family | `refresh token replay revokes the whole family` | ✅ |
| OAuth 2.0 §6 / 上游 `ttl.RefreshToken` | 轮换时公共客户端与超过一年的链保持原到期时间，其余轮换得到新的 14 天寿命 | `a rotated public refresh token keeps the expiry the chain started with` | ✅ |
| §6 | 刷新不得扩大 scope 或跨客户端 | `refresh cannot widen scope or cross clients` | ✅ |
| — | 已用码墓碑重启后不复活 | `live access tokens and replay tombstones survive a restart`、`consumed code does not survive a restart` | ✅ |

### 2.2 PKCE（RFC 7636）

| 条款 | 要求 | 证据 | 状态 |
| --- | --- | --- | --- |
| §4.2 | 只接受 `S256`，`plain` 拒绝 | `S256 challenge syntax is mandatory` | ✅ |
| §4.3 | 缺 `code_challenge` 时拒绝 | 同上 | ✅ |
| §4.6 | verifier 与服务端哈希不符即失败 | `incorrect verifier burns authorization code` | ✅ |
| Appendix B | 已知向量 | `PKCE RFC 7636 appendix B vector` | ✅ |

### 2.3 OpenID Connect Core

| 条款 | 要求 | 证据 | 状态 |
| --- | --- | --- | --- |
| 3.1.2.1 | `scope` 必须含 `openid`，越权 scope 拒绝 | `OIDC scope is required and privilege escalation is refused` | ✅ |
| 3.1.2.1 | `nonce` 进入请求模型 | `registered request retains identity scopes state and nonce` | ✅ |
| 3.1.2.1 | `prompt=none` 禁止任何 UI：无会话 → `login_required`，有会话无同意 → `consent_required`，否则直接发码 | `prompt=none answers an error response instead of a form`、`prompt=none needs both a session and a stored consent`、`prompt=none reports login_required when max_age has expired`（`s9_wbtest.mbt`） | ✅ |
| 3.1.2.1 | `prompt=login` 在已有会话时仍要求密码；`select_account` 按重新认证处理（无账号选择页） | `prompt=login asks for a password despite a valid session` | ✅ |
| 3.1.2.1 | `prompt=consent` 在已记住同意时仍显示同意页 | `prompt=consent asks again despite a stored consent` | ✅ |
| 3.1.2.1 | `prompt` 取值为集合；未知值、`none` 与其他值并用、空值均 `invalid_request` | `unknown prompt values and negative max_age are request errors` | ✅ |
| 3.1.2.1 | `max_age` 过期必须主动重认证；负数 `invalid_request`；`prompt`/`max_age` 经 PAR 与 request object 传入一致 | `max_age forces re-authentication once the session is older`、`unknown prompt values and negative max_age are request errors`、`pushed authorization keeps prompt and max_age`、`a request object can carry prompt and max_age` | ✅ |
| — | 上述判定由可替换的交互策略表达：默认检查集 = 本节这些规则，命中哪几条就报告哪些理由；宿主可增删检查（如强制 MFA），自定义检查以**自己的名字**上报 | `the default policy reports why an interaction is needed`、`a deployment can add its own interaction check`（`s39_wbtest.mbt`） | ✅ |
| 5.5 | `claims` 参数在授权请求上被接受与校验：`id_token` 成员点名的声明进入 ID Token，`essential` 而账号无法提供则 `invalid_request`；已注册声明优先（不能改 `sub`） | `a requested ID Token claim is added to the token`、`an essential claim the account cannot supply fails the request`（`s40_wbtest.mbt`） | ✅ |
| SM 1.0 §2 | 授权响应带 `session_state = <base64url sha256(client_id+origin+opbs+salt)>.<salt>`；发现文档发布 `check_session_iframe`；重算相同为 `unchanged`，换会话/登出/换 client 为 `changed`，形状不对为 `error` | `the authorization response carries a checkable session state`、`the check answers unchanged changed or error`（`s41_wbtest.mbt`） | ✅ |
| 3.1.2.6 | `response_mode=form_post` 自提交表单 | `response_mode is preserved for form_post and denied consent` | ✅ |
| 3.1.2.6 | 表单渲染转义参数 | `form_post rendering escapes parameters`（`cmd/server`） | ✅ |
| 3.1.3.6 | ID Token 必需 claims（`iss`/`sub`/`aud`/`iat`/`exp`/`auth_time`） | `the ID Token carries the claim set OIDC Core 3.1.3.6 requires`（`s8_wbtest.mbt`） | ✅ |
| 12.2 | 刷新的响应在该 grant 的 scope 仍含 `openid` 时带 ID Token，不含则不带；刷新签出的 ID Token 仍带原 `nonce`，并重新应用 `claims` 点名的声明（必需声明在收窄后的 scope 下取不到时，在花掉 refresh token **之前**报 `invalid_request`） | `a refreshed ID Token repeats the nonce and the claims that were asked for`、`a refresh that drops openid carries no ID Token`、`an essential claim the narrowed scope cannot supply refuses without spending the token`、`the claims and nonce survive a snapshot and restore`（`s45_wbtest.mbt`） | ✅ |
| 3.1.3.6 | `nonce` 回显 | `hybrid responses carry the requested front-channel artifacts`、上条 | ✅ |
| 3.1.3.6 | `c_hash` 绑定授权码 | `hybrid responses carry the requested front-channel artifacts` | ✅ |
| 3.1.3.6 | 单 audience 时不发 `azp` | 上条 s8 测试 | ◐（本 profile 的 ID Token 恒只有 `client_id` 一个 audience——资源 audience 只出现在 access token，因此永远走“不发 `azp`”这条分支，没有多 audience 场景可测） |
| 3.2.2.9 | `at_hash` 绑定前通道 access token | `hybrid responses carry the requested front-channel artifacts` | ✅ |
| 3.1.2.1 | `response_type` 必须在部署配置的 `response_types` 里，否则 `unsupported_response_type` | `response_types drive discovery, the grant list and the authorize check`（`s50_wbtest.mbt`）；`authorization.response_type_not_configured`（`tests/differential/run.mbtx`） | ✅ |
| 3.1.2.1 | `response_type` 不能超出客户端登记的 `response_types`，否则 `invalid_request` | `a client may only request response types it and the deployment allow`（`s50_wbtest.mbt`） | ✅ |
| 3.1.2.1 | 默认配置与上游 `responseTypes` 一致：`code id_token`、`code`、`id_token`、`none`；implicit-token 响应类型需显式配置（RFC 9700） | `response_types default to the upstream set and are validated`（`s50_wbtest.mbt`）；`response type validation and metadata match the new set`、`an implicit-token response type works once the deployment configures it`（`tests/differential/differential_test.mbt`） | ✅ |
| 3.1.2.1 | hybrid 响应类型无序集合 | `hybrid response types are order independent and modes are checked` | ✅ |
| 5.3.1 | UserInfo 只接受带 `openid` scope 的令牌 | `userinfo requires a token issued with the openid scope`（`s8_wbtest.mbt`）、`userinfo maps scope failures to 403 and malformed requests to 400`（`cmd/server`） | ✅ |
| 5.3.1 | UserInfo `scope` 参数收窄返回的 claims；请求未授权的 scope → `insufficient_scope`（403，描述里点名缺失项）；非法字符/空值 → `invalid_request`（400） | `userinfo narrows its claims to the requested scope`、`userinfo rejects a scope the token was not granted`、`userinfo rejects a malformed scope parameter`（`s14_wbtest.mbt`） | ✅ |
| 5.3.1 | UserInfo GET/POST/OPTIONS：POST 从 `application/x-www-form-urlencoded` 体读取 `access_token`/`scope`/`claims`；同一 token 同时来自头和体 → `invalid_request`；OPTIONS 预检返回上游的 CORS 头；默认 `clientBasedCORS` 只允许该令牌所属客户端 redirect URI 的 origin，`null` 与未知 origin → 400 且不带 ACAO | `userinfo header parsing is case-insensitive and rejects malformed schemes`、`userinfo POST parameters carry an access token and reject duplicates`、`userinfo CORS follows the client's redirect origins and upstream profiles`（`cmd/server/main_wbtest.mbt`）；`userinfo.post_body_token`、`userinfo.post_two_mechanisms_rejected`、`userinfo.cors_preflight`、`userinfo.cors_allowed_origin`、`userinfo.cors_disallowed_origin`、`userinfo.cors_null_origin_rejected`（`tests/differential/run.mbtx`） | ✅ |
| 5.3.2 | 无效/过期令牌 → `invalid_token` | `valid token grants access until expiry` | ✅ |
| 5.4 | 按授权 scope 过滤 claims | `userinfo releases only authorized scope claims`、`profile claims follow the granted scopes of that user` | ✅ |
| 5.5 | `claims` 请求参数：只返回 `userinfo` 成员里点名的 claim（`sub` 总是返回）；空成员表示“没点名”，仍按 scope 返回；`essential` 且无法提供时 `invalid_request`；形状错误同样 `invalid_request`。与授权端点共用 `parse_claims_parameter`/`select_claims`，两个入口接受与拒绝的文档集合一致 | `userinfo returns only the claims the caller asked for`（`s14_wbtest.mbt`）、`both endpoints accept and refuse the same claims documents`、`an empty member asks for nothing, so the scoped claims still come back`（`s44_wbtest.mbt`） | ✅ |

### 2.4 Discovery / 元数据

| 条款 | 要求 | 证据 | 状态 |
| --- | --- | --- | --- |
| OIDC Discovery §3 | 只发布实际启用的 grant/response_type/scope | `metadata reports configured issuer scopes and only supported grants` | ✅ |
| OIDC Discovery §3 | `response_types_supported` 来自配置的 `response_types`，`grant_types_supported` 的 `implicit`/`authorization_code` 由它派生 | `response_types drive discovery, the grant list and the authorize check`（`s50_wbtest.mbt`）；`discovery.response_types_default`（`tests/differential/run.mbtx`） | ✅ |
| OIDC Discovery §3 | `token_endpoint_auth_methods_supported` 反映实际配置 | `metadata advertises only the client authentication methods in use` | ✅ |
| RFC 8705 §3.3 | 只在启用时发布 `tls_client_certificate_bound_access_tokens` | `metadata publishes certificate-bound tokens only when enforced`（`s11_wbtest.mbt`） | ✅ |
| JARM §5 | `response_modes_supported` 含 `.jwt` 模式，`authorization_signing_alg_values_supported` 发布 | `metadata reports configured issuer scopes and only supported grants`（含该断言） | ✅ |
| RFC 8414 | `dpop_signing_alg_values_supported` | `metadata reports configured issuer scopes and only supported grants`（含该断言） | ✅ |
| OIDC Discovery §3 | 发布 `claims_parameter_supported` 与 `authorization_response_iss_parameter_supported`（均为 true），`request_parameter_supported` 为 true、`request_uri_parameter_supported` 为 false | `discovery publishes upstream boolean and endpoint-auth members`（`s51_wbtest.mbt`）；`discovery.claims_and_iss_metadata`、`discovery.request_uri_parameter_supported_false`（`tests/differential/run.mbtx`） | ✅ |
| Back-Channel Logout 1.0 §3 | 仅在 `backchannelLogout` 开启时发布 `backchannel_logout_supported`/`backchannel_logout_session_supported`；关闭时同时拒绝 logout token | `disabled backchannel logout leaves discovery and refuses logout tokens`（`s51_wbtest.mbt`）；`discovery.backchannel_logout_members`（`tests/differential/run.mbtx`） | ✅ |
| 上游 discovery.js 成员集 | 不发布上游没有的 `require_pushed_authorization_requests: false`、`revocation_endpoint_auth_methods_supported`、`introspection_endpoint_auth_methods_supported`；`response_modes_supported` 顺序与上游一致；`token_endpoint_auth_signing_alg_values_supported` 只列当前 JWT 认证方法对应算法 | `metadata reports configured issuer scopes and only supported grants`、`metadata lists only the signing algorithms of the JWT auth methods in use`；`discovery.no_unsupported_members`、`discovery.response_modes_order`（`tests/differential/run.mbtx`） | ✅ |
| OIDC Discovery §3 | issuer 为 https 且无歧义 | `issuer rejects insecure and ambiguous origins`、`HTTP development requires explicit loopback opt in` | ✅ |

### 2.5 撤销与内省（RFC 7009 / RFC 7662）

| 条款 | 要求 | 证据 | 状态 |
| --- | --- | --- | --- |
| RFC 7009 §2.1 | 只撤销本客户端名下令牌，未知令牌也 200 | `revocation removes access and refresh grants for the owning client only` | ✅ |
| RFC 7009 §2.2 | 撤销 refresh 使同族 access token 失效 | 同测试 | ✅ |
| RFC 7662 §2.2 | 只回答本客户端名下令牌 | `introspection answers only the owning client and reports inactive tokens` | ✅ |
| RFC 7662 §2.2 | 过期/已撤销 → `active: false` | 同测试 | ✅ |

### 2.6 设备授权（RFC 8628）

| 条款 | 要求 | 证据 | 状态 |
| --- | --- | --- | --- |
| §3.1/3.2 | `/device/auth` 返回 `device_code`/`user_code`/`verification_uri` | `device authorization polls pending, slow_down and then issues tokens` | ✅ |
| §3.4 | `authorization_pending` → `slow_down` → 成功 | 同测试 | ✅ |
| §3.4 | `access_denied`、`expired_token` | `device authorization reports access_denied and expired_token` | ✅ |
| §3.4 | device code 绑定请求它的客户端 | `device token is bound to the client that requested it` | ✅ |
| §3.5 | 未带 `openid` 的 device 授权不签发 ID Token | `device scopes default to the client scopes and profile-only omits ID Token` | ✅ |

### 2.6b CIBA（OpenID Connect CIBA Core 1.0，交付模式 `poll`）

| 条款 | 要求 | 证据 | 状态 |
| --- | --- | --- | --- |
| §7.1 | `/backchannel` 返回 `auth_req_id`/`expires_in`/`interval`，客户端必须先通过客户端认证 | `an approved backchannel request yields tokens when the client polls`（`s22_wbtest.mbt`） | ✅ |
| §7.1 | 必须带一个指名用户的 hint（本实现为 `login_hint`），否则 `invalid_request` | `a backchannel request needs a hint and a registered scope` | ✅ |
| §10.1 | 轮询：未批准 `authorization_pending`；过快 `slow_down` 并扩大间隔；拒绝 `access_denied`；过期 `expired_token` | 同两条 | ✅ |
| §7.1 | `requested_expiry` 只能缩短生命周期；非正数 → `invalid_request` | `a backchannel request needs a hint and a registered scope` | ✅ |
| §7.1 | `auth_req_id` 绑定请求它的客户端；其他客户端得到 `invalid_grant` | `a backchannel request is bound to the client that asked` | ✅ |
| §7.1 | 请求过期后既不能兑换也不能再批准 | `an expired backchannel request reports expired_token` | ✅ |
| §4 | Discovery 发布 `backchannel_authentication_endpoint`、`backchannel_token_delivery_modes_supported` 与 CIBA grant | `metadata reports configured issuer scopes and only supported grants`（`provider_wbtest.mbt`）、`scripts/client_demo.py` | ✅ |
| §10.2 | ping 交付：`client_notification_token` + 客户端的 `client_notification_endpoint` 齐备时，审批返回一条通知（签名的 `iss`/`aud`/`iat`/`exp`/`jti`/`auth_req_id`），客户端收到后再轮询取令牌 | `ping delivery tells the client and leaves polling intact`（`s22_wbtest.mbt`） | ✅ |
| §10.3 | push 交付：审批直接携带令牌文档（无发送方约束，因为客户端不轮询），请求随即作废；拒绝则推 `access_denied` | `push delivery carries the tokens and spends the request` | ✅ |
| §7.1 | 未开启对应交付模式、或客户端没登记通知端点时，`client_notification_token` → `invalid_request` | `a notification token needs support and an endpoint` | ✅ |

### 2.6c Token exchange（RFC 8693）

| 条款 | 要求 | 证据 | 状态 |
| --- | --- | --- | --- |
| §2.1 | `grant_type=urn:ietf:params:oauth:grant-type:token-exchange`，`subject_token_type` 与 `requested_token_type` 仅接受 access token | `only the token's own client may exchange it`（`s23_wbtest.mbt`） | ✅ |
| §2.1 | subject token 必须仍是活的（未过期、会话未结束），且必属于发起交换的客户端 | `an expired subject token cannot be exchanged`、`only the token's own client may exchange it` | ✅ |
| §2.1 | 交换只能缩窄：`scope` 必须是原子集的子集，空集也拒绝 | `an exchange narrows the scope and keeps the subject`、`an exchange cannot widen the scope` | ✅ |
| §2.2.2 | `audience` 必须是本部署登记的资源，否则 `invalid_target` | `an exchange names an audience this deployment serves` | ✅ |
| §2.2.1 | 响应含 `access_token`/`issued_token_type`/`token_type`/`expires_in`/`scope`；不签发 refresh token | 同上 | ✅ |
| §2.1 | `actor_token` 与 `actor_token_type` 必须成对出现，类型只接受 access token；actor 令牌必须可用且属于同一客户端 | `an actor token is validated like a subject token`（`s23_wbtest.mbt`） | ✅ |
| §4.1 | 委托时新令牌的 `sub` 仍是原主体，`act.sub` 是行动方；再次委托时旧的链路下移一层，形成嵌套 `act` | `an exchange with an actor records who is acting`、`a second delegation nests the chain` | ✅ |
| §4.1 | `act` 随刷新保留，并在内省里如实返回 | `a delegated token keeps its chain across a refresh`、`an exchange with an actor records who is acting` | ✅ |

### 2.6d 安全 profile（FAPI 风格的收紧，`fapi`）

| 条款 | 要求 | 证据 | 状态 |
| --- | --- | --- | --- |
| FAPI 2.0 §3 | 只接受非对称客户端认证（`private_key_jwt` / `tls_client_auth`），共享密钥与 public client 在配置阶段拒绝 | `a FAPI deployment refuses symmetric and public clients`（`s24_wbtest.mbt`） | ✅ |
| FAPI 2.0 §3 | 只接受纯 `code` 响应类型（无 hybrid） | `a FAPI deployment takes only the code response type` | ✅ |
| FAPI 2.0 §5 | access token 必须发送方受限（DPoP `jkt` 或 mTLS 证书），否则 `invalid_request`；覆盖授权码、刷新、client_credentials、device、CIBA、token exchange 六条签发路径 | `a FAPI deployment mints only sender-constrained tokens` | ✅ |
| FAPI 2.0 | **未强制**：仅接受 PAR、响应模式限制、证书绑定的 refresh token——这些属于宿主层策略，需在 `cmd/server` 上另行收紧 | — | ◐ |

### 2.7 PAR（RFC 9126）与 JAR（RFC 9101）

| 条款 | 要求 | 证据 | 状态 |
| --- | --- | --- | --- |
| PAR §2.1 | `/request` 返回 `request_uri` 与 `expires_in` | `pushed authorization requests are one-time and preserve the request` | ✅ |
| PAR §2.2 | `request_uri` 一次性 | 同测试 | ✅ |
| PAR §2.2 | 绑定推送它的客户端，90 秒过期 | `pushed authorization is bound to its client and expires` | ✅ |
| PAR §2.3 | 授权端点只使用存储参数 | `request_uri parameters cannot be tampered with at authorize`（`cmd/server`） | ✅ |
| JAR §5 | `request` 验签、`iss`/`aud`/`exp`/`client_id` 校验 | `request objects verify signatures audience and client binding` | ✅ |
| JAR §5 | HS256 共享密钥客户端 | `client_secret_jwt clients can sign request objects with HS256` | ✅ |
| PAR + JAR | 已验证的 request object 可推送并消费 | `a verified request object can be pushed and consumed` | ✅ |
| JAR §5.3 | 加密的 request object：五段式 JWE 用本部署的解密密钥打开，内层签名 JWT 再按原规则验证；未启用时返回 `invalid_request` 而不是当成畸形参数 | `an encrypted request object opens into the signed JWT it wraps`（`s27_wbtest.mbt`） | ✅ |
| JAR §5.3 | Discovery 只在具备加密密钥时发布 `request_object_encryption_alg_values_supported`（`RSA-OAEP-256`、`ECDH-ES`）与 `_enc_values_supported`（`A256GCM`） | `the deployment advertises request object encryption only when it can` | ✅ |
| RFC 7518 §4.6 | `alg=ECDH-ES` 的直接密钥协商：客户端在 JWE 头里带临时公钥点，部署用自己的 EC 私钥完成协商（P-256），派生的 CEK 不是外部给的 | `an ECDH-ES request object opens into the signed JWT it wraps`（`s30_wbtest.mbt`） | ✅ |
| RFC 7518 §4.6 | 算法从 JWE 头读，而不是假定：同一个部署能开 RSA-OAEP-256 与 ECDH-ES 两种封装 | `an ECDH-ES request object needs the key it was sealed to` | ✅ |
| RFC 7518 §4.6 | ECDH-ES 的 AES 密钥包装族（`ECDH-ES+A128KW`/`A192KW`/`A256KW`）：协商出 KEK 后解开发送方选的 CEK，与上游（经 jose）支持的算法集对齐 | `every ECDH-ES key-wrap algorithm opens a request object`（`s38_wbtest.mbt`） | ✅ |

### 2.8 动态注册（RFC 7591 / RFC 7592）

| 条款 | 要求 | 证据 | 状态 |
| --- | --- | --- | --- |
| RFC 7591 §2 | 解析元数据并校验 `grant_types`/`response_types`/认证方式一致性 | `dynamic registration parses a code client and validates consistency`、`dynamic registration rejects inconsistent metadata` | ✅ |
| RFC 7591 §2 | 只注册 refresh_token 的客户端拒绝 | `refresh_token-only registration is rejected` | ✅ |
| — | 注册还要过部署自己的规则（`registration_rules`）：规则拒绝时报 `InvalidConfig` 且带规则名与原因，新建与更新两条路径都适用 | `a rule can refuse a registration and say why`（`s42_wbtest.mbt`） | ✅ |
| RFC 7662 §2 | 内省响应默认是 JSON；注册（或配置）了 `introspection_signed_response_alg` 时，返回同一对象的签名 JWT（`application/jwt`），算法在注册阶段按 `introspection_signing_alg_values_supported` 校验 | `a client that asked for signed introspection gets a JWT`、`the signed answer is advertised and a registered client may choose it`（`s43_wbtest.mbt`） | ✅ |
| RFC 7592 §2 | 注册后可读取、更新、删除 | `dynamic registry supports register use read update and delete` | ✅ |
| RFC 7591 §3 | 响应不改变已存元数据 | `registration responses do not mutate stored metadata`（`cmd/server`） | ✅ |
| RFC 7591 §3 | `initial access token` 保护注册入口：设置后只接受该 bearer，未设置/空值时不限制 | `the registration endpoint is closed once an initial access token is set`（`cmd/server`） | ✅ |
| RFC 7591 §2 | `jwks_uri`：宿主先拉取，引擎只读字节；文档必须是 `{"keys":[...]}` 且含至少一个合法 RSA 公钥；`jwks` 与 `jwks_uri` 不能同时给出 | `a fetched jwks_uri becomes the client's keys`（`s25_wbtest.mbt`） | ✅ |
| RFC 7591 §2 | `sector_identifier_uri`：拉取后的数组必须列出该客户端的每一个 `redirect_uri` | `a sector identifier must list every redirect_uri` | ✅ |
| RFC 7591 §2 / SSRF | helper 文档 URL 必须为 https 且不带 fragment；未提供文档视为注册错误，而不是静默丢掉密钥 | `a plain http helper URL is refused`、`the host is told which registration documents to read` | ✅ |

### 2.9 会话、退出与 back-channel logout

| 条款 | 要求 | 证据 | 状态 |
| --- | --- | --- | --- |
| OIDC Core 2 | `sid` 进入授权码/刷新签发的 ID Token | `session sid is bound into code and refresh ID tokens` | ✅ |
| Back-Channel Logout §2.4 | logout token 含 `iss`/`aud`/`sub`/`sid`/`events` | `backchannel logout token carries the session and ends it` | ✅ |
| Back-Channel Logout §2.6 | 注销后会话失效 | 同测试 | ✅ |
| RP-Initiated Logout §2 | `id_token_hint` 验签、issuer、过期 | `id_token_hint verifies signature issuer and expiry`（`cmd/server`） | ✅ |
| RP-Initiated Logout §2 | `post_logout_redirect_uri` 必须已登记：未登记的值、未知客户端、只给出其中一项都拒绝 | `a post_logout_redirect_uri must be one the client registered`（`cmd/server`） | ✅ |
| RP-Initiated Logout §2 | GET `/session/end` 渲染带 XSRF 的确认页；无浏览器会话时自动提交确认表单 | `logout confirm page posts the xsrf secret and offers both choices`、`logged-out logout request auto-submits the confirm form`（`cmd/server`）、`end_session.confirm_page`、`end_session.logged_out_autosubmits`（`tests/differential/run.mbtx`） | ✅ |
| RP-Initiated Logout §2 | POST `/session/end/confirm` 校验 XSRF；`logout` 为真时结束会话并 303 到已登记地址（带 `state`）或 success 路由；不带 `logout` 时保留会话并转发 `client_id` | `end_session.confirm_requires_xsrf`、`end_session.confirm_redirects_with_state`、`end_session.confirm_ends_session`、`end_session.partial_logout_keeps_session`（`tests/differential/run.mbtx`） | ✅ |
| RP-Initiated Logout §2 | GET `/session/end/success` 渲染成功页并可点名客户端 | `logout success page names a client and escapes it`（`cmd/server`）、`end_session.success_page`（`tests/differential/run.mbtx`） | ✅ |
| RP-Initiated Logout §2 / `enableHttpPostMethods` | 开启 `enable_http_post_methods`（要求 `cookies.long.sameSite=None`）时 POST `/session/end` 从表单体读取同样的退出参数并渲染确认页 | `enableHttpPostMethods stays off by default and requires SameSite none`（`s49_wbtest.mbt`）、`end_session.http_post_renders_confirm`、`end_session.http_post_confirm_redirects`（`tests/differential/run.mbtx`） | ✅ |
| — | 会话/同意跨重启保留 | `sessions and consents survive a restart` | ✅ |
| OIDC Session Management / `session_bound_tokens` | 开启后，带 `sid` 的 access/refresh 令牌随浏览器会话结束而失效（`/me` 返回 `invalid_token`、刷新返回 `invalid_grant`、内省 `active:false`）；不开时保持“退出只结束会话”的旧语义 | `a session-bound token stops working when the session ends`、`without session binding a token outlives the browser session`（`s21_wbtest.mbt`） | ✅ |

### 2.10 JWT 客户端认证（RFC 7519 / RFC 7523）与 mTLS

| 条款 | 要求 | 证据 | 状态 |
| --- | --- | --- | --- |
| RFC 7523 §2.2 | `client_secret_jwt`（HS256） | `client_secret_jwt accepts HS256 and rejects invalid assertions` | ✅ |
| RFC 7523 §2.2 | 断言 `iss`/`sub`/`aud`/`exp`/`jti` 与重放拒绝 | 同测试 | ✅ |
| RFC 7523 §2.2 | `private_key_jwt`（RS256 + 内联 JWKS） | `private_key_jwt verifies RS256 against registered JWKS` | ✅ |
| RFC 8705 §2 | `tls_client_auth` 仅信任代理头时启用 | `tls_client_auth requires the trusted proxy and a matching subject` | ✅ |
| RFC 8705 §3 | 证书绑定写入 `cnf.x5t#S256`（服务自己对转发的 DER 做 SHA-256） | `a certificate-bound token needs the same certificate`、`the client certificate thumbprint hashes the decoded certificate`（`cmd/server`） | ✅ |
| RFC 8705 §3 | 绑定随 refresh 轮换保留，且后续使用必须同证书 | `a certificate-bound refresh token needs the same certificate` | ✅ |
| RFC 8705 §2.3 | 内省返回 `cnf`，不启用时不写绑定 | `a certificate-bound token needs the same certificate`、`certificate binding requires the provider option` | ✅ |
| RFC 9449 + 8705 | 两种发送方约束共用同一个 `cnf` 成员 | `DPoP and certificate bindings share one cnf member` | ✅ |
| — | 证书绑定必须有受信代理才允许开启 | `certificate binding without a trusted proxy is refused` | ✅ |

### 2.11 DPoP（RFC 9449）

| 条款 | 要求 | 证据 | 状态 |
| --- | --- | --- | --- |
| §4.2 | proof 结构（`typ`/`alg`/内联 `jwk`/签名） | `DPoP proofs verify and reject replay and target mismatch`（`cmd/server`） | ✅ |
| §4.3 | `htm`/`htu` 必须匹配请求 | 同测试 | ✅ |
| §4.3 | `iat` 窗口 | 同测试（过期拒绝） | ✅ |
| §4.3 | `jti` 重放拒绝 | 同测试 | ✅ |
| §4.3 | 重放缓存有界且只保留窗口内条目 | `the DPoP replay cache drops proofs that can no longer be replayed`（`cmd/server`） | ✅ |
| §7.1 | `ath` 绑定 access token | `DPoP proofs verify and reject replay and target mismatch` | ✅ |
| §6 | `cnf.jkt` 写入并按 `jkt` 校验 | `a DPoP-bound access token requires the same jkt`、`a DPoP-bound refresh token requires the same key`（`s7_wbtest.mbt`） | ✅ |
| §8 | 启用 `require_dpop_nonce` 时，proof 必须带当前 `nonce`，否则 `use_dpop_nonce` + `DPoP-Nonce` 响应头（token 端点 400，受保护资源 401 并附 DPoP challenge） | `DPoP nonces are required only when the deployment asks`、`the DPoP nonce rotates on expiry and names its challenge`（`cmd/server`） | ✅ |
| §8 | 未启用时不检查 `nonce` claim | `DPoP nonces are required only when the deployment asks` | ✅ |
| §8 | nonce 轮换：窗口内复用同一值，过期后换新 | `the DPoP nonce rotates on expiry and names its challenge` | ✅ |
| §4.2 | `RS256`/`PS256` proof（RSA 公钥内联在 `jwk`，摘要固定 SHA-256） | `a PS256 proof verifies against a PSS-keyed RSA key`（`dpop_wbtest.mbt`）、`DPoP proofs verify with an RSA key under RS256`（`cmd/server`） | ✅ |

### 2.12 JARM（JWT Secured Authorization Response Mode）

| 条款 | 要求 | 证据 | 状态 |
| --- | --- | --- | --- |
| §2.3 | `query.jwt`/`fragment.jwt`/`form_post.jwt`/`jwt` 把响应参数封装进签名的 `response` 参数，仍由对应普通模式传送 | `a jwt response mode seals the code flow response`、`form_post.jwt delivers the sealed response by form`（`s13_wbtest.mbt`） | ✅ |
| §2.3.2 | JWT 带 `iss`/`aud`（client_id）/`iat`/`exp` 与全部响应参数 | `a jwt response mode seals the code flow response` | ✅ |
| §2.3.1 | 响应 JWT 的 `typ` 为 `oauth-authz-resp+jwt`（宿主专用签名器） | `a signed authorization response advertises its JOSE type`（`cmd/server`） | ✅ |
| §2.3.2 | hybrid 的前通道产物（code/id_token/access_token）在封装里 | `a sealed hybrid response carries the front-channel artifacts` | ✅ |
| §2.3.2 | 错误响应同样封装（`access_denied`、参数错误） | `a denied consent is sealed too`、`a rejection keeps the JARM channel when the mode was illegal` | ✅ |
| §2.2 | `query.jwt` 不得用于 hybrid；非法模式回落到该响应类型的签名默认 | `query.jwt is refused for a hybrid response type` | ✅ |
| — | 不要求客户端预注册 `authorization_signed_response_alg`（上游按该元数据启用）；请求即声明支持 | 同上（与上游的差异） | ◐ |

### 2.13 资源指示符（RFC 8707）

| 条款 | 要求 | 证据 | 状态 |
| --- | --- | --- | --- |
| §2 | `resource` 必须是绝对 URI 且无 fragment；只能指向本部署登记过的资源 | `an unregistered or malformed resource is invalid_target`、`the configuration lists the accepted resources`（`s15_wbtest.mbt`） | ✅ |
| §2.2 | 令牌的 `aud` 是资源，而非 client_id | `an authorized resource becomes the access token audience` | ✅ |
| §2.2 | 无效/未登记的资源 → `invalid_target`（参数错误仍经可信 `redirect_uri` 返回） | `an unregistered or malformed resource is invalid_target` | ✅ |
| §2.2 | token 请求可以重中已授予的资源，但不得换成另一个 | `the token request cannot substitute another resource`、`a refresh cannot move to another resource` | ✅ |
| §2.2 | 刷新与轮换保留 audience；`client_credentials` 可在 token 请求里指定资源 | `an authorized resource becomes the access token audience`、`client_credentials names its resource server` | ✅ |
| — | `aud` 为资源的令牌不能用于 `/me`（它是资源令牌，不是身份令牌） | `an authorized resource becomes the access token audience` | ✅ |
| §2.2 | device 流也接受 `resource`（`/device/auth`），未登记同样 `invalid_target` | `the device grant carries its resource into the access token`（`s15_wbtest.mbt`） | ✅ |
| §2 | 一个请求可以点名多个资源；重复同一个 URI 只算一次 | `a repeated resource is one audience`（`s15_wbtest.mbt`） | ✅ |
| §2.2 | 多资源令牌的 `aud` 是数组（RFC 7519 §4.1.3）；单资源仍是字符串，与旧行为一致 | `a grant for two resources carries both in aud`、`client_credentials can name several resources` | ✅ |
| §2.2 | token 请求重复的资源集合必须与授权时一致（顺序无关）；只重复一部分也是另一种 audience | `the token request repeats the granted resource set` | ✅ |
| §2.2 | 多资源 audience 随刷新轮换保留（含 device 流签发的 refresh），并进入内省响应 | `a grant for two resources carries both in aud`、`the device grant carries its resource into the access token` | ✅ |
| — | 资源列表的快照编码兼容旧的单一字符串形式 | `a resource list round-trips through a store record` | ✅ |

### 2.14 加密 ID Token（OIDC Core 5.2 / RFC 7516）

| 条款 | 要求 | 证据 | 状态 |
| --- | --- | --- | --- |
| 5.2 | 客户端注册 `id_token_encrypted_response_alg` 后 ID Token 以 JWE 返回（签名 JWT 作为明文） | `the token endpoint returns an encrypted ID Token when asked`（`s16_wbtest.mbt`） | ✅ |
| 5.2 | hybrid 的前通道 ID Token 同样封装（含 `c_hash`） | `a hybrid response encrypts the front-channel ID Token too` | ✅ |
| RFC 7518 | 密钥管理 `RSA-OAEP`/`RSA-OAEP-256`；内容加密 `A256GCM` 与 CBC-HMAC 三档；`RSA1_5` 与其它 `enc` 拒绝 | `encrypted ID Tokens need a key and a supported algorithm` | ✅ |
| RFC 7518 §5.2 | CBC-HMAC 三档（`A128CBC-HS256`/`A192CBC-HS384`/`A256CBC-HS512`）封装的 ID Token 用客户端私钥可解，CEK 与 IV 长度随算法变化 | `the CBC-HMAC content-encryption family seals and opens`（`s16_wbtest.mbt`） | ✅ |
| — | 未注册该元数据的客户端仍得到普通签名 JWT | `a client without the metadata keeps a plain signed ID Token` | ✅ |
| — | Discovery 发布可用算法 | 同上（`id_token_encryption_*_values_supported`） | ✅ |
| — | 动态注册的客户端可声明加密 ID Token（`id_token_encrypted_response_alg`/`_enc` + `jwks`），响应元数据回显 | `a registered client can ask for an encrypted ID Token`（`s5_wbtest.mbt`） | ✅ |


### 2.15 JWT 响应 profile、配置开关与 ID Token 声明一致性

| 条款 | 要求 | 证据 | 状态 |
| --- | --- | --- | --- |
| OIDC Core 5.3.2 | 客户端登记 `userinfo_signed_response_alg` 时 UserInfo 返回签名 JWT（同一份 claims 加 `iss`/`aud`/`iat`/`exp`，`exp` 为 Access Token 到期）；登记 `userinfo_encrypted_response_alg/_enc` 时再加密为 JWE，加密时签名算法必填且需要公钥；发现文档发布算法集 | `jwtUserinfo signs the UserInfo response and advertises its algorithms`、`jwtUserinfo encryption seals the signed response to the client key`、`UserInfo JWT configuration is validated, registered and echoed`、`jwtUserinfo and jwtIntrospection feature switches depend on their parents`（`s46_wbtest.mbt`） | ✅ |
| RFC 9701 | 客户端登记 `introspection_signed_response_alg`/加密元数据且请求带 `Accept: application/token-introspection+jwt` 时，内省响应为 JWT：头部 `typ=token-introspection+jwt`、payload 含 `token_introspection` 与 `iss`/`aud`/`iat`，媒体类型 `application/token-introspection+jwt`；未协商时仍返回 JSON；要求加密的客户端缺少该 Accept 值返回 `invalid_request`；加密配置在注册阶段校验 | `a client that asked for signed introspection gets a JWT`、`introspection is JSON unless the request negotiates the JWT media type`、`a client requiring encrypted introspection is refused without the JWT Accept`（`s43_wbtest.mbt`）、`introspection encryption metadata is validated and registered`（`s46_wbtest.mbt`）、`introspection JWT content negotiation recognizes the RFC 9701 media type`（`cmd/server/main_wbtest.mbt`） | ✅ |
| OIDC Core 5.4 / `conformIdTokenClaims` | 默认 true：scope 点名的声明留在 UserInfo，只有 `response_type=id_token`、资源 audience 或禁用 UserInfo 时才进入 ID Token；false 时 ID Token（授权、刷新、device）都包含 scope claims | `conformIdTokenClaims keeps scope claims in UserInfo unless the ID Token needs them`（`s46_wbtest.mbt`） | ✅ |
| `allowOmittingSingleRegisteredRedirectUri` | 默认 true：只登记一个回调 URI 的客户端可在授权请求省略 `redirect_uri`；token 端点带 S256 PKCE 时可省略；开关关闭或多个回调时报 `redirect_uri is required` | `a single registered redirect_uri may be omitted at authorization and token endpoints`（`s46_wbtest.mbt`） | ✅ |
| `acceptQueryParamAccessTokens` | 默认 false：`/me` 的 query 里只含 access_token 时忽略；开启后解析 query token | `query access tokens and ID Token claim conformance are configurable`（`s46_wbtest.mbt`）、`userinfo POST parameters carry an access token and reject duplicates`（`cmd/server/main_wbtest.mbt`） | ✅ |
| `acrValues` / `discovery` | `acr_values` 非空时发布 `acr_values_supported`；`discovery` 追加自定义发现成员，但不覆盖标准派生成员 | `discovery and acrValues extend metadata without overriding derived members`（`s46_wbtest.mbt`） | ✅ |
| Web Message Response Mode | `response_mode=web_message` 渲染可嵌入 HTML，把 `{type:'authorization_response', response}` postMessage 给 opener/parent；`web_message.jwt` 先按 JARM 封装；错误响应状态 400、`server_error` 500；脚本数据转义 `<>&` 与行分隔符；`web_message_uri` relay 模式拒绝；非 JARM 且不含 ID Token 的响应带 `iss` | `web_message response mode renders the plain and JARM shapes`、`webMessageResponseMode feature switch gates the response mode and discovery`（`s46_wbtest.mbt`）、`web_message page escapes script data and keeps numeric expires_in`（`cmd/server/main_wbtest.mbt`） | ✅ |
| 开发交互路由（devInteractions） | `/interaction/:uid` GET 渲染登录/同意页、POST 提交密码或同意决定、`/interaction/:uid/abort` 以 `access_denied` 结束交互；交互绑定浏览器 cookie | `interaction details describe login/consent prompts and abort denies`（`s46_wbtest.mbt`）、`interaction page renders login and consent forms with an abort link`（`cmd/server/main_wbtest.mbt`） | ✅ |
| 路由查找 API | `Provider::path_for` / `Provider::url_for` 覆盖配置化路由名（含带 uid 的 `/interaction/:uid` 与 abort） | `url_for and path_for cover upstream route names`（`s46_wbtest.mbt`） | ✅ |
| 模型生命周期事件 | 通过 `Provider::on`/`off` 监听器收到上游事件名与 JSON payload（`authorization_code.*`、`access_token.*`、`refresh_token.*`、`session.saved/destroyed`、`interaction.started/ended`、`device_code.*`、`replay_detection.saved`、`grant.revoked` 等），observe 回调保留字符串事件名 | `protocol events cover interaction, session and token lifecycle`（`s46_wbtest.mbt`）、`Provider::on listeners receive lifecycle events with JSON payloads`、`device codes report saved, consumed and destroyed events`、`client assertion replay detection emits saved events`（`s47_wbtest.mbt`） | ✅ |
| `cookies` 配置 | 顶层 `cookies` 配置会话/交互/resume 名称与 `long`/`short` 的 `httpOnly`/`sameSite`（默认上游 `_session`/`_interaction`/`_interaction_resume`）；非法名称、SameSite 与签名 cookie 的 `keys` 拒绝；宿主按配置命名并清除会话 cookie | `cookies configuration names the session cookie and its attributes`、`invalid cookie configuration is refused`（`s48_wbtest.mbt`） | ✅ |
| `enableHttpPostMethods` | 默认 false；开启时必须 `cookies.long.sameSite=None`，否则配置报错；开启后 `/auth` 与 `/session/end` 接受 POST，参数只从 `application/x-www-form-urlencoded` 表单体读取（query 不合并；非表单 Content-Type 为 `invalid_request`；空体为空参数集） | `enableHttpPostMethods stays off by default and requires SameSite none`（`s49_wbtest.mbt`）、`parse_form accepts repeated resource parameters only`（`cmd/server/main_wbtest.mbt`）、`authorization.http_post_body`、`authorization.http_post_ignores_query`、`authorization.http_post_content_type`、`end_session.http_post_renders_confirm`、`end_session.http_post_confirm_redirects`（`tests/differential/run.mbtx`） | ✅ |
| `rotateRefreshToken` | 默认采用上游策略（公共且未发送方约束的令牌每次轮换，其余令牌在已过 70% 寿命时轮换，链超过一年后停止轮换）；`Provider::new(rotate_refresh_token~)` 可传 `(RefreshTokenFacts) -> Bool` 回调，配置可用布尔 `rotate_refresh_token`；策略不轮换时出示的令牌不被消耗也不替换；轮换的 `RefreshTokenFacts` 提供 `total_lifetime`/`ttl_percentage_passed`；`RefreshGrant` 持久化 `issued_at`/`initial_issued_at`/`rotations` | `refresh token facts match upstream policy arithmetic`、`a configured rotate_refresh_token callback replaces the default policy`、`a rotate_refresh_token policy that declines never spends the token`、`the configuration file reads rotate_refresh_token`（`s52_wbtest.mbt`）；`confidential refresh tokens rotate only once 70% of their lifetime passed`、`public refresh rotation keeps the chain expiry upstream's ttl preserves`（`tests/differential/differential_test.mbt`） | ✅ |
| `extraClientMetadata` | 顶层 `extra_client_metadata.properties` 列出允许的客户端自定义元数据名；`Provider::new(extra_client_metadata~)` 可同时提供 `validator`；列出的属性保存在 `Client::extra_metadata` 并随注册响应回显，未列出的自定义属性被丢弃；验证器对每个列出的属性调用一次（来源 `Configured`/`Registration`/`Update`），可赋默认值或拒绝客户端（`invalid_client_metadata` / `InvalidClientMetadata`） | `extra client metadata keeps listed properties and drops the rest`、`extra client metadata validator assigns defaults and can refuse a client`、`extra client metadata visits every listed property once per request`、`the validator sees modelled metadata and listed properties only`、`configured clients go through the extra metadata validator`、`registered clients keep extra metadata through the store round trip`、`the configuration file reads extra_client_metadata and keeps listed client properties`（`s53_wbtest.mbt`）；`extraClientMetadata keeps listed properties from configuration and registration`（`tests/differential/differential_test.mbt`）；`registration.extra_client_metadata`（`tests/differential/run.mbtx`） | ✅ |
| OIDC Core 8 / `subjectTypes` / `pairwiseIdentifier` | `subject_types` 默认 `public`（仅 `public`/`pairwise`，非空）；仅 `pairwise` 时客户端默认 `subject_type=pairwise`；`Provider::new(pairwise_identifier~)` 提供 `(subject, client) -> String`，配置用 `pairwise_identifier.salt` 的 SHA-256 派生；`sector_identifier_uri` 主机对所有客户端生效，pairwise 无 URI 时从首个 redirect 主机或 device/CIBA 的 `jwks_uri` 主机派生，多 redirect 主机或 device/CIBA 客户端必须有 sector 文档且后端授权用 `private_key_jwt`；`sub` 在 ID Token、UserInfo、内省、AccessToken JWT、logout token 与凭证中按客户端变为 pairwise 值 | `subjectTypes defaults to public and validates its members`、`pairwise sector identifiers derive from the URI or redirect host`、`pairwise clients see their pairwise sub in every client-facing artifact`、`registration parses subject_type and validates pairwise clients`、`the configuration file reads subject_types and a salted pairwise identifier`（`s54_wbtest.mbt`）；`subjectTypes pairwise derives and applies per-sector identifiers`（`tests/differential/differential_test.mbt`）；`pairwise.id_token_sub`、`pairwise.userinfo_sub`、`registration.subject_type`（`tests/differential/run.mbtx`） | ✅ |
| CORS（上游 `lib/shared/cors.js`） | 发现文档、`/jwks`、`/.well-known/openid-credential-issuer` 为 `open`；`/token` 与 `/request` 为 `clientWithDPoP`；`/token/revocation`、`/token/introspection`、`/device/auth` 为 `client`；`/credential` 为 `credential`；`OPTIONS` 预检返回 204 + `Access-Control-Max-Age: 3600` + 方法列表 + 回显请求头，响应带 `Vary: Origin`；客户端类端点在客户端认证后按默认 `clientBasedCORS` 校验 Origin（必须是该客户端 redirect URI 的 origin，`null` 拒绝），不允许时移除 `Access-Control-Allow-Origin` 并返回 `invalid_request`，客户端认证前的错误保留 CORS 头；`/token` 在消费授权码/刷新令牌之前检查且不消耗断言 `jti` | `CORS profiles follow upstream's endpoint table`、`CORS response and preflight headers follow upstream profiles`、`token CORS check is read-only and follows the client's redirect origins`（`cmd/server/main_wbtest.mbt`）；`cors.discovery_open`、`cors.discovery_preflight`、`cors.jwks_open`、`cors.jwks_preflight`、`cors.token_preflight`、`cors.par_preflight`、`cors.revocation_preflight`、`cors.introspection_preflight`、`cors.device_preflight`、`cors.credential_preflight`、`cors.token_error_open`、`cors.token_allowed_origin`、`cors.token_disallowed_origin_closed`、`cors.revocation_disallowed_origin_closed`、`cors.introspection_disallowed_origin_closed`（`tests/differential/run.mbtx`） | ✅ |

### 2.6e OID4VCI（pre-authorized code + JWT-VC / SD-JWT / mdoc）

| 条款 | 要求 | 证据 | 状态 |
| --- | --- | --- | --- |
| §11.2 | `/.well-known/openid-credential-issuer` 发布 `credential_issuer`/`credential_endpoint`/`credential_configurations_supported` | `a pre-authorized code buys a JWT-VC once the wallet proves its key`（`s26_wbtest.mbt`） | ✅ |
| §6.1 | `pre-authorized_code` 单次使用、过期即失效，换取带 `c_nonce` 的 access token | `a pre-authorized code is single use and expires` | ✅ |
| §7.2 | 凭证请求必须带 `proof`（`jwt`）：内联 JWK 签名、`aud` 为本 issuer、`nonce` 为未用过的 `c_nonce`；nonce 用过即废 | `a proof is bound to the issuer and to one nonce` | ✅ |
| §8.2 | 签发 JWT-VC：`iss`/`sub`/`iat`/`jti` 加 `vc.type`（`VerifiableCredential` + vct）与 `credentialSubject`（`id` + 账号声明） | `a pre-authorized code buys a JWT-VC once the wallet proves its key` | ✅ |
| — | 未知配置、未知 subject、令牌 scope 不含该凭证的 scope 都拒绝 | `an unknown credential configuration is refused` | ✅ |
| SD-JWT §4 | 配置了 `selective` 的声明不出现在凭据正文，只以带盐披露的摘要留在 `_sd`，`_sd_alg=sha-256`，披露附在签发 JWT 之后（`<jwt>~<disclosure>~`） | `a selective claim leaves the credential as a digest`（`s26_wbtest.mbt`） | ✅ |
| SD-JWT §5 | 摘要按规范对**base64url 编码后的披露串**做 SHA-256；披露本身是 `[salt, name, value]`，盐每次签发都不同 | 同上 | ✅ |
| SD-JWT VC §3.2.1 | 凭证以 `cnf.jwk` 绑定到 proof 中证明持有权的公钥（签名时取 `kty`/`n`/`e`） | `the credential is bound to the key that proved possession`（`s28_wbtest.mbt`） | ✅ |
| SD-JWT §6.3 | 展示必须带 `kb+jwt` 密钥绑定：`sd_hash` 覆盖 `<issuer-jwt>~…~`、`aud`/`nonce` 与验证方要求一致、`iat` 在 ±300 秒内，且签名密钥与 `cnf.jwk` 相同 | `a key-bound presentation verifies against its own nonce` | ✅ |
| SD-JWT §4 | 验证方对每条展示的披露重算 SHA-256 摘要，必须命中 `_sd` 中的某一项 | `a presentation is refused when anything does not line up` | ✅ |
| SD-JWT §6.3 | 验签走宿主注入的 `verify_issuer` 回调：`sd_jwt.mbt` 自身不持有任何密钥 | 同上 | ✅ |
| — | 没有 `selective` 声明的配置仍签发普通 `jwt_vc_json`（不带 `~` 分隔） | `a credential without selective claims stays a plain JWT-VC` | ✅ |
| 18013-5 §8.3 | 配置了 `doc_type` 的凭证以 `mso_mdoc` 签发：`Document` 包 `issuerSigned`，每条声明是带独立盐的 `IssuerSignedItem`（tag 24），摘要进 MSO 的 `valueDigests`，`digestAlgorithm=SHA-256` | `an mdoc credential carries its claims as signed elements`（`s29_wbtest.mbt`） | ✅ |
| 18013-5 §9.1 | MSO 由 COSE_Sign1（tag 18，`alg=-257`）签名，签名输入是 `["Signature1", protected, h'', payload]`；`deviceKeyInfo.deviceKey` 是钱包在 proof 中证明的持有者密钥（COSE_Key） | 同上 | ✅ |
| 18013-5 §9.3 | `validityInfo` 用 CBOR `tdate`（tag 0）写 `signed`/`validFrom`/`validUntil` | 同上 | ✅ |
| §11.2 | 发现文档按配置如实发布格式：`mso_mdoc` + `doctype`，或 `vc+sd-jwt`/`jwt_vc_json` + `vct` | 同上 | ✅ |
| 18013-5 §9.1 | 验证方 `verify_mdoc` 先验 issuer 签名，再对每条元素重算 SHA-256 并要求命中 MSO 中的摘要 | `an mdoc credential is refused when anything does not line up` | ✅ |
| §4.1.2 | `credential_offer_uri`：offer 以不可猜的 id 存在部署里，返回 `<issuer>/credential_offer/<id>`；钱包兑现一次拿到与内联 offer 完全相同的文档，记录随即删除 | `a credential offer travels as a URI and is read once`（`s31_wbtest.mbt`） | ✅ |
| §4.1.2 | offer URI 的生命周期独立于 pre-authorized code：默认 120 秒，过期后即使没被读过也不再能兑现 | `a credential offer URI expires and cannot be guessed` | ✅ |
| §6.1 | authorization_code 变体：授予的 scope 覆盖某个凭证的 scope 时，code 流换到的 token 响应直接带 `c_nonce`/`c_nonce_expires_in`，钱包据此构造 proof，`/credential` 与 pre-authorized 变体完全同一条路径 | `a code-flow token carries the credential nonce`（`s32_wbtest.mbt`） | ✅ |
| §6.1 | 刷新出来的 token 若仍授予该凭证 scope，会拿到一个新的 `c_nonce`（旧的已随凭证请求花掉） | 同上 | ✅ |
| §11.2 | 凭证发行方元数据发布 `authorization_servers`，指明由哪个授权服务器（本部署）签发用于换取凭证的 token | `a token without a credential scope carries no nonce` | ✅ |
| §9 | deferred issuance：部署当下无法签发时返回 `transaction_id` 与 `interval`；proof 在受理时校验并花掉，轮询不带 proof（持有者密钥已随事务保存） | `a deferred credential is polled until the issuer releases it`（`s33_wbtest.mbt`） | ✅ |
| §9.1 | 轮询：未就绪时仍然回同一个事务（而不是错误），已就绪时签发一次并删除事务；token 必须仍授予该凭证 scope 且属于当初受理的客户端 | 同上 | ✅ |
| RFC 9396 §2 | `authorization_details`：只接受 `type=openid_credential` 且 `credential_configuration_id` 为本部署会签发的那一个；否则 `invalid_authorization_details`，不静默忽略 | `an authorization detail is checked before anything is granted`（`s36_wbtest.mbt`） | ✅ |
| RFC 9396 §7 | 授予的 details 随 token 响应回给钱包；同时该 token 也带 `c_nonce`（它是一次凭证授权） | `an authorization detail grants a credential its scope would not` | ✅ |
| OID4VCI §5.1 | 凭证端点接受两种授权：token 的 scope 覆盖该配置，或 details 点名该配置 | 同上 | ✅ |
| RFC 9396 §7 | 刷新轮换后 token 仍回显同一份 details，并仍带新的 `c_nonce`；刷新签发的 access token 也保留这份授权 | `a refreshed token keeps the authorization details`（`s37_wbtest.mbt`） | ✅ |
## 3. 关键负向用例清单

按“攻击面 → 期望结论 → 证据”排列。每一条都在 `moon test --target native --deny-warn` 内执行，不依赖外部进程。

| 负向用例 | 期望 | 证据 |
| --- | --- | --- |
| 未登记 `client_id` | `invalid_request`，不建交互 | `unknown clients fail before an interaction can be created` |
| 未登记/通配/带路径回环回调 | 拒绝注册与授权 | `callback matching is exact rather than prefix host or wildcard matching` |
| `response_type=token` 单独使用 | `unsupported_response_type` | `implicit response type is outside this code flow profile` |
| `response_type` 未在部署 `response_types` 里配置（如默认下的 `code token`） | `unsupported_response_type`，经可信 `redirect_uri` 返回 | `response_types drive discovery, the grant list and the authorize check`、`authorization.response_type_not_configured` |
| 请求的 `response_type` 不在客户端登记的 `response_types` 里 | `invalid_request` | `a client may only request response types it and the deployment allow` |
| 请求未登记 scope 或越权 scope | `invalid_scope` | `OIDC scope is required and privilege escalation is refused` |
| 缺 `code_challenge` / 用 `plain` / 非法 challenge 语法 | `invalid_request` | `S256 challenge syntax is mandatory` |
| verifier 不匹配 | `invalid_grant`，且码被烧掉 | `incorrect verifier burns authorization code` |
| 授权码过期 | `invalid_grant` | `code expires before token exchange` |
| 授权码重放 | `invalid_grant` + 撤销关联 access token | `authorization code replay revokes its access token` |
| 其他已注册客户端换别人的码 | `invalid_grant`，码被烧掉 | `an authorization code cannot be redeemed by another client` |
| confidential 客户端错 secret / 缺 secret | `invalid_client`，码不可再用 | `wrong client secret burns the code instead of leaving it usable` |
| public 客户端带 secret、confidential 客户端不带 | `invalid_client` | `public clients cannot add a secret and confidential clients cannot omit one` |
| 同时给 secret 与 JWT 断言 | `invalid_client` | `resolve_client refuses two credential kinds at once` |
| JWT 断言错算法 / 错 `kid` / 错受众 / 过期 / 重放 | `invalid_client` | `client_secret_jwt accepts HS256 and rejects invalid assertions`、`private_key_jwt verifies RS256 against registered JWKS` |
| TLS 认证无受信代理头或 subject 不符 | `invalid_client` | `tls_client_auth requires the trusted proxy and a matching subject` |
| refresh 令牌重放 | `invalid_grant` + 撤销整个 family | `refresh token replay revokes the whole family` |
| 刷新时扩大 scope | `invalid_scope` | `refresh cannot widen scope or cross clients` |
| 跨客户端刷新 | `invalid_client` | 同上 |
| 过期或未知 refresh 令牌 | `invalid_grant` | `refresh honours expiry and reports unknown tokens` |
| 撤销别人的令牌 | 无效果（200，令牌仍可用） | `revocation removes access and refresh grants for the owning client only` |
| 内省别人的令牌 | `active: false` | `introspection answers only the owning client and reports inactive tokens` |
| device 轮询过快 / 未批准 / 拒绝 / 过期 | `slow_down` / `authorization_pending` / `access_denied` / `expired_token` | `device authorization polls pending, slow_down and then issues tokens`、`device authorization reports access_denied and expired_token` |
| device code 被其他客户端兑换 | `invalid_grant` | `device token is bound to the client that requested it` |
| `request_uri` 重复使用 / 换客户端 / 过期 / 篡改参数 | `invalid_request` | `pushed authorization requests are one-time and preserve the request`、`pushed authorization is bound to its client and expires`、`request_uri parameters cannot be tampered with at authorize` |
| request object 签名错误 / `aud` 不符 / 过期 | `invalid_request` | `request objects verify signatures audience and client binding` |
| 向未启用加密的部署发送加密 request object | `invalid_request` | `an encrypted request object needs a deployment key` |
| 加密 request object 无法用部署密钥打开 | `invalid_request` | 同上 |
| 注册元数据自相矛盾 | 拒绝并说明字段 | `dynamic registration rejects inconsistent metadata` |
| `id_token_hint` 签名错误 / issuer 不符 / 已过期 | 拒绝退出 | `id_token_hint verifies signature issuer and expiry` |
| UserInfo 用无 `openid` scope 的令牌 | `insufficient_scope`，HTTP 403 | `userinfo requires a token issued with the openid scope`、`userinfo maps scope failures to 403 and malformed requests to 400` |
| UserInfo 请求未授权的 scope | `insufficient_scope`，描述里点名缺失的 scope | `userinfo rejects a scope the token was not granted` |
| UserInfo 的 `scope` 含非法字符或为空 | `invalid_request`，HTTP 400 | `userinfo rejects a malformed scope parameter` |
| DPoP proof 重放 | 拒绝 | `DPoP proofs verify and reject replay and target mismatch` |
| DPoP `htu` 与实际端点不符 | 拒绝 | 同上 |
| DPoP 缺 `ath` | 拒绝 | 同上 |
| DPoP 绑定令牌缺 proof / 换密钥 | `invalid_token` | `a DPoP-bound access token requires the same jkt` |
| DPoP 绑定的 refresh 令牌缺 proof | `invalid_grant`，且不消耗令牌 | `a DPoP-bound refresh token requires the same key` |
| `prompt=none` 且未登录 | `login_required`，经 `redirect_uri` 返回并带 `state` | `prompt=none answers an error response instead of a form` |
| `prompt=none` 且未记住同意 | `consent_required` | `prompt=none needs both a session and a stored consent` |
| `prompt=none` 且 `max_age` 已过期 | `login_required` | `prompt=none reports login_required when max_age has expired` |
| `prompt=none login` 组合、未知 `prompt`、空 `prompt` | `invalid_request` | `unknown prompt values and negative max_age are request errors` |
| 负数 `max_age` | `invalid_request` | 同上 |
| 可信客户端的非法 scope | `invalid_scope` 经 `redirect_uri` 返回，带 `state` | `a parameter error is reported through the trusted redirect_uri` |
| 非法 `prompt` 值（可信客户端） | `invalid_request` 经 `redirect_uri` 返回（不再落本地 400） | 同上 |
| 非法 `response_mode` / hybrid 缺 `nonce` | `invalid_request`，且回到该响应类型的默认模式（fragment） | `a rejected request answers where its response type expects` |
| 不在 profile 内的 `response_type` | `unsupported_response_type`，经 query 返回 | 同上 |
| 未登记 `client_id` 或 `redirect_uri` | 本地 400，不重定向 | `an untrusted client or redirect is answered locally` |
| 缺失 `response_type`/`scope`/`code_challenge`/`code_challenge_method` | `invalid_request`（“is required”），经 `redirect_uri` 返回 | `a missing required parameter is invalid_request, not a local error` |
| 缺失 `client_id`/`redirect_uri` | 本地 400，不重定向 | `a missing client_id or redirect_uri stays local` |
| 证书绑定的令牌缺证书 / 换证书 | `invalid_token` | `a certificate-bound token needs the same certificate` |
| 证书绑定的 refresh 令牌缺证书 | `invalid_grant`，且不消耗令牌 | `a certificate-bound refresh token needs the same certificate` |
| 开启证书绑定但未信任代理 | 配置阶段拒绝 | `certificate binding without a trusted proxy is refused` |
| 注册 `RSA1_5`、不支持的 `enc`、无密钥的加密 ID Token | `InvalidClient`（配置阶段） | `encrypted ID Tokens need a key and a supported algorithm` |
| DPoP proof 缺当前 nonce / 带旧 nonce（启用 `require_dpop_nonce` 时） | `use_dpop_nonce` + `DPoP-Nonce` 头 | `DPoP nonces are required only when the deployment asks` |
| 请求 `query.jwt` 但响应类型是 hybrid | `invalid_request`，且仍以 `fragment.jwt` 封装 | `query.jwt is refused for a hybrid response type` |
| 拒绝同意（JARM 请求） | `access_denied` 封在签名响应里，带 `state` | `a denied consent is sealed too` |
| 参数错误（JARM 请求） | `invalid_scope` 封在签名响应里 | `a rejection keeps the JARM channel when the mode was illegal` |
| 请求未登记的资源指示符 / 畸形资源 | `invalid_target`，经 `redirect_uri` 返回 | `an unregistered or malformed resource is invalid_target` |
| token 请求换成另一个资源 | `invalid_target` | `the token request cannot substitute another resource` |
| 刷新换成另一个资源 | `invalid_target`，且不消耗刷新令牌 | `a refresh cannot move to another resource` |
| 用资源令牌调 `/me` | `invalid_token` | `an authorized resource becomes the access token audience` |
| token 请求只重复了多资源授权的一部分 | `invalid_target` | `the token request repeats the granted resource set` |
| 多资源授权里有一个未登记的资源 | `invalid_target`（整单拒绝，不静默缩窄） | `client_credentials can name several resources` |
| 表单里重复 `resource` 以外的参数 | 400 参数错误 | `parse_form accepts repeated resource parameters only`（`cmd/server`） |
| device 授权请求未登记的资源 | `invalid_target` | `the device grant carries its resource into the access token` |
| `claims` 要求无法提供的 essential claim | `invalid_request` | `userinfo returns only the claims the caller asked for` |
| `claims` 不是对象 / `userinfo` 不是对象 / 条目不是 null 或对象 | `invalid_request` | 同上 |
| 篡改的快照文档 | 拒绝恢复而不是静默重置 | `a corrupt state document is rejected instead of silently reset` |
| CIBA 请求不带 hint / scope 未登记 / 未知客户端 | `invalid_request` / `invalid_scope` / `invalid_client` | `a backchannel request needs a hint and a registered scope` |
| CIBA 轮询过快 | `slow_down`，间隔 +5s | `an approved backchannel request yields tokens when the client polls` |
| CIBA 请求被拒绝 | `access_denied` | `a denied backchannel request reports access_denied` |
| CIBA 请求过期 | `expired_token`，且不能再批准 | `an expired backchannel request reports expired_token` |
| 用别的客户端兑换 CIBA 请求 | `invalid_grant` | `a backchannel request is bound to the client that asked` |
| poll-only 部署收到 `client_notification_token`，或客户端没登记通知端点 | `invalid_request` | `a notification token needs support and an endpoint` |
| token exchange 尝试扩大 scope | `invalid_scope` | `an exchange cannot widen the scope` |
| token exchange 只给 `actor_token` 或只给 `actor_token_type` | `invalid_request` | `an actor token is validated like a subject token` |
| actor 令牌类型不是 access token | `invalid_request` | 同上 |
| actor 令牌未知/过期/属于别的客户端 | `invalid_grant` | 同上 |
| token exchange 用未知/过期/别人的 subject token | `invalid_grant` | `only the token's own client may exchange it`、`an expired subject token cannot be exchanged` |
| token exchange 指定未登记 audiences | `invalid_target` | `an exchange names an audience this deployment serves` |
| token exchange 的 `subject_token_type`/`requested_token_type` 不是 access token | `invalid_request` | `only the token's own client may exchange it` |
| `fapi` 部署加载共享密钥或 public client | 配置阶段 `InvalidClient` | `a FAPI deployment refuses symmetric and public clients` |
| `fapi` 部署收到 hybrid 请求 | `invalid_request` | `a FAPI deployment takes only the code response type` |
| `fapi` 部署签发未绑定 DPoP/mTLS 的 access token | `invalid_request` | `a FAPI deployment mints only sender-constrained tokens` |
| 注册时 `jwks_uri` 拉不到 / 返回空 keys / 不是 JSON，或与 `jwks` 同时出现 | 注册拒绝 | `a fetched jwks_uri becomes the client's keys` |
| 注册的 `redirect_uri` 不在 `sector_identifier_uri` 列表中 | 注册拒绝 | `a sector identifier must list every redirect_uri` |
| 注册用明文 http 的 helper 文档 URL | 注册拒绝 | `a plain http helper URL is refused` |
| 会话结束后继续使用会话绑定的 access token | `invalid_token`，内省 `active:false` | `a session-bound token stops working when the session ends` |
| 会话结束后用会话绑定的 refresh token 换新 | `invalid_grant` | 同上 |
| 注册入口设置了 initial access token 但请求不带/带错凭据 | 401，不入库 | `the registration endpoint is closed once an initial access token is set`（`cmd/server`） |
| 退出时使用未登记的 `post_logout_redirect_uri`，或只给客户端/只给地址 | 拒绝（400），不重定向 | `a post_logout_redirect_uri must be one the client registered`（`cmd/server`） |


| 凭证请求用错 issuer 作为 `aud`、或用未发放/已用过的 `c_nonce` | `invalid_proof` | `a proof is bound to the issuer and to one nonce` |
| 凭证请求不带 `proof` / `proof_type` 不是 `jwt` | `invalid_proof` | 同上 |
| 重复使用 pre-authorized code | `invalid_grant` | `a pre-authorized code is single use and expires` |
| 过期的 pre-authorized code | `invalid_grant` | 同上 |
| 请求未配置或不存在的 credential configuration | `invalid_request` | `an unknown credential configuration is refused` |
| 展示的 `nonce` 或 `aud` 与验证方要求的不同 | 拒绝 | `a presentation is refused when anything does not line up`（`s28_wbtest.mbt`） |
| 展示末尾没有 `kb-jwt`（不是三段 JWS） | 拒绝 | 同上 |
| `kb-jwt` 由另一把密钥签名（与 `cnf.jwk` 不符） | 拒绝 | 同上 |
| 披露被替换成 issuer 从未加过盐的声明 | 拒绝（摘要不命中 `_sd`） | 同上 |
| `kb-jwt` 的 `sd_hash` 不覆盖本次展示（重放别人的展示） | 拒绝 | 同上 |
| issuer 签名不被验证方回调接受 | 拒绝 | 同上 |
| mdoc 由另一把密钥签名 | 拒绝（`the issuer signature does not verify`） | `an mdoc credential is refused when anything does not line up`（`s29_wbtest.mbt`） |
| mdoc 字节被改动 | 拒绝（解析失败或摘要不命中） | 同上 |
| mdoc 的元素不是 MSO 摘要过的那条（签名仍有效） | 拒绝（`an element does not match its digest`） | 同上 |
| 配置了 `doc_type` 但部署没有注入凭证签名密钥 | `invalid_request` | `a deployment without a credential key cannot issue mdoc` |
| ECDH-ES 的 request object 被封给另一把 EC 密钥 | 拒绝（`the request object cannot be opened`） | `an ECDH-ES request object needs the key it was sealed to`（`s30_wbtest.mbt`） |
| 部署只有协商密钥、却收到 RSA 封装的 request object（反之亦然） | 拒绝（缺对应密钥） | 同上 |
| request object 的 JWE 头声明本实现不支持的算法 | 拒绝 | 同上 |
| `authorization_details` 的 type 不是 `openid_credential` | `invalid_authorization_details` | `an authorization detail is checked before anything is granted`（`s36_wbtest.mbt`） |
| `authorization_details` 点名未配置的凭证 / 缺少 `credential_configuration_id` | `invalid_authorization_details` | 同上 |
| token 既没有该凭证的 scope、也没有对应 detail 时请求该凭证 | `insufficient_scope`（且 token 不带 `c_nonce`） | 同上 |
| 猜一个不存在的 `credential_offer` id | `invalid_request` | `a credential offer URI expires and cannot be guessed`（`s31_wbtest.mbt`） |
| 同一个 offer URI 兑现两次 | 第二次 `invalid_request`（记录已删） | `a credential offer travels as a URI and is read once` |
| 过期未被读过的 offer URI | `invalid_request` | `a credential offer URI expires and cannot be guessed` |
| 为未配置的凭证或未知 subject 申请 offer URI | `invalid_request`，不写入任何记录 | 同上 |
| 授权码流程换到的 token 不含任何凭证 scope | 响应里没有 `c_nonce`（不会凭空给凭证开道） | `a token without a credential scope carries no nonce`（`s32_wbtest.mbt`） |
| 用同一个 `c_nonce` 连续请求两次凭证 | 第二次 `invalid_proof` | `a code-flow token carries the credential nonce` |
| 用已经花掉过的 proof 再申请一次延时签发 | `invalid_proof` | `a deferred credential cannot be claimed without its transaction`（`s33_wbtest.mbt`） |
| 轮询一个不存在的 transaction id | `invalid_request` | 同上 |
| 事务超过 600 秒仍未释放 | `invalid_request`，事务被删除 | 同上 |
| 对过期/不存在的事务调 `release_deferred` | 返回 false | 同上 |
## 4. 未覆盖项与原因

| 未覆盖项 | 原因 | 后续 |
| --- | --- | --- |
| JWE ID Token（`id_token_encrypted_response_alg`） | 已实现（S16/S19，见 §2.14）：`RSA-OAEP(-256)` 配 `A256GCM` 或 CBC-HMAC 三档 | — |
| mdoc 的 `DeviceAuth`/`x5c` 与凭证状态列表 | 签发与校验到 issuer 为止：设备签名是钱包的、证书链与状态列表需要一套本部署没有的 PKI | 可扩展 |
| JARM（`response_mode=jwt`） | 未要求客户端预注册 `authorization_signed_response_alg`，请求即声明支持 | 与上游的已知差异 |
| CIBA 的 `ping`/`push` 交付的**投递** | 引擎已能产生要送的东西（`CibaDelivery`），但送出去属于宿主：参考宿主默认 `ciba_delivery_modes=["poll"]`，开启 ping/push 的部署必须自己实现带通知令牌的 POST（含重试/超时） | 宿主实现 |
| token exchange 的 JWT subject token（`urn:ietf:params:oauth:token-type:jwt`） | 只接受本部署签发的 access token 作为主体/行动方；接受外部 JWT 需要一套独立的信任锚配置 | 可扩展 |
| FAPI 的一致性认证 | `fapi` 开关只实现了引擎能自行判定的三条规则；PAR-only、响应模式限制、证书绑定 refresh token 属宿主策略；审计与认证需 OIDF 套件（Docker + Node） | 需外部流程 |
| 自定义 CORS 中间件 / `clientBasedCORS` 回调 | 宿主固定实现上游默认规则（Origin 必须是 redirect origin），未提供应用层覆盖入口 | 可扩展（见 DIVERGENCES D-016） |
| 第三方一致性认证 | 没有 OIDF 认证；未运行 conformance suite | 见 §5 |

## 5. 复现方式

服务端全部证据由仓库内的 MoonBit 测试产生：

```sh
moon fmt --check
moon check --target native --deny-warn
moon test --target native --deny-warn   # 292 项，含本文引用的全部断言
moon build --target native --deny-warn
```

HTTP 层的独立客户端证据（需要 Python 3.12+，本次开发环境未执行，由 CI 覆盖）：

```sh
python scripts/client_demo.py
python scripts/restart_check.py
python scripts/rp_flow_check.py
python scripts/interop_authlib.py
```

上游 `certification/` 是“启动 OpenID Foundation conformance suite 的配置”，本身不含测试用例；要真正跑认证套件需要 Docker + Node（本仓库不引入 Node 运行时，只把它当外部验证工具）。步骤：

1. `moon build --target native` 后启动 `cmd/server`，由前置代理终止 TLS（套件要求 https issuer）；
2. 以 `certification/oidc/plan.json` 模板生成 plan，填写 issuer、client 与登录页选择器（我们的登录表单字段为 `login`/`password`，与上游模板一致）；
3. 在 conformance suite 中执行 `oidcc-basic-certification-test-plan`；`prompt` 相关用例当前会失败，对应 §4。

## 6. 维护约定

- 新增行为必须同时新增一条断言，并在 §2 或 §3 表格中登记；没有登记的测试视为不受本文保护。
- 修复 §4 中任一项时，把对应行从 §4 移到 §2，并补一条负向用例到 §3。
- 本文只描述仓库内真实执行的断言；外部脚本与 CI 结果单独标注，不混入 ✅。
