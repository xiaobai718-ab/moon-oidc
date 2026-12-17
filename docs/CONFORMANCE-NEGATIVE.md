# 关键负向用例清单

（从 `docs/CONFORMANCE.md` §3 拆出的负向用例表。）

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
