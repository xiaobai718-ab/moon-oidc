# MoonOIDC

[![CI](https://github.com/xiaobai718-ab/moon-oidc/actions/workflows/ci.yml/badge.svg)](https://github.com/xiaobai718-ab/moon-oidc/actions/workflows/ci.yml)

后续开发接手请先阅读：[当前实现与剩余工作](docs/CURRENT_IMPLEMENTATION.md) · [下一轮任务交接](docs/NEXT_AI_HANDOFF.md) · [分片实现与实际验证记录](docs/PORTING_WORKLOG.md)。旧阶段指南和旧测试数量仅作历史背景。

**12月31日验收交接：[剩余移植任务、源码入口、完成标准与最终验证命令](docs/DEADLINE_HANDOFF_2026-12-31.md)。** 已确认绿色CI基线为`3315eae`，接手模型可直接按文档继续。

MoonBit 原生 OAuth 2.0 / OpenID Connect 授权服务器，主要移植参考：[node-oidc-provider](https://github.com/panva/node-oidc-provider)。

**当前状态：目标为 node-oidc-provider v9.16.1 的功能与行为移植，并按上游实测校验。**

完整移植仍在进行。此前 122/122 verified 只证明登记条目的代表性测试，不能代表上游全部功能与行为已一致。对原先 12 条接受差异的逐项复核、已补实现及剩余工作，见 [接受差异复核与移植清单](docs/parity/ACCEPTED-DIFF-REVIEW.md)。能力状态以 [PARITY.md](docs/parity/PARITY.md) 为准；不再把缺少的回调、算法和模型能力归为默认接受。

`verified` 的含义是与真实上游实测比对过，而不是“文件存在”。做法是 `tests/differential/upstream/`：`server.mjs` 以与 MoonOIDC 相同的逻辑配置启动 `oidc-provider@9.16.1`（commit `6b5d64a`），`drive.mjs` 用同一套步骤分别打两边并逐成员比对：

```sh
node tests/differential/upstream/server.mjs &
node tests/differential/upstream/drive.mjs --base http://127.0.0.1:43202 --out upstream.json
node tests/differential/upstream/drive.mjs --base http://127.0.0.1:43181 --out moonoidc.json
node tests/differential/upstream/drive.mjs --compare upstream.json moonoidc.json
```

最新本地双边比对：74 项可比较观测中 67 项一致；7 项差异分别涉及 CIBA 客户端资格、授权 POST 错误呈现、加密发现成员及部署密钥。详情见复核文档；不能将这些结果解释成完整移植通过。

功能覆盖：登录与授权同意、一次性授权码 + PKCE S256、RS256 ID Token、JWT/不透明 Access Token、Discovery/JWKS/UserInfo、可配置多客户端（public/confidential）与多账号、PBKDF2 密码记录、文件持久化与可重启的密钥连续性、Refresh Token 轮换与重放撤销、撤销/内省端点、浏览器会话 SSO 与 RP 发起退出、PAR、JAR、动态注册、device、CIBA、token exchange、DPoP、mTLS 绑定、JWE、JARM、OID4VCI，以及两个真实回调示例应用与 Authlib 第三方客户端互操作。

## 一条命令复现客户端案例

已验证工具链：MoonBit 0.1.20261126、Windows Native；构建需要 MoonBit 支持的 C 工具链，外部验证脚本需要 Python 3（仅标准库）。

```sh
moon check --target native --deny-warn
moon test --target native --deny-warn
moon build --target native --deny-warn
python scripts/client_demo.py --report docs/mvp-example.json
```

客户端自动启动临时 loopback 实例，执行真实 HTTP 登录授权流程、验签和反向检查，再关闭服务。正常输出包括 PASS: authorization code + PKCE login MVP，及身份结果：

```json
{"sub":"demo-user","name":"Alice (local demo)","email":"alice@example.test","email_verified":false}
```

- [真实客户端输入、交换请求、完整 Token 响应、验签后 claims 和 UserInfo](docs/mvp-example.json)。记录由实际运行生成；其中 Access Token 已被重放测试撤销，实例和临时私钥已销毁，不能作为另一实例的凭据使用。
- [流程与重新申报说明](docs/resubmission.md)。

服务端的 HTTP、授权状态机、SHA-256 和 RSA 签名均为 MoonBit。Python 只扮演外部客户端，使用标准库模幂和 SHA-256 独立验证 RS256 PKCS#1 v1.5 签名，不参与服务端凭据生成。

## 配置、账号与客户端

服务不再把客户端和账号写死在代码里。默认读取 `config/demo.json`（可用 `MOON_OIDC_CONFIG` 指定其他路径）：

```json
{
  "allow_loopback_http": true,
  "clients": [
    {"client_id": "demo-web", "redirect_uris": ["http://127.0.0.1:8080/callback"], "scopes": ["openid", "profile", "email", "offline_access"], "grant_types": ["authorization_code", "refresh_token"]},
    {"client_id": "demo-app", "redirect_uris": ["http://127.0.0.1:8081/callback"], "scopes": ["openid", "profile"]},
    {"client_id": "demo-confidential", "redirect_uris": ["http://127.0.0.1:8082/callback"], "scopes": ["openid", "profile"],
     "token_endpoint_auth_method": "client_secret_basic", "client_secret_hash": "pbkdf2-sha256$..."}
  ],
  "users": [
    {"sub": "demo-user", "username": "alice", "password_hash": "pbkdf2-sha256$...", "name": "Alice (local demo)", "email": "alice@example.test", "email_verified": false}
  ]
}
```

- `users[].sub` 是该用户的稳定 OIDC subject；`users[].password_hash` 只接受 `pbkdf2-sha256$迭代次数$salt$派生密钥` 记录，不接受明文或普通 SHA-256。
- 文件里的 `issuer` 可省略：省略时宿主按监听端口生成 `http://127.0.0.1:<port>`（仅当 `allow_loopback_http` 为 true 时合法）；`MOON_OIDC_ISSUER` 可覆盖两者，便于放到 TLS 终止代理之后。
- 每个客户端有独立回调和 scope；请求未注册的 scope 会在 `/auth` 直接返回 `invalid_scope`，不同客户端的授权码不能互用。
- `token_endpoint_auth_method` 默认与上游一致为 `client_secret_basic`（需要 `client_secret_hash`）；public client 须显式配置 `"token_endpoint_auth_method": "none"`（`config/demo.json` 的 `demo-web`/`demo-app` 已显式配置）。可选值还有 `client_secret_post`、`client_secret_jwt`、`private_key_jwt`、`tls_client_auth`、`self_signed_tls_client_auth`。客户端 `response_types` 默认 `["code"]`，显式 `[]` 表示不允许任何授权响应类型；`require_signed_request_object`、`require_pushed_authorization_requests`、`request_object_encryption_alg/enc`、`dpop_bound_access_tokens`、`tls_client_certificate_bound_access_tokens` 可按功能开关登记并在授权/PAR/token端点强制执行。顶层 `"jwks": {"keys": [...]}` 可注入发行方私有密钥集合（严格校验，`/jwks` 只发布公钥；外部签名键通过 `Provider::new(external_signing_keys=...)`，需开启 `features.externalSigningSupport`）。凭据必须与方法匹配：basic/post 用 `client_secret_hash`（PBKDF2）；`client_secret_jwt` 用 `client_secret_jwt_key`（HS256 共享密钥，配置里是明文，必须像任何客户端密钥一样保护）；`private_key_jwt` 用 `client_jwks`（内联 RSA `{kid,n,e}` 公钥，不含私钥）；`tls_client_auth` 用 `tls_client_auth_subject`，并且顶层必须显式设置 `"trust_proxy_client_cert": true`，服务只信任可信代理写入的 `X-Client-Cert-Subject`。凭据缺失、多套并用或不匹配都会返回 401，不会退化成无认证。
- 顶层 `"certificate_bound_access_tokens": true`（需同时开启 `trust_proxy_client_cert`）让签发的 access/refresh token 绑定到客户端证书：代理转发 base64 DER 的 `X-Client-Cert`，服务自己算 SHA-256，写入 `cnf["x5t#S256"]`；绑定的令牌后续调用 `/me` 或刷新时必须给出相同证书，`/token/introspection` 会返回 `cnf`。
- 顶层 `"require_dpop_nonce": true` 要求带 DPoP proof 的请求使用服务当前发布的 nonce：缺失或过期时返回 `use_dpop_nonce` 并在 `DPoP-Nonce` 头里给出新值，客户端重试即可。
- 顶层 `"fapi": true` 启用 FAPI 风格的收紧：只接受非对称客户端认证（`private_key_jwt`/`tls_client_auth`）、只接受纯 `code` 响应类型、access token 必须带 DPoP `jkt` 或 mTLS 证书（否则 `invalid_request`）。PAR-only 等宿主层策略不在此开关内。
- 顶层 `"session_bound_tokens": true` 让带 `sid` 的令牌跟浏览器会话同命：会话结束时 access token 立即在 `/me` 失效、刷新返回 `invalid_grant`、内省变 `active:false`；不开时保持旧语义（退出只结束会话，已签发令牌按自身有效期生效）。
- 顶层 `"resources": ["https://api.example.com"]` 列出愿意为之签发令牌的资源（RFC 8707）：授权请求或 token 请求带 `resource`（可重复）时，access token 的 `aud` 是该资源；点名多个资源时 `aud` 是数组，重复同一个 URI 只算一次。请求里只要有一个未登记的资源，整单返回 `invalid_target`；这类令牌不能用于 `/me`。
- 客户端可用 `"introspection_signed_response_alg": "RS256"`（及可选的 `"introspection_encrypted_response_alg"`/`"introspection_encrypted_response_enc"`）要求内省响应为 RFC 9701 JWT：请求带 `Accept: application/token-introspection+jwt` 时，`/token/introspection` 返回带 `typ=token-introspection+jwt` 的紧凑 JWT（`token_introspection` 成员是同一份 RFC 7662 对象，外层含 `iss`/`aud`/`iat`），`Content-Type: application/token-introspection+jwt; charset=utf-8`；未协商该媒体类型时仍返回 JSON，要求加密的客户端缺少该 Accept 值会被拒绝。可选算法/加密算法在配置与动态注册阶段按发现文档校验。
- 客户端可用 `"userinfo_signed_response_alg": "RS256"`（及可选的 `"userinfo_encrypted_response_alg"`/`"userinfo_encrypted_response_enc"`；加密时签名算法必填，公钥放在 `client_jwks`）要求 UserInfo 返回 JWT（OIDC Core 5.3.2）：claims 为同一份 UserInfo 对象加 `iss`/`aud`/`iat`/`exp`（`exp` 等于该 Access Token 的到期时间），`Content-Type: application/jwt`；加密使用 RSA-OAEP/RSA-OAEP-256 配 A256GCM 或 CBC-HMAC 族。`features.jwtUserinfo` 依赖 `userinfo`。
- 顶层 `enable_http_post_methods`（需配 `cookies.long.sameSite` 为 `None`）开启上游 `enableHttpPostMethods`：`/auth` 与 `/session/end` 额外接受 POST，参数只从 `application/x-www-form-urlencoded` 表单体读取（query 不合并，非表单 Content-Type 返回 `invalid_request`，空体视为空参数集）；默认关闭，和上游一样必须同时把 `cookies.long.sameSite` 设为 `None` 才能启用。
- 顶层 `response_types` 列出支持的授权响应类型（上游 `responseTypes`）。默认与上游一致：`["code id_token", "code", "id_token", "none"]`——从授权端点直接发 access token 的 `code token`、`code id_token token`、`id_token token` 默认关闭（RFC 9700），显式配置后才接受并在发现文档里加入 `implicit` 授权类型（不再有 `code` 响应类型时 `authorization_code` 也从发现文档去掉）；每个值按上游 `checkResponseTypes` 规范化成无序集合（未知片段、`none` 与其它并用、单独的 `token` 在加载配置时拒绝）。客户端可用 `"response_types"` 收窄自己可请求的类型（必须是部署配置的子集，否则配置阶段拒绝；请求不在自己列表内返回 `invalid_request`），动态注册的 `response_types` 同样按部署支持集合规范化校验并随存储保留。
- 顶层 `allow_omitting_single_registered_redirect_uri`（默认 true）允许只登记一个回调 URI 的客户端在授权请求中省略 `redirect_uri`（token 端点带 S256 PKCE 时也可省略）；`accept_query_param_access_tokens`（默认 false）控制 `/me` 是否接受 query 里的 access_token；`conform_id_token_claims`（默认 true）让 scope 点名的声明留在 UserInfo（只有 `id_token` 响应、资源 audience 或禁用 UserInfo 时才进入 ID Token），设为 false 则 ID Token 也包含 scope claims；`acr_values` 列出自支持的认证上下文类并发布为 `acr_values_supported`；`discovery` 对象向发现文档追加部署自定义成员（标准派生成员不可覆盖）。
- 发现文档的成员集按上游 `lib/actions/discovery.js` 对齐：发布 `claims_parameter_supported`、`authorization_response_iss_parameter_supported`，`request_parameter_supported` 为 true、`request_uri_parameter_supported` 为 false；`backchannel_logout_supported`/`backchannel_logout_session_supported` 仅在 `backchannelLogout` 开启时发布（关闭时 `logout_token` 也被拒绝且宿主不发送 back-channel logout token）；不再输出上游没有的 `require_pushed_authorization_requests: false`、`revocation_endpoint_auth_methods_supported`、`introspection_endpoint_auth_methods_supported`；`response_modes_supported` 使用上游顺序；`token_endpoint_auth_signing_alg_values_supported` 只列当前使用的 JWT 客户端认证方法对应算法（HS256 / RS256），没有使用 JWT 认证方法时省略该成员（见 `docs/parity/DIVERGENCES.md` D-015）。
- 宿主按上游 `lib/shared/cors.js` 与 `initialize_app.js` 的 CORS 表为各端点加 CORS：发现文档、`/.well-known/oauth-authorization-server`、`/jwks` 与 `/.well-known/openid-credential-issuer` 为 `open`（GET，不暴露响应头）；`/token` 与 `/request` 为 `clientWithDPoP`（POST，开启 nonce 时暴露 `DPoP-Nonce`，另加 `WWW-Authenticate`）；`/token/revocation`、`/token/introspection`、`/device/auth` 为 `client`（POST，只暴露 `WWW-Authenticate`）；`/credential` 同 `clientWithDPoP`。`OPTIONS` 预检返回 204、`Access-Control-Max-Age: 3600`、允许的方法并回显请求头，所有响应带 `Vary: Origin`。客户端类端点在客户端认证后按默认 `clientBasedCORS` 校验 `Origin`（必须是该客户端某个 redirect URI 的 origin，`null` 拒绝）：不允许时去掉 `Access-Control-Allow-Origin` 并返回 `invalid_request`（`origin ... not allowed for client: ...`），客户端认证前的错误保留 CORS 头；`/token` 的检查发生在授权码/刷新令牌被消费之前，且读取客户端身份时不消耗 JWT 断言的 `jti`（见 `docs/parity/DIVERGENCES.md` D-016）。
- 顶层 `"features"` 可逐个启用或关闭已实现的功能（`userinfo`、`introspection`、`revocation`、`deviceFlow`、`ciba`、`pushedAuthorizationRequests`、`registration`、`registrationManagement`、`rpInitiatedLogout`、`backchannelLogout`、`jwtUserinfo`、`jwtIntrospection`、`webMessageResponseMode`、`attestClientAuth`、`clientIdMetadataDocument`），写法与上游一致：`"userinfo": false` 或 `"userinfo": {"enabled": false}`。关闭后对应路由不再挂载（404），发现文档同步去掉该端点及依赖它的授权类型（`device_code`、`ciba`）；未知开关名、`registrationManagement` 而无 `registration` 等组合在加载配置时拒绝；关闭 `userinfo`/`introspection` 会同时关闭未显式开启的 `jwtUserinfo`/`jwtIntrospection`。默认开关按固定上游 v9.16.1 配置；扩展和实验能力需显式开启（`config/demo.json` 为显式开启扩展的示例）；两个 experimental 能力 `attestClientAuth`、`clientIdMetadataDocument` 按上游默认关闭，可在 `features` 中显式开启（D-021、D-022）。
- 顶层 `"ttl"` 覆盖凭据/会话寿命（默认与上游一致），`"routes"` 重映射端点路径（默认与上游一致），`"cookies"` 配置 cookie 名称与属性（上游默认 `_session`/`_interaction`/`_interaction_resume`；`names.session`/`interaction`/`resume` 与 `long`/`short` 的 `httpOnly`/`sameSite` 可改，`keys` 支持 Keygrip 默认 HMAC-SHA1 的 `.sig` 签名与轮换，支持 domain/path/secure/signed 配置）。顶层 `"rotate_refresh_token"` 可设 `true`/`false` 固定刷新轮换策略；不写时采用上游 `rotateRefreshToken` 默认策略：公共且未发送方约束的 refresh token 每次刷新都轮换，其余令牌在已过 70% 寿命时轮换、整条链超过一年后停止轮换；策略不轮换时出示的令牌不被消耗也不替换（响应返回同一值），轮换时公共客户端保持原到期时间（见 `docs/parity/DIVERGENCES.md` D-017）。
- 顶层 `"extra_client_metadata": {"properties": [...]}` 列出允许客户端携带的自定义元数据名（上游 `extraClientMetadata`）：配置的客户端与 `POST /reg`、`PUT /reg/:id` 元数据里这些属性原样保留并随注册响应回显，其它未列出的自定义属性一律丢弃；库侧通过 `Provider::new(extra_client_metadata~)` 传入 `ExtraClientMetadata`（`properties` + `validator`），验证器对每个列出的属性各调用一次（配置客户端、注册与更新），可赋默认值或拒绝客户端（注册返回 `invalid_client_metadata`，配置客户端使配置报错）（见 `docs/parity/DIVERGENCES.md` D-018）。
- 顶层 `"subject_types"` 配置支持的 sub 类型（上游 `subjectTypes`，默认 `["public"]`，可含 `"pairwise"`）；库侧通过 `Provider::new(subject_types~, pairwise_identifier~)` 提供 `(subject, client) -> String` 实现，配置文件用 `"pairwise_identifier": {"salt": "..."}` 按 `sha256(sector + sub + salt)` 十六进制派生。客户端可设 `"subject_type": "pairwise"`（仅配置 `pairwise` 时成为默认）与 `"sector_identifier_uri"`；pairwise 客户端在 ID Token、UserInfo、内省、access token JWT、back-channel logout token 与凭证里都看到按 sector 派生的 `sub`，public 客户端保持账号 sub。多个 redirect 主机或 device/CIBA 授权需要 sector 文档并受客户端认证方式限制（见 `docs/parity/DIVERGENCES.md` D-019；动态客户端注册支持 `subject_type` 与 sector 文档校验）。
- 顶层 `"extraParams"`（或 `"extra_params"`）列出授权端点额外接受的参数名（数组，或值为 `null` 的对象）：验证后的 `extra` 随 `ValidatedAuthorization`、PAR 与 `InteractionDetails` 保留，未列出的参数被丢弃（D-023）。库侧还提供 `Provider::register_grant_type` / `register_response_mode`（自定义 grant/response mode 进入发现文档并参与请求分发）以及 `find_access_token` / `find_authorization_code` / `find_refresh_token` / `find_grant` / `find_client` 只读实体视图。
- `features.attestClientAuth: true` 启用 Attestation-Based Client Authentication：支持 `attest_jwt_client_auth` 与 combined DPoP 的 `attest_jwt_client_auth_dpop`，校验 `OAuth-Client-Attestation`/`OAuth-Client-Attestation-PoP` JWT、`cnf.jwk`、一次性 `jti` 与 challenge 时间窗，并提供 `POST /challenge`（返回 `attestation_challenge` 与响应头）；`additionalSecuritySignal` 可为 `optional`/`required`。`features.clientIdMetadataDocument: true` 使 https `client_id` 在首次使用时抓取并校验 draft-03 元数据文档、注册为动态客户端，并在发现文档发布 `client_id_metadata_document_supported`。
- 客户端可用 `"id_token_encrypted_response_alg": "RSA-OAEP-256"`（与 `"id_token_encrypted_response_enc"`、公钥放在 `client_jwks`）要求加密 ID Token：签发的 ID Token 以 JWE 返回，所有随机量由服务熵源生成；`enc` 支持 `A256GCM` 与 `A128CBC-HS256`/`A192CBC-HS384`/`A256CBC-HS512`，`RSA1_5` 与其它 `enc` 在配置阶段拒绝。
- JWT 客户端断言的 `aud` 接受当前端点 URL、issuer 或 `/token`；断言必须带非空 `jti`，验证成功后同一条断言不能再次使用。客户端认证失败返回 401，和授权码绑定错误（400）区分；只有请求带 `Authorization` 头时才附带 `Basic` challenge。
- `/auth` 支持 `response_types` 配置里的响应类型：默认 `code`、`code id_token`、隐式 `id_token`（可带 `token`）与仅授权的 `none`（必须单独出现，不带任何凭据）；`code token`、`code id_token token`、`id_token token` 需在 `response_types` 里显式开启，未配置时返回 `unsupported_response_type`。纯 `code` 默认 `query`，含 `id_token`/`token` 的响应默认 `fragment`，也可以显式使用 `form_post`；hybrid/隐式不允许 `query`。ID Token 带 `nonce`（隐式必填），有 code 时带 `c_hash`、有 access token 时带 `at_hash`。
- 顶层打开 `features.webMessageResponseMode`（默认开）时，`/auth` 还支持 `response_mode=web_message` 与 `web_message.jwt`：返回可嵌入的 HTML 页（不带 `frame-ancestors` 限制），把 `{type:'authorization_response', response:...}` postMessage 给 opener/parent 并关闭窗口；relay 模式的 `web_message_uri` 不支持，返回 `invalid_request`。非 JARM 且响应不含 ID Token 时，授权响应参数附带 `iss`。
- `/token` 还支持 `client_credentials`（仅 confidential，`sub=client_id`，不签发 ID token）、RFC 8628 `device_code`、CIBA `poll` 与 RFC 8693 token exchange。交换只能变窄：`scope` 必须是原令牌的子集，`audience` 必须是登记过的资源，新令牌不附 refresh token。设备流先 POST `/device/auth`，用户在 `/device` 输入代码并批准/拒绝；轮询返回 `authorization_pending`、`slow_down`、`access_denied` 或 `expired_token`。设备授权是 10 分钟短期状态，不写入状态快照。
- `POST /request` 支持 RFC 9126 pushed authorization request，返回 90 秒一次性 `request_uri`；`/auth?request_uri=` 忽略其他查询参数并使用推送时保存的请求。JAR `request` 对象使用客户端 HS256 或 RS256 密钥验签，校验 `iss`/`aud`/`exp` 与 `client_id`。 顶层 `"request_object_encryption": true` 时，本部署在 JWKS 里额外发布一把 `use:"enc"` 的 RSA 公钥，并接受用 `RSA-OAEP-256` + `A256GCM` 加密的 `request`（RFC 9101 §5.3）：先解密再验签；未启用时收到加密对象返回 `invalid_request`。
- `POST /reg` 支持 RFC 7591 动态注册，`GET/PUT/DELETE /reg/:id` 用 registration access token 管理；注册时校验 redirect_uris、grant_types、response_types 和认证方式的一致性。设置 `MOON_OIDC_INITIAL_ACCESS_TOKEN` 后，注册入口要求相同的 Bearer token。动态注册表是进程内状态，服务重启后不保留。
- 注册可以只用 `jwks_uri` / `sector_identifier_uri` 引用外部文档：宿主先按 https 拉取（不跟随跳转、上限 64 KiB），引擎只读字节并在注册阶段校验——`jwks_uri` 必须是含合法 RSA 公钥的 `{"keys":[...]}`，`sector_identifier_uri` 的数组必须列出该客户端的每个 `redirect_uri`；文档拉不到即注册失败，不会静默注册成没有密钥的客户端。
- 浏览器会话的 `sid` 会写入授权码/刷新流程签发的 ID Token；刷新签出的 ID Token 仍带原 `nonce`，并重新应用授权时 `claims` 参数点名的声明（scope 不含 `openid` 时不签发 ID Token）；`/session/end` 按上游三步流程工作：GET（开启 `enable_http_post_methods` 时也包括 POST 表单体）校验 `id_token_hint`/`client_id`/`post_logout_redirect_uri` 并渲染带 XSRF 的确认页（无会话时自动提交确认表单），POST `/session/end/confirm` 以 `logout=yes` 结束会话、向配置了 `backchannel_logout_uri` 的客户端发送带 `sid`/`sub`/`events` 的 back-channel logout token 并清 cookie，随后 303 回到已登记的 `post_logout_redirect_uri`（附带 `state`）或 `/session/end/success`；不带 `logout=yes` 的确认保留浏览器会话并只通知该客户端。
- access token 默认是 RS256 JWT，含 `aud`/`scope`/`client_id`/`sub`/`exp`/`jti`（会话流还带 `sid`）；顶层 `"formats": {"accessToken": "opaque"}` 可改为不透明随机令牌（长度由 `formats.bitsOfOpaqueRandomness` 控制，默认 256 bit），两种格式都存服务端授权并支持 `/me`、内省、刷新、撤销与持久化（默认格式差异见 `docs/parity/DIVERGENCES.md` D-020）。token 端点可带 ES256 DPoP proof，服务计算 `jkt` 并写入 access/refresh token 的 `cnf`；`/me` 要求匹配的 DPoP proof（含 `ath`），重放 proof 会被拒绝。
- 顶层 `"enabledJWA"` 可收窄各用途算法列表（`idTokenSigningAlgValues`、`clientAuthSigningAlgValues`、`dPoPSigningAlgValues`、`userinfo*/introspection*/requestObject*` 的签名与加密算法等）；只接受本构建实现的算法，未知属性、非数组或未支持算法在加载配置时拒绝。发现文档、静态/动态客户端校验、JWT 客户端断言、请求对象签名与 DPoP 验证读同一份列表。
- `/me` 同时接受 GET、POST 与 CORS `OPTIONS`：POST 在 `application/x-www-form-urlencoded` 请求体里读取 `scope`/`claims`/`access_token`，头与体同时提供 access token 返回 `invalid_request`；默认按上游 `clientBasedCORS` 只允许 Origin 等于该令牌所属客户端某个 redirect URI 的 origin，拒绝 `null`，预检返回 `Access-Control-Max-Age: 3600`、`Access-Control-Allow-Methods: GET,POST`。
演示文件内置两个账号：`alice` / `demo-password`（sub `demo-user`）与 `bob` / `bob-password`（sub `demo-user-bob`）；机密客户端 `demo-confidential` 的密钥为 `demo-secret`。它们只是本地演示凭据，明文只写在本文档里，仓库只保存 PBKDF2 记录。

生成新密码记录或校验配置（密码从环境变量读入，不进入 shell 历史或进程参数）：

```sh
MOON_OIDC_PASSWORD='your-password' moon run cmd/admin --target native -- hash-password
moon run cmd/admin --target native -- check-config config/demo.json
```

## 手动运行

```sh
moon run cmd/server --target native
```

默认仅监听 http://127.0.0.1:3000，读取 `config/demo.json`。启动时用 OS 熵源生成 RSA-2048 临时密钥，需要等待数秒。`MOON_OIDC_PORT` 修改本地端口，`MOON_OIDC_CONFIG` 指定配置文件，`MOON_OIDC_ISSUER` 覆盖 issuer。issuer 不从请求 Host 推导。

演示账号：`alice` / `demo-password` 或 `bob` / `bob-password`。浏览器打开下面地址，输入任一账号密码并选择允许授权：

```text
http://127.0.0.1:3000/auth?client_id=demo-web&redirect_uri=http%3A%2F%2F127.0.0.1%3A8080%2Fcallback&response_type=code&scope=openid%20profile%20email&state=demo-state&nonce=demo-nonce&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256
```

浏览器会跳转到 http://127.0.0.1:8080/callback?code=...&state=demo-state。示例不启动 8080 网页，地址栏 code 即供客户端交换的授权码；自动客户端解析同一条 302 回调。授权码有效 60 秒。

将 CODE 换成实际返回值（PowerShell 使用 curl.exe）：

```sh
curl -X POST http://127.0.0.1:3000/token -H "Content-Type: application/x-www-form-urlencoded" --data-urlencode "grant_type=authorization_code" --data-urlencode "client_id=demo-web" --data-urlencode "redirect_uri=http://127.0.0.1:8080/callback" --data-urlencode "code=CODE" --data-urlencode "code_verifier=dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
```

响应包含 access_token、token_type=Bearer、expires_in=3600、id_token 和 scope。再用实际的 ACCESS_TOKEN 请求：

```sh
curl http://127.0.0.1:3000/me -H "Authorization: Bearer ACCESS_TOKEN"
```

已启动服务时，也可执行 python scripts/client_demo.py --base http://127.0.0.1:3000 自动完成演示。脚本生成的 verifier、state、nonce 均为新的随机值。

## 持久化、重启与密钥轮换

服务把持久状态放在 `data/`（`MOON_OIDC_DATA` 可改），目录不进入 Git：

- `keys.json`：签名密钥记录。每把密钥用“生成时录下的熵流”保存，重启时重放得到同一把密钥，并用已存公钥校验；不会导出或写出私钥分量，也不会静默换钥。
- `state.json`：未消费的授权码、有效 Access Token 授权、已用授权码墓碑。写入采用临时文件加原子重命名，崩溃后只会是旧文档或新文档。

关键顺序：`/token` 先消费授权码并落盘，再校验并签发令牌。崩溃只会丢码，不会让已消费的码复活；损坏的状态文件会阻止启动，而不是当成空历史。登录交互（60 分钟、浏览器绑定）仍在内存，重启后需要重新发起。

轮换密钥（旧密钥在 168 小时重叠窗口内继续发布在 JWKS，新令牌用新 kid 签名）：

```sh
moon run cmd/admin --target native -- rotate-key data
moon run cmd/server --target native
```

重启后用旧 Access Token 访问 `/me` 仍有效，已消费的 code 仍被拒绝；这两点由端到端重启用例验证。当前是单实例文件持久化，没有多实例一致性与分布式锁。

## 示例应用（两个真实回调 RP）

`cmd/demo-rp` 是一个带真实回调地址的最小 RP（不是库）：`:8080` 用 `demo-web`，`:8081` 用 `demo-app`。它发起带 PKCE 的重定向、在 `/callback` 校验 state 并交换授权码、调用 UserInfo 展示身份，`/logout` 调 `/session/end`。

```sh
moon run cmd/server --target native
MOON_RP_PORT=8080 MOON_RP_CLIENT=demo-web \
MOON_RP_REDIRECT=http://127.0.0.1:8080/callback \
  moon run cmd/demo-rp --target native
MOON_RP_PORT=8081 MOON_RP_CLIENT=demo-app MOON_RP_SCOPES='openid profile' \
MOON_RP_REDIRECT=http://127.0.0.1:8081/callback \
  moon run cmd/demo-rp --target native
```

浏览器访问 http://127.0.0.1:8080/ 或 http://127.0.0.1:8081/ 即可。两个应用共用同一个 MoonOIDC 实例与同一个浏览器会话；登录一次后第二个应用需要同意但不需再输密码。

已自动验证的 RP 部分：两个应用各自的启动、带 S256 的授权重定向、第二应用复用会话并只拿自己的 scope、回调后的身份页、退出回跳与退出后重新登录（`scripts/rp_flow_check.py`，CI 双平台执行）。第三方 OIDC 库互操作尚未完成，见交接文档。

## 第三方客户端互操作

`scripts/interop_authlib.py` 用维护中的第三方库 [Authlib](https://github.com/authlib/authlib) 作为 OIDC 客户端：`OAuth2Session` 带 PKCE 发起授权、换取令牌、用 Authlib 的 JOSE 实现对照 JWKS 验签 ID Token、调用 UserInfo、刷新轮换与撤销。CI 在 Ubuntu/Windows 安装 Authlib 后执行，不依赖仓库自带客户端。

```sh
python -m pip install authlib
python scripts/interop_authlib.py
```

这一项验证的是“现成库能接入”，不等于 OIDC 一致性认证或安全审计。CI 安装 `authlib`、`requests` 与 `cryptography`（Authlib 的 requests 集成和 RS256 验签需要后两者）。

## 已支持与验证

GitHub Actions 在 main 推送、PR 和手动触发时，使用固定的 MoonBit 编译器及标准库版本 1.0.0-rc1+3c0520448，在 Ubuntu、Windows 上执行格式检查、Native 检查/单元测试/构建和完整 HTTP 客户端验证。成功运行的实际输入输出报告保存为 mvp-evidence-Linux / mvp-evidence-Windows 构建产物，保留 7 天，可在 Actions 对应运行页下载。

| 端点 | 行为 |
| --- | --- |
| GET /.well-known/openid-configuration、GET /.well-known/oauth-authorization-server | 从实际配置与已实现能力生成（同一份元数据）：授权类型、响应类型与模式、RS256/ES256、scope 列表、客户端认证方式、DPoP 算法 |
| GET /jwks | RSA 公钥，不含私钥；CORS open（GET 预检） |
| GET /auth（开启 `enable_http_post_methods` 时也接受 POST） | 按客户端校验回调与 scope；响应类型来自 `response_types`（默认 `code`/`code id_token`/`id_token`/`none`，implicit-token 组合按配置开启）且不超出客户端登记的 `response_types`；`query`/`fragment`/`form_post`/`web_message`；支持 `request_uri`（PAR）与 `request`（JAR）；`prompt=none`/`login`/`consent` 与 `max_age`；参数错误经可信 `redirect_uri` 返回（带 `state`）；JARM 签名响应（`jwt`/`query.jwt`/`fragment.jwt`/`form_post.jwt`/`web_message.jwt`）；创建浏览器绑定的登录交互；POST 时参数只读表单体 |
| GET/POST /interaction/:uid、GET /interaction/:uid/abort | 开发交互路由：按待处理 interaction 渲染登录/同意表单，提交密码或同意决定，abort 以 `access_denied` 结束交互 |
| POST /login | 账号适配器校验 PBKDF2 密码；明确允许/拒绝授权；检查 interaction、HttpOnly cookie 与 Origin |
| POST /token | 七种授权类型：authorization_code、refresh_token、client_credentials、device_code、CIBA（`urn:openid:params:grant-type:ciba`）、token exchange（`urn:ietf:params:oauth:grant-type:token-exchange`）、pre-authorized_code（`urn:ietf:params:oauth:grant-type:pre-authorized_code`）；六种客户端认证方式；Access Token 为 RS256 JWT，可带 DPoP 绑定（`cnf.jkt`）；`resource` 指示符决定 `aud`（RFC 8707，可重复，多个资源时是数组）；CORS `clientWithDPoP`，客户端认证后校验 `Origin` |
| POST /token/revocation | RFC 7009 撤销，需客户端认证；只能撤销自己名下的令牌，未知令牌也返回 200；CORS `client` |
| POST /token/introspection | RFC 7662 内省，需 confidential 客户端认证，只回应自己名下的令牌；客户端登记 `introspection_signed_response_alg`（可加 `introspection_encrypted_response_alg/_enc`）且请求带 `Accept: application/token-introspection+jwt` 时返回 RFC 9701 JWT（`token_introspection` + `iss`/`aud`/`iat`，可再加密为 JWE）；CORS `client` |
| POST /request | RFC 9126 推送授权请求；客户端认证后返回 90 秒一次性 `request_uri`；CORS `clientWithDPoP` |
| POST /device/auth、GET/POST /device | RFC 8628 设备流：返回 `device_code`/`user_code`，用户在验证页批准或拒绝；`/device/auth` CORS `client` |
| POST /backchannel | CIBA：带 `login_hint` 开启后台认证请求，返回 `auth_req_id`/`expires_in`/`interval`；用户离开通道批准后，客户端用 `/token` 轮询取令牌。宿主通过 `ciba_approve` 记录审批结果。支持 `poll`（默认）、`ping` 与 `push` 三种交付模式（`ciba_delivery_modes`），后两种需要客户端的 `client_notification_endpoint` 与 `client_notification_token`；引擎只给出 `CibaDelivery`，真正投递由宿主完成 |
| POST /reg、GET/PUT/DELETE /reg/:id | RFC 7591/7592 动态注册与管理，注册后立即可用于授权与令牌流程 |
| GET/POST /session/end | RP 发起退出：校验 `id_token_hint`/`client_id` 与已登记的 `post_logout_redirect_uri`，保存退出状态与 XSRF 并渲染确认页（无浏览器会话时自动提交确认表单）；开启 `enable_http_post_methods` 时接受 POST 表单体 |
| POST /session/end/confirm | 校验 XSRF：`logout` 为真时结束会话、发送 back-channel logout、清 cookie 并 303 到已登记的 `post_logout_redirect_uri`（带 `state`）或 `/session/end/success`；不带 `logout` 时保留浏览器会话并只通知该客户端 |
| GET /session/end/success | 退出成功页；带 `client_id` 时回显客户端，客户端不存在返回错误 |
| GET/POST/OPTIONS /me | 需带 `openid` scope 的 Access Token（否则 `insufficient_scope` 与 403）；GET 从 query、POST 从表单体读取 `scope`/`claims`/`access_token`（头与体同时给 token 为 `invalid_request`）；可用 `scope` 收窄、用 `claims` 逐项点名（与授权请求同一套解析，`essential` 缺失即 400；空成员表示不点名）；DPoP 绑定的令牌必须附匹配 proof（含 `ath`），证书绑定的令牌必须附匹配证书；配置了 `userinfo_signed_response_alg`/`userinfo_encrypted_response_alg` 的客户端得到 `application/jwt` 的签名/加密 JWT 响应；OPTIONS 处理 CORS 预检，默认只对客户端已登记 redirect URI 的 origin 放开 CORS |
| GET /health | 阶段自述与客户端/账号数量，供本地与 CI 探测 |
| GET /metrics | Prometheus 文本（`moon_oidc_events_total{event="..."}`）：引擎上报的决策与模型生命周期事件（`token.issued`、`refresh.issued`、`authorization_code.*`、`access_token.*`、`refresh_token.*`、`session.*`、`interaction.*`、`device_code.*`、`replay_detection.saved`、`grant.revoked`、`credential.*`）、宿主事件（`end_session.success`、`backchannel.success/error`）与按错误码计数的失败（`oauth.error.*`）；库侧可通过 `Provider::on(event, listener)` 订阅同名的 JSON payload 事件 |
| GET /.well-known/openid-credential-issuer | OID4VCI 发现文档：`credential_issuer`、`credential_endpoint`、`credential_configurations_supported` |
| POST /credential | 用带 `c_nonce` 的 Access Token 换取凭证：`proof` 必须是内联 JWK 的 JWS（ES256/RS256/PS256），`aud` 为本 issuer、`nonce` 未用过；成功后返回新 `c_nonce`。凭证以 `cnf.jwk` 绑定到该 proof 的密钥；配置了 `selective` 的声明以 `vc+sd-jwt` 下发（披露附在签发 JWT 之后），配置了 `doc_type` 的以 `mso_mdoc` 下发（CBOR 文档，每条声明带盐并进 MSO 摘要，COSE_Sign1 签名）。部署当下无法签发时可回 202 + `transaction_id`，钱包带上该 id 轮询同一端点（无需 proof），就绪后 200 返回凭证；CORS `credential` |
| GET /credential_offer/:id | OID4VCI §4.1.2：兑现凭据 offer 的 URI，返回 store 里的 offer 文档；记录一次性读取、120 秒过期 |

默认 TTL 与上游一致且可在配置的 `ttl` 里覆盖：登录交互 3600 秒，授权码 60 秒，Access Token 与 ID Token 3600 秒（RS256 JWT，含 `aud`/`scope`/`client_id`/`jti`，会话流带 `sid`），Refresh Token 14 天，按上游 `rotateRefreshToken` 默认策略轮换（公共且未发送方约束的令牌每次轮换并保持原到期时间，其余令牌在 70% TTL 后轮换、链满一年后停止轮换），浏览器会话 14 天；PAR 的 `request_uri` 90 秒一次性，device code 10 分钟。同一浏览器登录一次后，后续授权请求复用会话：已记住同意的客户端直接发码，未记住的只显示同意页（不再要密码）。退出只结束浏览器会话，不会让已签发的 JWT 立即失效。交互/code/access/refresh 均使用 OS 256-bit 随机数，熵源失败即停止；授权码重放会撤销关联 Access Token，Refresh Token 重放会撤销整个 token family。DPoP（ES256）绑定写入 `cnf.jkt`，绑定的 access/refresh 令牌必须带匹配 proof，proof 重放被拒绝。登录最多 5 次密码尝试；请求读取有大小与超时限制，重复参数被拒绝，状态设有数量上限及过期清理。服务不记录密码或凭据。

单元测试（381 项，含 `tests/differential` 的 15 条差分场景）覆盖 RFC 7636 附录 B 哈希向量、RFC 7914 的 PBKDF2-HMAC-SHA256 向量、配置解析与冲突、账号认证与 scope 资料映射、交互/code/access 过期、一次性消费、重试限制、scope 和 NumericDate 数字编码、ID Token claims 集（含 `conformIdTokenClaims` 分支）与 `c_hash`/`at_hash`、hybrid 与响应模式（含 `web_message`/`web_message.jwt` 与脚本转义）、开发交互路由与 abort、六种客户端认证、PAR/JAR、动态注册、device 四态、会话与 back-channel logout、RP 发起退出的确认/成功流程、cookies 配置、CORS 各端点 profile 与 `clientBasedCORS` 校验、刷新令牌轮换策略（上游默认 70%/一年规则、自定义回调、链到期时间保持）、额外客户端元数据（属性保留/丢弃、验证器默认值与拒绝、配置与动态注册、存储往返）、事件监听器、DPoP、快照/恢复与换 Store 实现、签名/加密的 UserInfo JWT 与 RFC 9701 内省 JWT、单回调 URI 省略与 query access token 开关、OID4VCI 的 SD-JWT 披露、`kb-jwt` 展示校验与 mdoc（CBOR/COSE_Sign1）签发校验，以及已消费码不复活、已用码墓标、密钥记录重生成与轮换窗口；规范条款与测试的对应关系见 `docs/CONFORMANCE.md`。独立 HTTP 客户端另验证 state/nonce、公钥验签、issuer/audience/exp、UserInfo、错误密码、跨浏览器/Origin、错误 verifier、客户端/回调绑定、拒绝授权、篡改 JWT、重复参数、重放，以及多账号 sub/资料、第二客户端 scope 隔离、跨客户端换码、confidential client 认证与 401 语义。scripts/smoke.py 为同一客户端验证的兼容入口。

## 当前边界与后续工作

这是可运行的本地授权服务器，已支持多客户端（public 与 confidential）、多账号、配置化资料、四种授权类型、六种客户端认证、hybrid 与三种响应模式、PAR/JAR、动态注册、DPoP、Refresh Token 轮换与重放撤销、撤销/内省端点、浏览器会话 SSO、前后通道退出、文件持久化、可重启的密钥连续性和可替换的 `Store` 端口（内存 / 操作日志 / 写穿缓存叠加），但仍不是生产产品：没有多实例一致性；未运行 OIDF conformance suite，也未通过一致性认证或安全审计。未覆盖项逐条列在 `docs/CONFORMANCE.md`。目前只提供 loopback HTTP 演示，不用于公网部署。

## 验收矩阵（各自的实际证据）

| 范围 | 证据 | 位置 |
| --- | --- | --- |
| 密码与配置解析 | RFC 7914 PBKDF2 向量、配置冲突用例（381 项单元测试） | `moon test --target native --deny-warn` |
| 授权码 / PKCE / RS256 / UserInfo | 独立客户端 16 项 HTTP 检查 + 独立公钥验签 | `scripts/client_demo.py` |
| 多账号 / 多客户端 / confidential 认证 | 8 项 HTTP 检查 | 同上（`scenario_m2`） |
| Refresh 轮换 / 重放撤销 / 撤销 | 6 项 HTTP 检查 | 同上（`scenario_m4`） |
| 重启 / 密钥连续性 / 码不复活 | 4 项真实重启检查 | `scripts/restart_check.py` |
| 两个真实回调应用 + 会话 + 退出 | 5 项浏览器链路检查 | `scripts/rp_flow_check.py` |
| 第三方库互操作 | Authlib 授权/换码/验签/刷新/撤销 6 项 | `scripts/interop_authlib.py` |
| 一致性覆盖 | 规范条款 → 测试映射与负向用例清单（含未覆盖项） | `docs/CONFORMANCE.md`、`docs/parity/PARITY.md` |

本地运行需要 Python 3.12+；`scripts/rp_flow_check.py` 需要先 `moon build --target native`，互操作脚本额外需要 `pip install authlib requests cryptography`。

## 结构与来源

config.mbt / config_file.mbt / account.mbt / password.mbt 为配置、配置解析、账号适配器和密码记录；authorization.mbt 为请求校验；flow.mbt 为可复用状态机，注入账号适配器、clock、entropy 和 signer；cmd/server 为 HTTP 宿主与 RS256 signer；cmd/admin 为密码记录/配置校验工具；scripts/client_demo.py 为独立客户端。

项目采用 [MIT](LICENSE)。参考 node-oidc-provider（MIT）和协议规范实现服务端子集，不承诺上游全部扩展或 JavaScript API 兼容。后续逐文件移植时保留来源与版权。SHA-256/RSA 使用 moonbitstack/mooncrypt（解析到 0.5.3），熵源接口使用 moonbitstack/moonseed 0.2.2，JWE 使用 moonbitstack/mooncred 0.9.0（三者均 Apache-2.0）；OS 熵源由 MoonBit core/env 提供。

规范：[RFC 6749](https://www.rfc-editor.org/rfc/rfc6749)、[RFC 7636](https://www.rfc-editor.org/rfc/rfc7636)、[OIDC Core](https://openid.net/specs/openid-connect-core-1_0.html)、[Discovery](https://openid.net/specs/openid-connect-discovery-1_0.html)、[RFC 7519](https://www.rfc-editor.org/rfc/rfc7519)。

## 默认配置与程序化扩展

Access Token 默认使用 opaque 格式；需要 JWT 时显式设置 `formats.accessToken: "jwt"`。默认不启用注册、内省、撤销、Device/CIBA、JARM、VCI 和 token exchange 等扩展；演示配置显式开启需要的能力。`tokenExchange` 是 MoonOIDC 自有可选扩展，不属于上游内建 grant。

`Provider::new(extra_param_validators~)` 提供 extraParams 的类型化校验回调，参数依次为完整授权请求、可选参数值和客户端，返回 `Result[Unit, OAuthError]`；缺失参数也会触发校验。JSON 中的名称数组或 null 占位保持可用。

`attestation_key_resolver~` 独立解析 attester 公钥，`attestation_validator~` 对已验签的 attestation/PoP 执行部署策略。`challenge_secret~` 接受共享的 32 字节 secret；JSON 的 `challengeSecret` 使用 base64url 字符串。默认随机 secret 只适用于单实例；多实例应配置相同 secret。

`metadata_document_policy~` 提供 Client ID Metadata Document 的 allow_fetch、allow_client、cacheDuration 和时钟。缓存命中仍执行 allow_client；Host 尊重 max-age/Expires，在 30..86400 秒默认边界内缓存，元数据客户端不写入永久动态注册存储。完整兼容仍需完成差分清单中的上下文与失败场景。

Cookie 签名配置示例：`"cookies": {"keys": ["new-key", "previous-key"], "long": {"path": "/", "secure": true}}`。使用自己的签名密钥；示例字符串仅解释轮换顺序。浏览器返回旧密钥签名时宿主用新密钥重签，缺少或篡改签名的会话 Cookie 不参与认证；退出时同时清除 Cookie 与签名。`python scripts/cookie_check.py` 会以独立 HMAC 验证器及真实 HTTP 登录、重启、轮换与拒绝路径复现这些行为。
