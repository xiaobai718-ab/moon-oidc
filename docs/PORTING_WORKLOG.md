# 完整移植实施记录（进行中）

用户最新授权：先合并本地与 GitHub，再补齐全部剩余能力。目标保持固定上游 v9.16.1 / `6b5d64a4028a641e0f372bea4338394dc506cddc` 的完整功能与行为移植；不能把未完成项重新归为 accepted。按本地分片提交，最终验证后集中推送，不需要每阶段推送或向用户重复确认。

## 已合并与验证

- `d782da6`：合并本地 `4ee795c` 与远端 `b4af8c5`，7 个冲突文件已处理。保留两边 CIBA/错误页/差分驱动与本地默认值/回调/缓存。合并基线全量 Native 495/495。
- `b5a71c4`：Cookie `.sig` Keygrip HMAC-SHA1 格式、旧密钥重签、同属性清除、domain/path/secure/signed、真实宿主接入。4 项单元/宿主和 4 项真实 HTTP 检查通过；`scripts/cookie_check.py` 已接入 CI。
- `e96870a`：动态 AccountAdapter、账户查找/认证/自定义 claims 与 purpose/client/scopes/requested/token 上下文；授权码、刷新、Device 与 UserInfo 接入。2 项引擎流程回归通过。
- `3ef7485`：ResourceServerInfo 回调控制 audience/scope/TTL/opaque/JWT 及格式化回调；extraTokenClaims 不覆盖协议字段，持久化并由内省返回；所有签发路径传播失败与实际 expires_in；授权码 ID Token 修正使用 IdToken TTL。30 项相关回归通过。
- `63be72b`：defaultResource/useGrantedResource；上游默认 UserInfo 目标；显式批准子集、单资源 access token、刷新保留完整原授权资源集合；Device/CIBA 接收 resource。14 项资源回归及 4 项策略回归通过（重叠，不相加作为总测试数）。
- `ca12edf`：异步 FetchAdapter 覆盖接口、2500ms 超时、status/UTF-8/字节限额/缓存头；2 项异步宿主回归通过。

- 本片：嵌套 InteractionLogin/InteractionConsent、顶层块替换合并、remember/transient、认证 ts 和 error_description；独立 ConsentGrant 增删/过滤 OIDC 与资源 scope/claims/RAR、归属/TTL、code/access/refresh 绑定与级联撤销；快照持久化新模型，恢复先验证后提交。交互/持久化 17 项回归通过，签名 Cookie 真实 HTTP 5 项通过。仍需会话 UID/浏览器 ID 分离与轮换、交互恢复路由和完整 Adapter 模型，不把该领域标为全完成。

- 下一片：interaction/resume 双 Cookie 按各自路径签发/清除；resume 强制 host-only/HttpOnly；Cookie maxAge 毫秒与 SameSite 布尔值、自定义 CookieKeygrip；真实 POST→303 /auth/:uid→授权响应；Interaction 通过 Store 持久化、保留完整响应模式/state/结果并恢复。19 项针对性测试与 6 项真实 HTTP 检查通过；client_demo 28 项流程通过。全量回归正在运行。

- `03ab575`：Interaction 的实际 Store 保存/删除均发出对应生命周期事件；上次全量 517 项中 2 个事件失败已定位并修复，针对上游迁移事件 4/4 通过（不要将其写成完整全量已通过）。
- JOSE 片（当前在验证）：JoseKey/ClientJose 连接 mooncred JWK 与 mooncrypt RSA/HMAC/ECDSA/Ed25519；14 算法双向 Node 原生互操作，并通过完整客户端 assertion（含防重放）/JAR；ID Token、UserInfo、JWT 内省、JARM 按客户端指定算法签名，hash claims 随算法变化，JARM 失败不再降级。CLI 持久化 EC/OKP 私钥与对应 JWKS；RSA 各算法使用正确 kid/alg。真实 HTTP 11 算法 × 4 响应（44签名）经 Python cryptography 独立验签通过。原主流程28项及重启4项通过。新全量回归运行中；部分旧测试须显式开启 RSA DPoP/attestation，默认值改为上游 ES256/Ed25519/EdDSA。上游可选 ML-DSA 尚未实现，JWE、general attester resolver、完整客户端对称 secret/shared用途仍需继续。

## 当前仍在推进（不能声明整体完成）

1. 交互模型：嵌套 login/consent 结果，顶层替换合并、remember/transient、认证 ts、consent.grantId；完整公开模型及 Adapter 生命周期。
2. Cookie 剩余选项、自定义 Keygrip、准确 interaction/resume 双 Cookie 路径，非持久会话与服务端记录恢复行为。
3. JOSE：完整签名/验签和 JWE 算法范围、通用 JWK、按用途选择算法和密钥；mTLS self-signed、公钥/证书及 trusted-proxy callbacks。
4. 功能开关完整接线：现有 features.fapi/encryption/rpMetadataChoices/externalSigningSupport 等仍需逐个与入口、客户端元数据和 Discovery 对齐。当前 all_enabled 中 fapi=true 但 Provider.fapi 独立字段未接线；接线时须避免无意把所有测试/演示变为受限 FAPI 部署。
5. CIBA 真实通知发送、结果/设备触发回调与工作示例；FAPI/实验功能固定草案、全部事件。
6. fetch 连接地址 SSRF 策略和完整请求上下文；异步 account 查找/声明的等价调用边界与 rejected claims。
7. 真实双边差分全量重跑、上游迁移测试/适用 OIDF 一致性计划、许可证/文档/清单统一。现有摘要和 README 数字是历史，不是合并后最终结果。

## 维护注意

- 工作目录 `moon-oidc`，PowerShell。不要改写 `.research/oidc-review-b4af8c5` 来当作开发分支；那个是上次独立复验快照。
- 原始参考在 `.reference/node-oidc-provider`，依赖已有，Node 24.15.0。密码/JOSE/X509 依赖在 `.mooncakes/moonbitstack/{mooncrypt,mooncred}/src/`；有 JWT/JWE、JWK、X509 和多种签名算法，优先使用现成库，禁止用 Python/Node 代替服务器实现。
- root `moon.pkg` 新增 hash/sha1 用于 Keygrip 兼容；只用于既定 Cookie 签名格式。
- 核心 tests 执行约 5–7 分钟。不要同时在同一 target-dir 重链正在运行的 .exe（Windows 会 LNK1104）。需要独立切片测试用 `--target-dir _build/<slice>`。正常 MSVC 环境需要工具的 require_escalated，沙箱会 D8050。
- `scripts/cookie_check.py` / client_demo / restart / rp_flow / Authlib 都启动临时 loopback；Authlib 依赖已有 `_build/interop-venv/Scripts/python.exe`。CLI默认仍是 demo；完整主流程最终必须重跑。
- 每个已完成切片只做针对性测试；最终代码稳定后再做一次完整 fmt/check/test/build、全部 HTTP 与双边差分。尚未跑的最终门槛不要写成通过。

### JOSE 回归修订记录

- 中途全量 519 项中 505 通过、14 失败：主要为新能力/上游算法默认值与旧负向样例冲突；已改为真实不支持的算法、给 RSA DPoP/attestation 样例显式允许列表，未删除拒绝、防重放、绑定等断言。其间发现 Discovery 的 client auth 算法被硬编码为 HS256/RS256，已改为按真实 enabledJWA 和可用认证方法生成。
- 持续验证结果：相关配置/内省/UserInfo/attester 39 项中 38 通过，唯一 Discovery 失败随后修复，并重跑2/2；宿主 DPoP 6/6；多用途签名/注册持久化3/3；多算法登出提示1/1。登出提示接受过期凭据但校验注册算法、签名、aud、iss、sub、nbf，按上游行为。
- HTTP 脚本已补每种算法的 RP logout 提示验证，并通过 11 种算法。此处数字只指已执行切片；最终全量与双边差分仍待完成。

### 当前工作树：加密响应扩展（尚未提交）

- 新增 encryption_key.mbt，客户端 enc JWK 选择覆盖 RSA/EC P-256/P-384/P-521；对称 dir/AES-KW/GCM-KW 由客户端 secret 按上游 SHA-256/384/512 截断派生；ECDH-ES 系列每次生成新的临时密钥。内容加密加入 A128GCM/A192GCM，ID Token 默认 enc 改为上游 A128CBC-HS256。旧仅 RSA seal_jwe 删除，实际签发走新实现。
- 2 项组合回归通过，覆盖 7 对称算法 × 6 enc、4 ECDH 算法 × 6 enc，ECDH 验证每次输出不同且可解密。仍待独立 Node/Python 互操作、配置默认值/Discovery/禁用 encryption/解密 Request Object/所有旧回归对齐；此片不能直接标记为完成。
- 当前无运行中的测试会话。上一轮全量 519/505/14 的红项已做有据修订，随后 39 项相关测试剩一个 Discovery 硬编码问题并修复重跑2/2；宿主DPoP6/6、过期多算法logout hint1/1、upstream rpMetadataChoices1/1、upstream attestation2/2。最终全量还未重新确认。

- 独立验证已完成：scripts/encryption_http_check.py 使用 Authlib 解开真实 HTTP ID Token/UserInfo 的 13 种 key-management × 6 种 enc，78 组合、156 个响应全部通过，内部 RS256 由 cryptography 再验签。发现并修复 RSA-OAEP SHA-1 的种子长度应为20字节（RSA-OAEP-256为32）。已接入CI。旧加密相关回归正在单独运行。

- 加密原有 s16/s43/s46/s63 共27项回归通过。响应默认算法列表进一步改为固定上游的 A128KW/A256KW/ECDH-ES/RSA-OAEP/RSA-OAEP-256/dir，默认内容算法为 A128CBC-HS256/A128GCM/A256CBC-HS512/A256GCM。可配置额外 A192/AES-GCM-KW/ECDH-KW 等已实测算法。请求对象加密默认及入口开关尚待单独继续处理，不能把响应能力等同于请求解密覆盖。

### 当前工作树：mTLS 起步（尚未提交）

- 44ac0ba 已提交响应 JWE，包括前述 78 组合独立 HTTP 互操作与27项旧回归；最后默认值调整的 s16元数据/拒绝测试1/1通过。
- 新增 mtls.mbt：MtlsContext 宿主证书证据、MtlsOptions 的 getCertificate/certificateAuthorized/certificateSubjectMatches 对应回调；有效 PEM/DER 的 SHA-256 thumbprint；self_signed_tls_client_auth 按注册 x5t#S256 / x5c 匹配，PKI认证要求已授权与主题匹配。
- Provider.new 新增 mtls 可选项、认证方法收集与验证接线；authenticate_client 新增 tls_context；授权码/刷新/Device/CIBA/token exchange/预授权接口已把可选上下文传给认证。moon check --deny-warn 已通过，但还没有mTLS针对性测试，宿主读取TLS证据、JSON feature配置、SAN客户端元数据、动态注册与绑定令牌仍未接完。勿把此片当完成或直接推送。
- 全量测试 session_id=49223（post-encryption-full）在后台，日志 _build/post-encryption-full.log，运行的是开始mTLS前的44ac0ba快照。完成后需收取输出，按实际红项处理。禁止同时重链同一target-dir内运行的测试exe。

- mTLS 后续推进：宿主读取受显式 trust_proxy_client_cert 控制的 URL 编码 PEM，传 MtlsContext 到各令牌路径；自动由证书计算 token binding；features.mTLS JSON 的认证方法与certificateBoundAccessTokens生效；DN、DNS/email/URI/IP SAN选择互斥，IPv4/IPv6/mapped地址比较；动态客户端持久化与注册标准属性接线。
- 3 项 mTLS 单元回归通过；scripts/mtls_check.py 真实 HTTP通过自签注册证书认证、缺失/换证书拒绝、UserInfo绑定证书、PKI授权证据及实际SAN匹配，已接CI。头格式为 URL 编码 PEM，X-Client-Cert-Verify=SUCCESS 表示宿主验证证书链。
- 44ac0ba 全量回归实际为523项/521通过/2失败，两处均为client_auth_wbtest仍断言旧算法列表，已更新，尚待重跑。此前3轮全量数字不能替代最终验证。

- 最后 mTLS PKCE流测试加入后4/4通过；client_auth metadata方法裁剪测试1/1复验通过。mTLS仍需完整features开关对象/API和客户端证书绑定声明的进一步对齐，当前API与宿主核心认证路径已能运行。无运行测试会话。

### CIBA 通知语义修正

- 检查固定上游 Client.backchannelPing 发现，通知 Authorization bearer 应为客户端传入的 client_notification_token，不能是服务器另签的 JWT。已修复 ciba_approve 返回原始 credential；ping body 应为JSON {auth_req_id}，后续宿主发送接口继续实现。相应 ping/push delivery 2/2 回归通过。该修复不表示真实 CIBA 通知/触发回调已全部完成。

### CIBA 实际流程子项（本片）

- 新 CibaHooks：异步账户提示解析、请求策略、认证设备触发、通知发送；标准单提示与binding-message校验；识别账户写入请求，在轮询更新后仍保持账户绑定，错误账户不能审批。
- 新 backchannel_authenticate_async/ciba_approve_async、deliver/retry接口与持久化 outbox；通知失败按2/4/8/16/32/60秒退避，最多每轮16条；原始TTL不延长，保存请求与通知到snapshot。单进程在途锁防止前台发送与后台重试重复投递。后台每秒检查，重启后继续；发送通知前先持久化。
- CLI devInteractions 提供 /backchannel/:auth_req_id 设备审批示例，要求登录、Origin、一次性CSRF与浏览器Cookie绑定。实际 ping POST JSON {auth_req_id} 与原始Bearer；FetchAdapter或原生HTTP、2500ms超时、只接受200/204。token正常轮询并返回可用UserInfo凭据。
- 4项异步回归通过，包含上下文、回调失败清理、重启重试与并发防重复。scripts/ciba_check.py真实HTTP通过审批/通知/领令牌/UserInfo、通知503后重启自动重试、非法binding、未知账户、Origin/跨浏览器拒绝，已接CI。
- 发现并修复宿主多个请求/后台任务同时写state.json.tmp的竞争：persist_state由Mutex串行化，snapshot在取得锁后读取。
- 剩余：客户端注册的CIBA delivery-mode/user-code/request-signing元数据、CIBA请求对象、Grant对象式结果/完整事件仍须对齐；当前既有低层API保留旧profile作为兼容入口。不要把此子项表述为整个CIBA已完成。

### CIBA 客户端元数据与签名请求

- 按固定上游新增 CibaClient，静态配置、动态注册/更新和存储恢复接入 delivery-mode、user-code、request-signing 元数据，识别标准 backchannel_client_notification_endpoint。CIBA 客户端必须注册 poll/ping；ping 必须有通知端点。原先额外的 push 新配置现拒绝，旧公共 delivery 枚举仅为读取旧状态保留。
- 请求使用注册模式；poll 忽略通知令牌，ping 按上游 Bearer 字符集和1024字符上限检查。异步响应仅 auth_req_id/expires_in；用户码异步验证回调在账户识别后、设备触发前运行。
- CIBA Request Object 用独立注册签名算法与客户端公钥验签，要求 exp/iat/nbf/jti，校验 issuer/audience、有效期、nbf、client_id，拒绝嵌套和加密请求对象。上游 CIBA 不接受加密 JAR。HTTP 认证仍使用外层，协议字段只取已验证对象；支持 aud 数组。静态配置补读标准 jwks.keys，保留旧 client_jwks。
- 17项 CIBA 定向回归通过；真实 HTTP 原流程与 ES256签名请求→审批→令牌通过，包括缺失声明、缺失必需请求对象、加密对象、客户端不匹配拒绝。aud数组的最后修改需随最终HTTP再复验。fmt/info/check通过。完整回归尚待最终统一执行。
- 仍待：CIBA nonce/claims/RAR 等完整请求上下文、Grant 对象式结果、全量事件与上游完整测试迁移。此片不宣称 CIBA 全部行为已等价。

### RP 元数据协商与动态注册恢复

- rpMetadataChoices 开关接入静态 JSON 配置、HTTP 注册/更新和 client-id 元数据文档：显式且受支持的值优先，其次按客户端列表顺序取交集；拒绝非数组、空值、非字符串、无交集及显式值不在列表中的情况；协商列表不回显。CIMD 的认证方式协商独立于该开关，并优先 private_key_jwt。Discovery 自定义展示字段不影响真实算法限制。
- 修复 HTTP 协商选择 client_secret_jwt 后无法完成注册的问题：生成可用 HMAC secret、更新保留原 secret、正确传入解析器。动态注册解析允许 self_signed_tls_client_auth，实际可用性仍由 provider 方法和证书校验限制。
- 真实测试发现注册记录和管理令牌原来没有进入 snapshot，服务重启后会丢失；现保存注册、轮换令牌及客户端元数据，恢复时先隔离校验全部记录再统一安装，注册/更新/删除在成功响应前持久化；CIMD 缓存不作为永久注册保存。
- 定向20项回归通过（注册、JOSE、交互与原子恢复）。scripts/metadata_choices_check.py 真实HTTP四组检查通过：ES256协商+PKCE+独立验签、更新显式RS256优先且重启可用、非法偏好拒绝、协商client_secret_jwt并完成授权码交换。已接入CI。全量回归待统一执行；仍有尚未建模的客户端字段和回调边界，不能据此称全部元数据已等价。
- CIBA 上一片最后 aud 数组修改已通过完整HTTP复验。

### 加密 Request Object 与共享客户端密钥

- 请求解密接入 RSA-OAEP/OAEP-256、dir、AES-KW/GCM-KW、ECDH-ES 及 wrapping 家族，共13种 key-management、6种内容算法；ECDH 支持 P-256/P-384/P-521。CLI 增加持久化 P-384/P-521 解密密钥，JWKS 只发布公钥。授权/PAR 传入客户端身份供对称解密使用；入口强制 encryption 开关与 enabledJWA allow-list。
- 默认请求算法/内容列表改为固定上游的6/4项；额外算法显式配置。key-level helper按 kid/use/alg/key_ops/epk曲线选择私钥并尝试兼容候选；拒绝压缩和未知critical头。CIBA保持上游禁止加密请求对象的行为。
- 实际独立测试发现Authlib P-521的65字节最小坐标编码可被固定上游JOSE解密，mooncred 0.9.0要求固定长度。vendor/jwe保留原运行时代码和Apache-2.0许可证，仅增加坐标补零后交原曲线点验证；原始protected header和tag不改写。原始跨库向量及tag篡改拒绝加入回归。不要修改.mooncakes中的忽略文件来冒充已交付修复。
- scripts/request_encryption_check.py已实际通过126组合（RSA两种、ECDH四种×三曲线、对称七种，各六种enc），每组合走ES256内层JAR→登录→PKCE交换→独立验签ID Token→UserInfo，另有对称加密PAR流程；已接入CI。4项新增核心/兼容回归通过；原请求RSA/ECDH/元数据8项通过。
- 共享secret不再被限制为client_secret_jwt专用：标准client_secret静态配置可同时支持Basic/POST认证及JOSE；哈希仅用于密码认证，原secret用于HMAC/对称JOSE。动态注册按Client.needsSecret语义为JOSE用途签发密钥，并在更新时保留可用的原密钥；Basic/POST仍校验注册方法与正确密码。29项相关配置/认证回归通过，扩展的真实注册+加密响应检查待本轮最终复验。
- 8fae274快照的完整Native测试539/539通过。新增JWE和共享密钥后的最终完整测试尚未执行，不能沿用539数字代表最终树。
- git fetch origin曾因Recv failure: Connection was reset失败；尚未集中推送，完成最终验证后重试远端同步。

### 本批最终验证

- 最终代码0dd1429：moon fmt --check、Native check --deny-warn、build通过；完整Native **545项全部通过**，日志`_build/final-native.log`。文档生成器`moon run tools/parity_report.mbtx --check`通过。能力状态仍保持69 verified/53 partial，不批量提升状态。
- 整批11个签名/HTTP检查通过，日志`_build/final-http/`：Node双向14算法；client_demo28；restart4；cookie6；signing44签名；JWE响应78组合/156响应；mTLS；CIBA（包括通知503后重启重试和签名请求）；RP metadata/注册更新/重启以及Basic/POST/none共享加密secret；demo RP4；Authlib6。独立请求JWE矩阵另已通过126组合及对称PAR。
- 中立driver的8项自测通过；固定上游与原生宿主各记录77项观测，**75/77一致**。仅`jwks.key_count`（2对14）和`jwks.kty`库存不同。原始报告`_build/final-bilateral/`，已提交精简摘要`docs/parity/latest-bilateral-summary.json`。没有把差异屏蔽；可配置issuer JWKS仍属后续任务。
- 新交接入口`docs/CURRENT_IMPLEMENTATION.md`，启动提示已更新。旧493/493、67/74与“全完成”统计均标为历史，不再作为当前证据。
- 远端fetch以HTTP/1.1重试成功，未发现远端新增分叉；所有修改先在本地分片提交，再集中推送。远端CI结果必须按推送SHA另查，不能用本地通过替代。

### Windows CI 日志编码修复

- 964c220对应Actions 52547720781：Linux任务成功；Windows仅在encryption_http_check.py打印Unicode箭头时因cp1252输出编码失败。Authlib弃用提示为warning，不是这次失败原因。
- CI统一设置PYTHONUTF8=1、PYTHONIOENCODING=utf-8，失败日志读回也显式UTF-8；加密/CIBA脚本的成功日志改为ASCII箭头，便于脱离CI直接运行。
- 强制PYTHONUTF8=0、PYTHONIOENCODING=cp1252实际复跑：JWE响应78组合/156响应及全部CIBA检查通过；UTF-8环境的Unicode子进程管道检查通过。未改协议实现、密码算法或测试断言。

### 31日验收交接

- 用户确认CI通过；另通过GitHub API核实3315eae的Actions 52552100841为success，作为交接绿色基线。
- 新增`docs/DEADLINE_HANDOFF_2026-12-31.md`独立交接书：已完成能力、6个剩余工作包的源码/上游入口和完成标准、建议截止前顺序、环境/分片/最终验证命令、验收材料与可复制启动指令。完整移植目标不变，未完成项不能改为accepted；建议预留31日完整回归和CI时间。
- README、CURRENT_IMPLEMENTATION和NEXT_MODEL_PROMPT已加入入口。纯文档修改，检查相对链接、脚本路径、固定提交、工作包和Markdown围栏及git diff --check；不把旧代码测试结果当作新协议变更的验证。

### 12月31日交接后的本地分片：工作包 A/B

- **A：客户端schema/默认值/约束元数据。** `ClientDefaults` 改为上游默认 `client_secret_basic` / `["code"]` / `["authorization_code"]`；省略 `response_types` 使用默认值，显式 `[]` 保留为空并拒绝该客户端的所有授权响应类型（不再把空数组当作“全部部署类型”）。动态注册与静态配置共用 `reconcile_grant_types`（code→authorization_code、id_token/token→implicit、移除无对应响应类型的隐含/授权码grant）。新增 `Client` 字段与元数据：`require_signed_request_object`、`require_pushed_authorization_requests`、`request_object_encryption_alg/enc`（enc缺省A128CBC-HS256）、`dpop_bound_access_tokens`、`tls_client_certificate_bound_access_tokens`；按功能开关识别/剥离，校验 enc依赖alg/支持算法、互斥与禁止 `token` 响应类型；静态加载、注册、更新、回显、动态存储恢复均接线。`features.requestObjects.requireSignedRequestObject` / `pushedAuthorizationRequests.requirePushedAuthorizationRequests` 可强制所有客户端并写入Discovery。授权端点和PAR对 requirePAR/requireSigned 真正拒绝（`invalid_request`），token/device/CIBA/CIBA/预授权等签发路径按客户端要求强制 DPoP 或 mTLS 证书绑定；原FAPI约束保留。演示配置和测试夹具显式配置 `none`/响应类型。新增 `client_schema_wbtest.mbt` 8项覆盖。
- **B：发行方私有JWKS与外部签名边界。** 新增 `issuer_jwks.mbt`：配置顶层 `"jwks"` 注入私有JWK集合（RSA/EC/OKP，按上游严格校验kid/重复/私有参数/key_ops拒绝/x5c/use/alg/曲线，缺kid按公钥计算），公钥视图白名单剥离私有字段；按alg/kid/use/曲线/评分选键，签名与请求对象解密共用同一库存；`ExternalIssuerKey`回调提供外部签名边界（要求 `features.externalSigningSupport`，失败原样向上传播，不回退/不签未签名响应）；发行方密钥能力并入有效 enabledJWA 与Discovery，ID Token/UserInfo/Introspection/JARM/登出令牌/请求对象解密接入。CLI 在配置 `jwks` 时发布配置公钥视图；配置损坏在生成任何文件前失败。新增 `issuer_jwks_wbtest.mbt` 4项覆盖。
- 本地验证：`moon fmt`、`moon check --target native --deny-warn` 通过；完整 Native **557/557**通过（`_build/a1-tests`）。未在本轮重跑全部HTTP/双边脚本；使用相同显式JWKS的双边库存对比、X25519/ML-DSA、完整外部异步边界和FAPI profile仍属后续工作，不把本批写成完整移植。

### 12月31日交接后的本地分片：工作包 C/D/E/F（进行中）

- **D：CIBA完整结果与上下文。** CibaRequest 持久化 nonce、claims、approved_scopes、approved_resources、rar；backchannel_authenticate 校验 claims/RAR 并贯穿审批/轮询/token；ciba_approve 支持缩小 scopes/resources、请求携带 RAR 时拒绝扩大、记录 acr/amr/auth_time/session_uid/sid，未获 openid 时 token 返回 access_denied；保留显式 rar 结果选项与上游 `backchannelResult` 的一致语义。新增 `ciba_context_wbtest.mbt` 3项（认证上下文与token非ce/acr/amr/sid、openid缩小拒绝、非法claims/RAR）。宿主CIBA请求对象/表单接受 nonce/claims/authorization_details。仍待Grant对象式结果、事件顺序与全部错误路径。
- **E：FAPI profile与开关。** Features 新增 `fapiProfile` 模型与配置解析（仅 `1.0 Final`/`2.0`，fapi开启需profile），Provider统一解析profile；FAPI 2.0拒绝公共客户端和省略redirect_uri，客户端断言audience须为issuer；FAPI 1.0 Final要求nonce/state、PAR强制PKCE、拒绝非JWT响应模式、请求对象nbf/exp≤3600。`Features::all_enabled()` 与 `config/demo.json` 显式不启用fapi，普通OIDC演示保持可用。新增 `fapi_profile_wbtest.mbt` 4项。未运行OIDF计划，不写已认证。
- **C1：InitialAccessToken模型。** 新增 `initial_access_token.mbt`：真实token记录（jti/iat/exp/policies）、保存/过期/忽略过期查找/撤销/列表/事件、policies数组/非空/字符串/已配置校验与tampered记录拒绝、snapshot恢复；Features新增registration.initialAccessToken（false/true/string）与policies配置校验；Provider新增按名注册的RegistrationPolicy实现/上下文/覆盖RAT策略；注册入口按静态/Adapter-backed门禁（保留`MOON_OIDC_INITIAL_ACCESS_TOKEN`等价回退），动态注册/更新/管理执行policies并持久化RAT policies，发出注册/InitialAccessToken生命周期事件。新增根测试3项 + `cmd/server/initial_access_wbtest.mbt` 2项。仍待与其余模型/异步Adapter统一接线。
- **C4：Session模型。** Session拆分稳定`uid`与可轮换`sid`，增加客户端`authorizations`（sid/grantId）、touched/transient与uid/alias索引；新增`session_by_uid`、`ensure_session_authorization`/`session_authorization`、`reset_session_identifier`、`touch_session`、`logout_session_client`；host `/auth`刷新会话touch，单客户端退出撤销授权并轮换浏览器标识且更新Cookie，关闭会话清理索引/别名并在session_bound_tokens下撤销会话授权对应的grant；snapshot恢复重建索引与别名。新增 `session_lifecycle_wbtest.mbt` 3项；相关旧测试47/47通过。仍待resume/login全路径的标识轮换细节核对。
- **C2/C3：异步Adapter边界。** 新增 `adapter.mbt`：按model-name绑定的AsyncAdapter契约（upsert/find/findByUid/findByUserCode/consume/destroy/revokeByGrantId，Result错误传播），AdapterSpace内存实现包含TTL、Session uid与Device/CIBA userCode索引、grant成员关系、原子consume、snapshot/restore（先验证后安装）；新增 `adapter_bridge.mbt` 在宿主授权/登录/换码/刷新路径实际调用（保存/触摸Session、镜像并原子消费AuthorizationCode、刷新RefreshToken门禁与轮换后镜像Access/Refresh Token，后端错误映射500），Provider新增`adapter_factory` API。新增 `adapter_wbtest.mbt` 4项：模型隔离/TTL/索引/原子消费/revoke、snapshot重启与损坏拒绝、会实际挂起的测试Adapter完成登录/换码/刷新且并发consume仅一次成功、后端错误传播。**仍未完成**：Device/CIBA/Interaction/Client/InitialAccessToken等模型尚未全部经异步Adapter路径接入，CLI JSON配置尚不能注入函数式Adapter。
- **F：宿主边界与事件。** 注册/元数据fetch回退路径改用`get_stream`在读取时执行字节限额，避免返回后检查；补充InitialAccessToken/RegistrationAccessToken/注册mutation事件。异步账户查找/claims边界、fetch实际连接地址策略与实验草案完整事件仍未完成。
- **本片验证。** `moon fmt`、`moon check --target native --deny-warn`、`moon build --target native --deny-warn`、`moon run tools/parity_report.mbtx --check`通过；完整Native **576/576通过**（新增19项，修CIBA既有2项回归后复跑全量）；真实HTTP另重跑 client_demo 28/28、restart 4/4、cookie 6/6 通过。其余Python/Node HTTP脚本、双边差分或远端双平台CI尚未在本轮重跑；这些不能用本地单测结果代替，推送前仍需按交接书执行。


### 工作包 C-F 补齐（后续本地分片）

- **异步Adapter剩余模型与宿主路径。** `adapter_bridge.mbt` 新增 Device（device_authorize/approve/info适配findByUserCode/完成后consume destroy与token镜像）、CIBA（启动/审批镜像、token完成后consume destroy）、Interaction（保存/删除镜像）、PAR（保存镜像、consume时先adapter find/consume再同步单次消费）、InitialAccessToken异步save/find/destroy、Client与RegistrationAccessToken镜像/管理令牌adapter校验、Grant保存与按grant撤销、Session close/单客户端退出/asynchronous touch与uid索引、token/code/refresh镜像payload附带grantId以支持`revokeByGrantId`；宿主注册、设备、CIBA、交互、PAR、授权/登录/换码/刷新/撤销/退出路径改用异步桥接并在后端错误时映射500。`adapter_models_wbtest.mbt` 5项（挂起Adapter完成Device/CIBA userCode/consume、PAR/Interaction/InitialAccessToken、Session与grant撤销、动态注册Client/RAT、Grant适配器）及既有adapter_wbtest 4项、session_lifecycle 3项、initial_access 5项通过。
- **异步账户边界。** `account.mbt` 新增`AsyncAccountAdapter`与`AccountStore`异步认证/账户/claims/claims_context方法，保留请求上下文与已授予/rejected claims过滤，后端错误返回Err；宿主登录、交互登录、设备审批、UserInfo使用异步调用；授权码/刷新/Device/CIBA token端点通过同步前置prefetch异步账户claims供ID Token构建消费，并在请求结束清理缓存。`account_async_wbtest.mbt` 3项覆盖异步认证/claims上下文/错误传播、userinfo异步与同步路径隔离、预取claims进入code/refresh ID Token。
- **Fetch地址策略与事件。** 注册/元数据fetch拒绝localhost、`.localhost`、IPv4/IPv6特殊用途地址字面量（含RFC1918/回环/链路本地/文档/benchmark/ULA等）；原生回退在连接前解析主机并拒绝特殊用途解析结果。新增`events_wbtest.mbt`校验device_authorization.success、pushed_authorization_request.saved/success/consumed与grant.success名称/载荷；补充end_session.success事件。`fetch_adapter_wbtest.mbt`增加字面量拒绝与不调用adapter断言；`adapter_wbtest.mbt`另补ReplayDetection未过期条目原子拒绝、PreAuthorizedCode consume与ClientCredentials revokeByGrantId测试。
- **实验功能对照。** 审计vci/sd_jwt/mdoc/attestation/client_id_document/metadata_cache及rich authorization代码与现有s26/s28/s29/s31/s32/s33/s36/s60等测试，未发现TODO/占位实现；本轮未新增草案算法，OIDF计划仍未运行，不宣传已认证。
- **验证。** fmt/check/build/parity通过；完整Native **587/587通过**；真实HTTP复跑全部通过：client_demo 28/28、restart 4/4、cookie 6/6、signing_http 11算法/44签名、encryption_http 78组合/156响应、mtls、request_encryption 126组合及对称PAR、ciba_check、metadata_choices 5/5、rp_flow 4/4、interop_authlib 6/6、Node JOSE 14算法；双边驱动自测8项通过、75/77观测一致，仍保留2项JWKS库存差异（上游示例2把vs原生14把，未删除观测）。修复双边夹具`tests/differential/upstream/moonoidc.json`补显式`token_endpoint_auth_method:none`与对应`response_types`。远端双平台CI待推送后验证。

### 31日复核修复：Adapter权威语义与CIBA纯异步账户

- **Adapter权威（P1-A）。** 新增`adapter_authority.mbt`并修正桥接：配置AdapterFactory时，Session/AuthorizationCode/AccessToken/RefreshToken/PAR/Device/CIBA/Grant/Client/InitialAccessToken的读取、消费与审批路径以Adapter记录为准。Adapter缺失或已消费时清除本地副本并拒绝，不再回退本地store，也不会把外部删除的Session/Device/CIBA记录重新写回。跨引擎共享Adapter时从payload恢复：授权码用`grant_restore`构造`CodeTicket`（不依赖本地快照），Session/Refresh/PAR/Device/CIBA/Grant/Client/InitialAccessToken补水本地记录与索引；PAR消费直接还原请求并校验expires/client；Device/CIBA payload补存`device_code`，保留`userCode`索引；Device/CIBA双方仍pending时保留本地轮询节流状态，远端已有批准/拒绝时采用Adapter状态。
- **CIBA纯异步账户（P1-B）。** `backchannel_authenticate_async`的hint解析与账户加载改用`AccountStore::account_async`，无异步Adapter时回退同步账户/hint解析，后端错误映射`server_error`；宿主CIBA hint解析与设备审批登录改用异步`account_async`/`authenticate_async`；push审批前预取异步账户claims。
- **回归与验证。** 新增`adapter_authority_wbtest.mbt` 9项回归：跨引擎授权码、Session外部删除/touch/单客户端登出、AccessToken UserInfo、RefreshToken、PAR、Device、CIBA、Grant、Client、InitialAccessToken、纯异步账户CIBA成功及错误传播。`moon fmt`、`moon check --target native --deny-warn`、`moon build --target native --deny-warn`、`moon run tools/parity_report.mbtx --check`通过；完整Native **597/597通过**；真实HTTP复跑`ciba_check.py` 4组、`client_demo.py` 28项、`cookie_check.py` 6项、`restart_check.py` 4项、`rp_flow_check.py` 4项、`metadata_choices_check.py` 5项全部通过。
- **CI暴露的EC JWK定长修复。** 首次推送`b12fdaf`的Windows CI在`encryption_http_check.py`启动时偶发`Invalid client configuration: enc-24`：Authlib随机生成的P-256公钥坐标约0.75%会省略1字节前导零，JWK为变长base64url，而曲线点解析要求RFC 7518定长坐标。`normalized_public_jwk`现按曲线长度（P-256 32/P-384 48/P-521 66字节）左侧补零后再校验和保存，并新增短坐标EC JWK回归（ClientJose、Provider配置和ECDH-ES加密均通过）。
- **边界说明。** 宿主CLI当前不注入AdapterFactory，以上Adapter权威/跨引擎行为通过库API及回归验证；FetchAdapter自管传输仍只做字面量地址检查，隐式/混合响应的异步ID Token claims与实验草案完整对照仍属后续工作。


### 月度验收收尾：rc3、交付与文档清理

- 依据最新通知调整本期目标为可复现核心功能；完整上游对齐保留在 ROADMAP，不再要求在本期交齐所有扩展。快照截止为2026-12-31 23:59，一月第一周执行验收。
- 在独立验收分支保留原工作树修改；固定rc3并按E0102迁移21个全私有字段类型，保留公开函数和封装，未关闭警告。新增最小MoonBit公开API示例、统一18步验收入口及CI分组，保留全部既有HTTP/互操作检查。
- 合并当前实现与交接入口，删除六份过期阶段/初审说明；保留开发历史和协议断言记录，补使用指南、结构、验收要求与后续清单。补固定上游MIT原文、第三方声明与发布排除规则。
- 代码`ae600aa`干净工作树上rc3全量验证通过：597/597、全部18步、28项客户端、重启4、Cookie6、RP4、14签名算法、11算法44签名、78组合156响应、mTLS/CIBA/注册、126请求加密组合及对称PAR、Authlib6项。包内容和解包check、发布dry-run通过。正式发布及CI状态统一见RELEASE_VERIFICATION，不把历史结果冒充新结果。

- **发布与独立安装。** `moon publish`返回200 OK，0.4.0已发布；独立消费模块从Mooncakes实际下载精确版本并Native check/run通过，输出`/token`与`opaque`，无本地path override。此前一次消费脚本的`moon run`遗漏包路径，修正为`moon run . --target native`后运行成功，不涉及库代码修复。

- **最终CI。** `995a998`对应[52745175738](https://github.com/xiaobai718-ab/moon-oidc/actions/runs/52745175738)已完成且success，Ubuntu/Windows的core与interop全部成功。后续只提交结果文档，源码/接口/依赖/CI/验收脚本无变化，以`[skip ci]`避免重复耗时验证。


### README专项复核与0.4.1补丁

- 按声明逐项检查源码/宿主/测试，新增FEATURE_STATUS与REVIEW_FINDINGS。明确Device/PAR的CLI待授权状态不持久化、异步账户/Adapter接线范围、mTLS代理前提和各项尚未完整移植能力；修正账户注入API和重启测试范围。
- 实际复现并修复Device验证URI忽略配置路由（新回归修复前0/1、修复后1/1）和主自动示例继承手动配置/复用data的问题。统一隔离各自动原生服务环境，自动示例使用临时密钥/状态目录；显式--base要求demo兼容实例并准确说明副作用。补缺失Node错误处理和Python断言关闭的拒绝检查。
- 新增README HTTP10项检查默认opaque、内省/刷新/撤销、Device自定义路由审批换取可用凭据及原数据保护，纳入core；代码11fe049干净工作树上rc3完整598/598、19/19及全部互操作通过。原始记录_build/readme-review，仓库记录docs/acceptance/readme-review.json。发布与新CI仅以RELEASE_VERIFICATION实际收取状态为准。

- **0.4.1发布复验。** 发布预检/解包check通过，正式发布200 OK；独立消费模块实际下载0.4.1并Native check/run成功。239个实现/接口/脚本文件与仓库一致，包内容排除本地构建/数据/凭据并保留新回归脚本、隔离模块、示例和许可证。新CI仍以52753301848实际结果为准。

- **0.4.1最终远端验证。** 9457f92对应[52753301848](https://github.com/xiaobai718-ab/moon-oidc/actions/runs/52753301848)completed/success，Ubuntu和Windows的core/interop全部通过。其源码与本地完整通过的11fe049相同；后续均为文档结果提交，跳过重复CI。
