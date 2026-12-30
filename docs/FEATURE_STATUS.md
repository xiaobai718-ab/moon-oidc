# 功能声明、实际实现与限制

本表用于验收时逐项查证 README，描述本项目的实现边界。只有列出的行为和证据可以据此核对，不能将某个功能名理解为对应规范或上游的完整移植。测试结果以 [RELEASE_VERIFICATION.md](RELEASE_VERIFICATION.md) 中对应提交的实际运行记录为准。

## 核心流程

| README 声明 | 实际范围与入口 | 证据 | 边界 |
| --- | --- | --- | --- |
| 登录与授权码 + PKCE | 配置账户、浏览器登录/同意、S256 换码、state/nonce、客户端/回调绑定；`authorization.mbt`、`flow*.mbt`、`cmd/server/` | `scripts/client_demo.py` 的实际客户端输入、响应、独立验签和拒绝路径 | 示例是开发登录页；账户系统需按部署替换 |
| 多账户/多客户端 | public `none` 与 confidential Basic 示例，按客户端登记回调、scope、grant；账号资料按 scope 过滤 | client_demo 的 Alice/Bob、第二客户端、跨客户端拒绝、错误 secret | 示例客户端不是所有扩展都可用；Device/CIBA 等需另行登记对应 grant 和元数据 |
| Discovery/JWKS/凭据/UserInfo | 默认 opaque Access Token；示例显式 JWT；ID Token、发行方公钥、UserInfo | client_demo、`readme_http_check.py` 的默认 opaque 流程及独立验签 | 发现字段由配置生成，不构成整份规范等价证明；资源服务器可另配格式 |
| 刷新/撤销/内省 | refresh scope 与客户端绑定、轮换/重放处理、撤销后拒绝 UserInfo、内省 active/inactive | client_demo、readme_http_check、Authlib 客户端 | 退出浏览器会话默认不等于撤销全部已签发凭据；撤销使用对应端点/策略 |
| 会话/退出 | 浏览器 SSO、同意复用、RP 发起退出；已登记的退出回调 | `rp_flow_check.py`、`cookie_check.py` | 验证的是 HTTP 跳转和 Cookie 行为，不是自动化真实浏览器覆盖所有前端兼容性 |
| 核心文件持久化 | key/state 文件；授权码、访问/刷新令牌、会话、交互、grant 等按 snapshot 范围保存，状态文件临时写入后 rename | `restart_check.py` 检查密钥、已有 Access Token、已消费授权码及重启后新签发；Cookie 脚本另测待登录交互恢复 | 不保证所有扩展模型都写入文件。Device 待审批状态和 PAR 请求不在 CLI snapshot，重启后需重新发起；不支持多个进程共用同一 data 目录的一致性保证 |

## 扩展：已实现代表性流程，完整行为仍待对齐

| 能力 | 实际支持/接线 | 证据与尚未完成部分 |
| --- | --- | --- |
| 同步/异步账户与 claims | `AccountStore::from_adapter/from_async_adapter`，传入 `AuthorizationServer::new(accounts~)`；UserInfo 和授权码/刷新/Device/CIBA 换取 ID Token 的异步预取 | `account_async_wbtest.mbt`、`adapter_authority_wbtest.mbt`；隐式/混合授权端点直接签发的异步 claims 路径未完成。`Provider::new` 不接收账户 |
| AsyncAdapter | 经 `Provider::new(adapter_factory~)` 注入，使用对应异步模型桥接；缺失/消费记录不回退本地副本 | Adapter 专项测试覆盖共享后端、外部删除和跨引擎恢复；CLI 没有 JSON 注入 AdapterFactory。不是数据库后端成品，未完整验证全部模型并发、多实例一致性 |
| PAR/JAR | 推送授权、一次性 request_uri、签名请求对象及加密请求解密 | Native 专项与 `request_encryption_check.py` 的实际 JAR/PAR；PAR 文件重启恢复未实现 |
| 动态注册/管理 | 注册、管理令牌、更新/删除及持久化相关路径 | `metadata_choices_check.py`、客户端 schema 和注册专项测试；全 schema、默认值、URI 分支及所有事件仍待上游逐项对齐 |
| Device | 设备码/用户码、开发审批页、pending/节流、审批后发凭据；验证 URI 遵循配置的 code_verification 路由 | `s3_wbtest.mbt`、`device_route_wbtest.mbt`、readme_http_check；CLI 中途重启恢复未实现。持久化需求需自行提供并接入 Adapter |
| CIBA | poll/ping、hint/审批、真实 ping 投递及失败后的持久化重试 | `ciba_check.py`；Grant 对象式结果、完整事件和上下文仍有差异。旧 push 枚举不表示已交付 push 模式 |
| DPoP | proof 验证、jkt/ath/nonce/重放控制和凭据绑定，受 enabledJWA 配置限制 | `dpop_wbtest.mbt` 及相关绑定测试；不将这些断言当作完整 RFC/上游一致性 |
| mTLS | 证书认证、匹配与绑定；示例宿主使用显式信任的 TLS 代理证据 | `mtls_check.py`；宿主本身监听 loopback HTTP，不是内置 HTTPS/mTLS 握手服务器，真实部署需配置可信 TLS 终止代理 |
| JOSE/JWE/JARM | 已实现的签名、请求/响应加密、按用途选键与 JWT 授权响应 | Node、Authlib 独立签名/加密矩阵；未覆盖所有可选算法及全部外部/异步密钥生命周期，JARM 全行为未逐项与上游对齐 |

## 不作为本期完成声明

- 全量 FAPI/OIDF 一致性：有部分 profile 规则，未运行 OIDF 认证计划，不宣称认证。
- 所有隐式/混合流异步账户行为、全客户端 schema、全模型/事件和所有宿主回调等价。
- OID4VCI、attestation、RAR 等实验草案的完整版本一致性。源码中存在实现与测试，默认演示中的开关也不能代表完整兼容。
- 生产安全审计、通用数据库适配器、跨进程共享文件状态、集群部署与多实例一致性。

`tokenExchange` 是 MoonOIDC 自有可选扩展，不属于上游内建 grant。详细后续工作见 [ROADMAP.md](ROADMAP.md)。

## 自动示例与手动服务器

手动 `moon run cmd/server --target native` 默认复用仓库 `data/`。自动验证脚本为自己启动的服务器显式设置配置和隔离数据目录，忽略父进程的 `MOON_OIDC_*` 部署变量；不会为了跑示例改写手动服务器的数据。

只有显式传 `client_demo.py --base http://127.0.0.1:<port>` 时，测试使用已有服务器。该实例须兼容 `config/demo.json` 中的客户端与账号，不是任意第三方配置的通用客户端。该测试会登录、刷新、重放和撤销测试凭据，应指向专用演示实例；其密钥由已有实例管理，不能称为临时密钥。
