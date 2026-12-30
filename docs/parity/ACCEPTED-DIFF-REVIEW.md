# 接受差异复核与移植清单

> 历史差异复核记录。当前验收范围已调整为可复现核心功能，完整对齐仍在后续计划；本表的旧 open/in-progress 状态可能已有后续实现，请以 [CURRENT_IMPLEMENTATION](../CURRENT_IMPLEMENTATION.md)、[ROADMAP](../ROADMAP.md) 和源码复现为准。旧阶段指令不覆盖当前交接。

> 后续实现已推进到通用JOSE/JWE、mTLS、实际CIBA、Cookie/交互及RP元数据/注册恢复。当前入口是[CURRENT_IMPLEMENTATION.md](../CURRENT_IMPLEMENTATION.md)，实际验证见[PORTING_WORKLOG.md](../PORTING_WORKLOG.md)。本文件的493/493、67/74和早期小范围任务是历史快照；不能用作最新提交的验证结果，也不能因已补代表性流程就把完整能力改为verified。

复核起点：MoonOIDC `54d7480`；固定参考：node-oidc-provider v9.16.1 / `6b5d64a4028a641e0f372bea4338394dc506cddc`。用户要求完整功能与行为移植，没有同意缩减为 MoonOIDC 自选 profile。以下结论覆盖原先全部 12 条 accepted。

## 判定原则

可接受：密钥随机值、部署数据、类型布局、语言调用形式和内部 I/O 架构不同，但必须保留等价配置、功能和可观察行为。

需移植：默认值不同、算法或认证方式缺失、回调或模型接口缺失、缓存/过期/错误/事件行为不同。不能用“JSON 不能写函数”排除程序化回调，也不能用“宿主负责”排除库的等价接口和可运行示例。

代表性测试通过只证明对应断言；不证明一整项复杂能力完整。能力清单因此撤回部分 verified，恢复为 partial。历史差异记录保留，最新决定以本文件及 DIVERGENCES 表格为准。

## 12 条逐项结论

| 差异 | 判断 | 本地处理和剩余工作 |
| --- | --- | --- |
| D-012 功能默认全开 | 不合理 | 已按固定上游更改默认开关，补充开关解析和主要入口/发现文档控制；示例与扩展测试显式选择功能。仍须完整测试全部开关、依赖和交叉配置，保持 in-progress。 |
| D-020 默认 JWT Access Token | 不合理 | 已改为 opaque，JWT 改为显式选择。资源服务器的独立格式选择及 customizers 尚须移植，保持 in-progress。 |
| D-021 attester 公钥回调与共享 challenge secret 缺失 | 不合理 | 已补独立 key resolver、验签后策略回调、32 字节共享 secret、JSON base64url 表示和 challenge 错误响应头。完整算法矩阵、请求上下文映射仍需补齐，保持 in-progress。 |
| D-022 metadata document 永久缓存、策略回调缺失 | 不合理 | 已补 HTTP 过期、默认 30..86400 秒夹取、上游两代 LRU、allow_fetch/allow_client、独立临时客户端缓存和并发成功取回的串行复用。同批等待者现在复用成功或失败的取回结果；完整请求上下文/错误映射仍需上游比对，保持 in-progress。 |
| D-023 JSON 无函数，因而没有参数校验函数 | JSON 表达差异合理；缺少回调不合理 | 已补 `Provider::new(extra_param_validators~)`，收到完整授权请求、可选参数值及客户端，缺失值也调用，错误使用 OAuthError。JSON 仍接受名称或 null 占位。此项本地修复。 |
| D-024 算法/宿主/模型/事件的笼统排除 | 不合理，必须拆分 | 保留宿主 I/O 分层，补齐等价能力。见下一节；恢复 open。 |
| D-025 类型化、扁平 interaction result | 类型布局合理；语义缺失不合理 | `remember`、认证时间 `ts`、指定 `grantId` 及上游顶层合并行为尚无完整等价支持，恢复 open。 |
| D-039 默认公布 VCI grant | 不合理 | openid4vci 已默认关闭，默认发现文档不再公布额外 VCI grant。演示显式开启。实验功能开启后的完整行为仍列在 P5；默认值差异本地修复。 |
| D-040 内建 token exchange | 可以作为显式可选扩展，不能改变默认行为 | 新增默认关闭的 tokenExchange 开关。默认发现文档不公布，token 端点返回 unsupported_grant_type；原有自定义 grant 注册接口保留。本地修复默认行为。 |
| D-042 JWKS 的具体密钥不同 | 合理 | 不比较随机公钥、kid、签名字节；须比较用途、算法、格式及轮换关系。不能借此忽略缺少的密钥类型。保留 accepted。 |
| D-043 RAR 部署类型名称不同 | 合理，有条件 | 自定义类型和示例数据可不同；同一配置下必须比较注册类型、验证回调、拒绝行为和 token 输出。保留部署数据差异；缺失回调另列待办。 |
| D-044 加密发现成员不同 | 不能整体接受 | 同配置下的成员缺失、算法范围缩小属于移植缺口；仅部署选择的算法子集可不同。恢复 open，补完整 JOSE 算法矩阵及同配置差分。 |

## D-024 必须继续移植的能力

1. **JOSE 与密钥**：对照上游 enabledJWA/JWKS 支持矩阵，使用现有密码库补齐签名、验签、加密和解密；按用途选择算法和密钥，提供等价外部签名回调。不可仅修改发现文档来宣称支持。
2. **mTLS**：支持 `self_signed_tls_client_auth`，补齐证书解析/绑定及可注入证书获取、授权回调。TLS 可以终止在代理，但必须有可复现的集成示例。
3. **外部 fetch**：提供部署可注入的等价 fetch 接口，保持各用途的限额、错误和上下文语义。原生 HTTP 实现可作为默认宿主适配器。
4. **CIBA**：提供等价设备触发和结果回调；参考宿主完成通知 POST、失败处理和可观测事件，交付实际消费通知的测试端点。仅返回 Ping/Push 描述对象不足以通过完整交付验收。以固定上游实际支持的模式为准，额外模式单列扩展。
5. **资源服务器**：实现 getResourceServerInfo 的等价回调及其 audience、scope、格式、TTL、签名密钥语义。
6. **模型与 Adapter**：InitialAccessToken 等需有 adapter-backed 生命周期；不能只使用环境变量静态 bearer。公开模型提供上游同等查询、保存、消费、销毁、撤销和授权修改能力，补过期和并发验证。
7. **事件**：核对完整事件名、触发路径、参数与顺序；每种适用端点错误都须验证，JSON payload 可保留，但所需信息不能丢失。
8. **Cookie**：补 `.sig` 签名、密钥轮换、domain/path 等配置和一致的清除规则。当前 cookie 名称/部分属性测试不能证明完整支持。
9. **交互与账户**：提供 URL/view、账户查找和 claims 的等价可注入接口；保留 grantId、remember、认证时间和合并语义。类型安全 API 可以替代 JS 对象形式。
10. **FAPI 与实验功能**：逐项映射固定上游的实际约束、草案版本和 host hooks，并运行适用一致性计划。单个 fapi 布尔值不代表完整 profile。

## 本轮实现与验证入口

- `features.mbt` / `formats.mbt`：上游默认值；`Features::all_enabled()` 用于显式扩展示例，不代表完整 profile。
- `parity_hooks.mbt`：额外参数校验、attester 公钥解析、验签后部署策略。
- `metadata_cache.mbt`：过期、HTTP 缓存头、两代 LRU 和部署策略。
- `accepted_diff_wbtest.mbt`：默认发现文档及禁用入口、缺失参数校验、共享 secret、独立 attester、缓存命中授权、过期边界和驱逐测试。
- `cmd/server/registration.mbt`：临时元数据缓存接入；不得再永久注册从 URL 发现的客户端。

先执行格式、Native check/test/build，再运行四个 Python HTTP/互操作脚本；使用相同的显式功能配置重跑两端差分。旧 62/75 报告只用于历史对照，不能作为本轮修改通过的证据。需要浏览器、通知、证书和一致性套件的剩余验证按完整指南 P0–P6 继续。

本轮遵循“本地完成再集中推送”，不自动推送；尚未完成的范围保持公开，不能把状态重新批量改为 verified。


## 本地实际验证结果

- `moon fmt --check`、`moon check --target native --deny-warn`、Native build 通过。
- 最终 Native 全量测试 **493/493**（原 485 条，新增 8 条回归测试）。
- 真实 HTTP：client_demo 28 项、restart_check 4 项、rp_flow_check 4 项、Authlib 互操作 6 项全部通过。Authlib 使用 `_build/interop-venv` 隔离依赖；没有修改全局 Python 环境。
- 两端实际运行固定上游 v9.16.1 与 MoonOIDC 后，**67/74 可比较观测一致**。两个驱动各输出 75 个内存观测，其中 undefined 值序列化后省略，最终比较 74 项；应改进驱动记录规则，不能掩盖此计数差异。
- 7 项不同：授权 POST 错误呈现（D-048）、CIBA 请求/轮询资格两项（D-047）、发现文档、ID Token kid、JWKS 数量与类型。CIBA 与 POST 错误已列 open；部署具体密钥值可不同，加密配置与算法库存仍须按 D-044 补齐。
- 记录摘要：`docs/parity/local-bilateral-summary.json`；原始报告和日志位于 `_build/accepted-bilateral/`。这些通过项不能替代尚未执行的完整一致性计划。
- 当前能力清单为 **92 verified / 30 partial**；这不是完成百分比，partial 的剩余范围继续按本文件和 P0–P6 实施。


## 合并后实施记录

- `d782da6` 合并本地 `4ee795c` 与远端 `b4af8c5`，保留 D-047/D-048 修复、差分驱动改进及本地默认值/回调/缓存。合并基线 Native 全量测试 495/495。
- Cookie 子项新增 Keygrip 默认 HMAC-SHA1 签名验证、`.sig` Cookie、旧密钥重签、同属性清除及 domain/path/secure/signed 配置。新增 4 项单元/宿主测试和 4 项真实 HTTP 检查均通过。maxAge 等其余 Cookie 选项和自定义 Keygrip 接口仍需继续核对，不能据此宣称整个 Cookie 能力完整。

- 账户适配器新增 `AccountAdapter::new` / `AccountStore::from_adapter`，可提供账户查找、认证、任意声明来源和带 purpose/client/scopes/requested/token 的声明回调。ID Token（授权码、刷新、设备）及 UserInfo 已接入上下文；2 项真实引擎流程回归通过。异步宿主加载及完整 rejected-claims/账户查找上下文仍需继续核对。

- 新增 `resource_server_resolver~` / `ResourceServerInfo::new`，可按客户端解析资源 audience、scope、TTL、opaque/JWT 格式及宿主格式化回调；新增 `extra_token_claims~`，不能覆盖协议声明，额外声明持久化并由内省返回。所有签发路径改为传播策略错误并按实际记录返回 expires_in；授权码 ID Token 改读 IdToken TTL。资源回调及既有资源/令牌回归 30/30 通过。多资源选择、defaultResource/useGrantedResource 及完整资源签名加密配置仍继续实施，保持 partial。

- 资源选择新增 `default_resource~` / `use_granted_resource~`。授权码与刷新按上游默认选择 UserInfo，显式资源只能选已批准子集；单访问令牌不再签给多个资源。刷新记录保留原授权资源集合，Device/CIBA 的 token 入口接收 resource 并复用选择规则。新增/调整的 16 项资源场景通过，旧多 audience 测试改为单资源授权与选择断言。完整同配置差分和边界仍需最终回归。

- 新增异步 `FetchAdapter` / `FetchRequest` / `FetchResponse`，通过 `Provider::new(fetch_adapter~)` 注入；metadata document 和 registration helper fetch 已接入。宿主对默认/自定义 fetch 均实施 2500ms 超时，并校验状态码、UTF-8、字节大小和响应缓存头。2 项异步回归通过。上游实际连接 IP 的 SSRF 检查及完整请求上下文还需核对，不能把可注入接口等同为整个 fetch 能力完成。
