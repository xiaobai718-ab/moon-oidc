# MoonOIDC 开发交接与实施指南

> 当前接手入口：[CURRENT_IMPLEMENTATION.md](CURRENT_IMPLEMENTATION.md)。下方M/S阶段和各日期快照是历史背景，不能覆盖最新实现、剩余范围及实际验证记录。

> **最新本地复核**：用户未接受缩减移植范围；原 12 条 accepted 已重新裁定，缺少的能力恢复 partial/open。先读 [接受差异复核与移植清单](parity/ACCEPTED-DIFF-REVIEW.md)，不要沿用下方历史 122/122 或旧阶段结论。新一轮小范围开发请按 [NEXT_AI_HANDOFF.md](NEXT_AI_HANDOFF.md) 执行；推送状态以 Git 日志和 CI 为准。

> **2026-12-17：上游参考实现已真正跑起来，能力开始从“已实现”转为“已实测”。**
> `tests/differential/upstream/` 用同一套逻辑配置启动 `oidc-provider@9.16.1`（commit
> `6b5d64a`），`drive.mjs` 对两边跑同一组步骤并逐成员比对。首次比对 42/58 一致，
> 暴露出 7 个此前未被发现的行为分歧（D-026..D-032），随后又扩展到 device、PAR、
> introspection、revocation 并修复 D-033、D-034、D-035。当前双边 75 项观测 62 项一致，
> `docs/parity/capabilities.json` 中 32 项为 `verified`，`DIVERGENCES.md` 没有 open 条目，测试 388/388。剩余未一致的观测是上游 HTML 错误页、部署配置差异和
> 已接受的 D-020，不是行为分歧。

> **2026-12-14：目标已扩大为 node-oidc-provider v9.16.1 的完整功能与行为移植。** 旧交接里的“本期边界/不要求全部扩展”不再生效。能力清单与缺口以 `docs/parity/PARITY.md`（由 `docs/parity/capabilities.json` 渲染）、`docs/parity/DIVERGENCES.md`、`docs/parity/upstream-baseline.json` 与 `tests/differential/` 为准；本文件保留为历史背景与工程注意事项。

更新时间：2026-12-07。读者：接手开发的模型或开发者。
> **2026-12-09 状态更新（S0–S8 之后）**：§4/§5 描述的是 M 阶段基线，以下细节已被后续阶段取代，阅读时以 `docs/PARITY.md` 与 `docs/CONFORMANCE.md` 为准：
>
> - Access Token 不再是“不透明令牌”，而是 RS256 JWT（含 `aud`/`scope`/`client_id`/`jti`，会话流带 `sid`），可绑定 DPoP（ES256，`cnf.jkt`）。
> - 客户端认证从 3 种扩到 6 种：新增 `client_secret_jwt`、`private_key_jwt`、`tls_client_auth`。
> - 授权类型从 1 种扩到 4 种（新增 `refresh_token`、`client_credentials`、`device_code`）；响应类型新增三种 hybrid 与 `form_post`。
> - 动态注册（RFC 7591/7592）、PAR（RFC 9126）、JAR（RFC 9101）、back-channel logout 均已实现；§5 中“没有私钥 JWT 客户端认证、动态注册或对外管理 API”“没有 RP-Initiated Logout / 前后通道退出协议”已不成立。
> - S0 抽出 `Store` 端口，引擎不再直接持有状态 Map；codes/access/used/refresh/family/session/consent 走 Store + snapshot v3，pending/device/PAR 是短期内存状态。
> - 单元测试从 22 项增长到 257 项；规范条款与测试的映射、未覆盖项见 `docs/CONFORMANCE.md`。
> - 此后又补齐了 CIBA、token exchange、FAPI 风格 profile、动态注册的 `jwks_uri`/`sector_identifier_uri`、OID4VCI（pre-authorized code 与 authorization_code 两种变体、deferred issuance、JWT-VC/SD-JWT/mdoc，含 `cnf.jwk`、`kb-jwt`、MSO 摘要与 `credential_offer_uri`）、JAR 加密 request object（`RSA-OAEP-256` 与 `ECDH-ES`）、JWE 的 CBC-HS `enc` 族、claims 框架与交互策略、Session Management 1.0 的 `session_state`、注册策略与 JWT 化的内省响应；因此下面“仍未实现”一段已不再成立。
> - 仍未实现：mdoc 的 `DeviceAuth`/`x5c` 证书链与状态列表、token exchange 接受外部 JWT subject token、分布式 tracing 与多实例共享后端；其余未覆盖项见 `docs/CONFORMANCE.md` §4。未取得任何一致性认证。

## 1. 先理解目标与约定

项目仓库：https://github.com/xiaobai718-ab/moon-oidc 。参赛者：刘明杰，GitHub ID：xiaobai718-ab。

用户已确认初审通过。接下来应继续开发至本期可验收的完整项目，目标是实际可用、可测试、可复现和可维护；季度奖不是当前优先目标。不要重新开始选题，也不要退回只整理规划或做小型算法演示。

已选方向：参考成熟的 node-oidc-provider，以 MoonBit 为主要实现语言，建设通用 OAuth 2.0 / OpenID Connect 授权服务器，同时提供可复用库和独立运行示例。它是服务端授权基础设施，涉及应用配置、用户认证、授权同意和凭据生命周期。

原选题偏好是成熟生态、有真实使用基础、上游主体至少万行的完整项目。上游核心 lib/ 曾统计约 21,049 行，包含注释和空行。这是选题规模依据，不是赛事规定或 MoonBit 代码行数配额。不要凑行数、重复封装或用生成代码虚报完成度。

没有承诺本月移植 node-oidc-provider 的全部功能，或兼容其 JavaScript API。围绕已经申报的 code + PKCE、会话、存储、签名密钥和凭据生命周期完成稳定子集。所有高级扩展须明确边界。

## 2. 为什么已有代码不能丢

最初 M0 只有配置与请求校验，报名被驳回。组委会明确要求一条真实的授权码与 PKCE 登录授权流程，以及客户端输入和获取可用凭据的案例。随后补齐 M1，并通过本地与 GitHub CI；用户现在反馈初审已通过。

后续必须保留这个可运行基线，不能通过修改文案、固定返回值、跳过验签或削弱测试来假装推进。当前开发是延续现有库和协议流程，不是重写一个外观相似的 Demo。

## 3. 交接时的版本与证据

本文编写前已 fetch origin，代码基线为 main：7389a62ff01ad74a90ba8d86d8f29df803b35b86，模块版本 0.2.0。本交接文档将由后续文档提交加入，所以接手时 HEAD 可以比基线更新。

| 提交 | 内容 |
| --- | --- |
| 7d062ce | M0 配置、请求校验和开发原型 |
| f75f79c | 登录、授权码、PKCE、RS256、UserInfo 和客户端证据 |
| 7389a62 | Ubuntu / Windows CI、跨平台客户端产物定位 |

2026-12-07 交接复核：格式、Native check/test/build 全部通过，单元测试 22 项通过，真实 HTTP 客户端 16 项检查通过。复核生成的报告放在 _build/handoff/mvp-example.json，未覆盖仓库历史报告。

2026-12-07 接手后复核：在干净检出上重新执行同一命令，格式/check/build 通过，单元测试 22 项通过；沙箱环境无法启动 Python，改用等价的 MoonBit HTTP 客户端（手写 cookie、无重定向跟随、独立解析 chunked、用 JWKS 公钥独立验 RS256）复现同一 16 项检查，全部通过。远端 CI（71e9289）为 success。随后完成 M2 第一切片，见第 4 节与 M2 小节。

已通过的双平台 CI：https://github.com/xiaobai718-ab/moon-oidc/actions/runs/47325042278 。这只是指定提交的通过记录；接手后应查看最新提交的运行结果。

## 4. 已实现的能力

| 能力 | 实际状态 |
| --- | --- |
| Native HTTP 宿主 | core/async/http；默认 http://127.0.0.1:3000，仅监听 loopback |
| 持久化 | `data/state.json`（MOON_OIDC_DATA）；授权码/授权/已用码墓碑，临时文件+原子重命名 |
| 签名密钥 | `data/keys.json`；按记录熵流重建同一 RSA-2048，kid 稳定，启动时用公钥校验 |
| 密钥轮换 | cmd/admin rotate-key；旧 kid 在 168h 重叠窗口内继续发布 |
| 配置加载 | `config/demo.json`（MOON_OIDC_CONFIG 可改），多客户端与多账号，issuer 可配置或按端口派生 |
| 客户端配置与校验 | 库内注册表；三个已注册客户端：public demo-web（8080）、public demo-app（8081）、confidential demo-confidential（8082，client_secret_basic） |
| 客户端认证 | `none` / `client_secret_basic` / `client_secret_post`；密钥以 PBKDF2 记录保存，认证失败 401 + WWW-Authenticate |
| 账号与密码 | PBKDF2-HMAC-SHA256 记录（210k 迭代、每账号随机盐、常量时间比较）；cmd/admin 生成记录与校验配置 |
| 账号/资料适配 | AccountStore 端口；认证与 UserInfo claims 都经适配器，按该用户授权 scope 返回 |
| /authorize | 校验客户端、精确回调、code 响应类型、scope、S256 challenge，创建交互并显示表单 |
| /login | 适配器认证账号，明确允许/拒绝授权；校验浏览器绑定、interaction 和提交 Origin（存在时） |
| /token | 标准 form 编码的 authorization_code 交换；校验 verifier 哈希、客户端、回调、过期和一次性消费 |
| ID Token | MoonBit RSA-2048 / RS256 签名；包含 iss/sub/aud/iat/exp/auth_time 及请求中的 nonce |
| Access Token | OS 256-bit 随机不透明令牌，服务端保存关联授权；不是 JWT |
| Discovery / JWKS | Discovery 由配置与实际实现能力生成；JWKS 只发布 RSA 公钥 |
| /userinfo | Access Token 实际可调用；按授权 scope 返回该用户的 sub/name/email |
| Refresh Token | 30 天，每次刷新轮换；重放撤销整个 token family；不能跨 client 或扩大 scope |
| /revoke | RFC 7009；需客户端认证，只能撤销自己名下令牌，未知令牌 200 |
| /introspect | RFC 7662；仅 confidential 客户端，只回应自己名下令牌 |
| 基本防护 | 精确回调、重复参数拒绝、过期、重试限制、请求读取限制和 OS 熵源失败即停止 |
| 客户端验证 | Python 标准库独立 HTTP 客户端，独立 RSA 验签与 claims 校验 |

默认账号来自 `config/demo.json`：alice / demo-password（sub `demo-user`），bob / bob-password（sub `demo-user-bob`）。明文密码只在 README 与本文中作为本地演示凭据出现，仓库只保存 PBKDF2 记录；这不是用户注册系统，也没有找回密码能力。

交互 300 秒、授权码 60 秒、访问凭据 600 秒。错误的授权码交换会消费 code；code 重放会拒绝请求并撤销关联 Access Token。变更这套语义前先对照标准并保留回归测试。

## 5. 尚未完成：不要被 README 的项目目标误导

- 账号数据来自配置文件，不是数据库；没有自助注册、找回密码或账号管理后台（本期不要求）。
- 只有一个 public client 类型和三种客户端认证方式中的子集；没有私钥 JWT 客户端认证、动态注册或对外管理 API。
- pending/codes/access/used 中，codes/access/used 已持久化；pending 登录交互仍在内存（5 分钟、浏览器绑定），重启后需重新发起。
- 持久化是单实例文件后端，没有多实例一致性、分布式锁或事务隔离；并发写入依赖单进程串行执行。
- 没有浏览器登录会话 SSO；当前 cookie 仅绑定一次登录交互。
- 没有 RP-Initiated Logout / 前后通道退出协议。
- 仅运行 loopback HTTP；Provider 的 URL 校验是保守子集，不是完整 URI 实现。配置中支持的 origin 不等于宿主已支持该部署方式。
- 自动客户端解析 302 Location；还没有启动真实 8080/8081 callback 网页，也不是现成第三方 OIDC SDK。
- 没有 OIDC 一致性认证、独立安全审计或生产级可用性承诺。

## 6. 代码地图与先读顺序

先读 README.md → 本文 → flow.mbt → cmd/server/main.mbt → 测试和客户端脚本，再决定修改。

| 文件 | 职责 / 接手重点 |
| --- | --- |
| moon.mod、moon.pkg | 模块与依赖；Native 为主 |
| config.mbt | Provider、Client、issuer/回调配置校验，Discovery 生成 |
| config_file.mbt | JSON 配置文件 → Provider + AccountStore |
| account.mbt | Account 记录、AccountStore 适配端口、scope→claims 映射 |
| password.mbt | PBKDF2-HMAC-SHA256 记录生成与常量时间校验 |
| authorization.mbt | 请求模型、OAuthError、精确回调/scope/S256 请求格式验证 |
| flow.mbt | AuthorizationServer、交互/code/access 状态机、快照/恢复；账号适配器、clock/random/sign 可注入 |
| keystore.mbt | 密钥记录、熵流录制与重建、JWKS 窗口与轮换 |
| cmd/server/main.mbt | HTTP 路由、表单解析、配置加载、RSA 密钥与 signer、页面 |
| cmd/admin/main.mbt | 生成密码记录、校验配置、轮换密钥（密码从环境变量读入） |
| config/demo.json | 三个客户端与两个演示账号的默认配置 |
| provider_wbtest.mbt | 配置/请求/元数据测试 |
| flow_wbtest.mbt | 流程、过期、重放、claims 等测试；内部使用测试随机数与 signer |
| password_wbtest.mbt、account_wbtest.mbt、config_file_wbtest.mbt | PBKDF2 向量、账号适配与配置解析测试 |
| scripts/client_demo.py | 独立客户端、RS256 验签、HTTP 检查（含 M2 多账号/多客户端） |
| scripts/smoke.py | 同一客户端的兼容入口 |
| docs/mvp-example.json | M1 时代的真实输入输出证据；不能拿来登录 |
| docs/resubmission.md | 当时的复审补充材料，属于阶段记录 |
| .github/workflows/ci.yml | Ubuntu / Windows 自动检查、测试、构建和端到端验证 |
| pkg.generated.mbti | moon check 生成的公开接口；不要手工编辑 |

当前 flow 没有 IO 暂停点，所以内存 code 消费依靠合作式单线程执行保持原子性。引入异步数据库后，这个前提会失效：必须在存储层使用事务、原子取删或等效机制，不能把 get/remove 之间的竞态带到持久化实现中。

## 7. 环境和接手第一步

CI 固定编译器与标准库：1.0.0-rc1+3c0520448。本机 moon 工具版本显示 0.1.20261126；这两个版本号不是同一个组件。不要仅因版本号看起来旧就升级工具链和全部依赖。

直接依赖 moonbitstack/mooncrypt 0.5.2 与 moonbitstack/moonseed 0.2.1，其他由 moon.mod 解析。密码算法复用 MoonBit 生态库；不要另写 RSA/SHA-256 来制造工作量。Python 只用于外部验证，不实现服务端协议或签名。

Windows 当前目录：E:/AAAAAAAAAAAAAAAAAAAAAA/2026.12/12月黑客松/xiaobai/moon-oidc 。更换机器时 clone 上述仓库即可，不依赖这台机器上的 .research 资料或私人临时目录。读取所在工作区适用的 AGENTS.md / 项目指令，先检查 git status；不要覆盖用户未提交改动。

```sh
git status -sb
git log -5 --oneline
moon version --all
moon update
moon fmt --check
moon check --target native --deny-warn
moon test --target native --deny-warn
moon build --target native --deny-warn
moon run cmd/admin --target native -- check-config config/demo.json
python scripts/client_demo.py --report _build/handoff/mvp-example.json
```

首次准备依赖或构建可能需要联网。Windows Native 需支持的 C 工具链，Linux CI 安装 libssl-dev 和 pkg-config。Native 产物在 Unix 上也可能带 .exe，沿用脚本现有定位逻辑。

若基线失败，先查环境与源码，不删用例、不关 deny-warn、不修改预期结果以追求绿灯。报告失败步骤、原因和修复结果。每次文档更新不需要重跑全套测试；本次为了交接复核已经完整运行。

## 8. 后续实施顺序与阶段完成条件

下列是将已约定功能拆成可交付阶段的实施建议。它不是主办方新增条款，也不表示功能已经完成。先把每一阶段做成可运行纵向切片，再进入下一阶段；正常实现选择自主推进，不要每改一个模块都请求用户确认。

### M2：从单账号原型变为可配置的库与服务

任务：让客户端注册、账号认证、用户资料和服务配置脱离硬编码；整理 HTTP 解析、页面与协议状态机边界。保留开发适配器，同时提供实际可使用的认证与资料适配。至少两个客户端配置，保留 code + S256；对确实使用的 confidential client 增加明确的认证方式和测试。

完成条件：两名不同用户得到各自稳定 sub 和资料；两个客户端拥有各自回调与 scope；无法跨客户端换码或访问不属于自己的授权。Discovery 从实际能力生成；已有 M1 脚本继续通过。账号初始化可用 CLI/配置完成，本期不要求大型账号管理后台或自助找回密码系统。

已完成（第一切片，2026-12-07）：

- `config/demo.json` + `load_config` 提供三个客户端（demo-web / demo-app / demo-confidential，各自回调、scope 与认证方式）和两个账号（alice→`demo-user`、bob→`demo-user-bob`）。
- 客户端认证：public client 不得携带密钥；confidential client 必须携带 PBKDF2 密钥记录。token 端点支持 `client_secret_basic`（Authorization 头）与 `client_secret_post`（表单），同时提供两种视为 `invalid_request`，认证失败返回 401 + `WWW-Authenticate`，并会消耗授权码。
- 账号不再写死在宿主：`AccountStore` 适配端口负责认证与 UserInfo claims，`profile/email` 字段只在授权 scope 下释放，缺失资料不会用placeholder 填充。
- 密码使用 PBKDF2-HMAC-SHA256 记录（210k 迭代、随机盐、参数随记录保存、常量时间比较），并以 RFC 7914 向量作单元测试；不再接受明文或 fast hash。
- `cmd/admin` 提供 `hash-password`（从环境变量读密码）与 `check-config`；账号初始化不依赖手写哈希。
- Discovery 改由 `Provider::metadata()` 生成，删除会预告未实现能力的 `discovery_preview`；grant 列表仍只有 `authorization_code`。
- 验证：41 项单元测试通过；MoonBit 端到端客户端跑 16 项 M1 回归 + 8 项 M2 检查（两账号不同 sub/资料、第二客户端 scope 隔离、未注册 scope 拒绝、跨客户端换码拒绝且 code 被消费、Discovery 跟随配置、Basic 认证成功、错误密钥 401、public client 带密钥被拒）全部通过。Python 客户端已同步这些检查，由 CI 在 Ubuntu/Windows 上执行。

M2 已完成；下一阶段为 M3（持久化与密钥连续性）。

### M3：持久化与可重启运行

任务：增加最小存储端口及一个真实持久化后端；内存实现保留供测试使用。推荐先完成单实例持久化，不把分布式集群引入本期关键路径。根据事务需求选合适后端并记录取舍；不在本文预先强制 SQLite、Redis 或其他技术。

完成条件：按明确策略恢复账号、客户端、授权与有效凭据；重启后已消费 code 不会复活，撤销记录不会丢失。错误、并发交换、写入失败与恢复有测试。账号密码使用成熟的密码哈希方案，不能用明文或普通 SHA-256 代替密码哈希。

同阶段完成密钥安全持久化：私钥与数据配置不进入 Git，kid 标识具体密钥，重启保持身份连续。轮换时新旧公钥按明确期限共存；新令牌使用新 key，旧令牌在有效期与缓存窗口内仍可验证。用真实重启和轮换测试证明，不能只读写文件作演示。

已完成（2026-12-07）：

- 持久化后端选用单实例文件 + 原子替换，而不是引入 SQLite/Redis：状态量小，关键需求是“消费即落盘、重启不回退”，不需要跨实例事务。`data/state.json` 保存未消费授权码、有效 Access Token 授权与已用码墓碑；写入为 `state.json.tmp` + rename，崩溃只会留下旧或新文档。
- 两阶段交换：`/token` 先 `consume` 授权码并落盘，再 `redeem` 校验并签发。崩溃只会丢码（fail closed），已消费码不会复活。`exchange` 保留为一次性便捷入口，供不持久化的嵌入使用。
- 恢复策略：损坏/未知版本的状态文件阻止启动，不静默重置；pending 登录交互不入盘（短时浏览器状态，重启需重新发起）。
- 密钥：mooncrypt 不导出私钥分量，因此 `keys.json` 记录生成时由 `EntropyRecorder` 录下的熵流；重启时用 `moonseed.Replay` 重建同一密钥，并用已存 `n`/`e` 校验，不一致即拒绝启动。kid 随密钥记录持久，JWT 头使用该 kid。
- 轮换：`cmd/admin rotate-key <data>` 生成新密钥并把旧密钥标记 retired；`jwks_for` 在 168 小时重叠窗口内同时发布新旧公钥，新令牌只用 active key 签名。
- 文件不进 Git：`/data/`、`/.openseek/` 已加入 .gitignore；密钥文件权限由部署方负责，文档明确说明。
- 验证：48 项单元测试通过，包括状态快照/恢复、已消费码不复活、已用码墓碑跨恢复、损坏文档拒绝、密钥记录重生成并验签、轮换窗口；端到端增加 4 项真实重启检查（kid 不变、旧 Access Token 仍可用、已消费 code 仍被拒、新令牌可换取），全部通过。

M3 剩余边界：单实例、无分布式锁；写入失败路径以“阻止启动/500 不发令牌”处理，没有独立磁盘故障注入测试。

### M4（完成）：刷新、撤销、内省、会话与退出

已完成（2026-12-07）：

- Refresh Token：授权码交换签发 30 天 refresh token；`/token` 的 `refresh_token` grant 每次轮换，scope 只能收窄不能扩大，客户端绑定与过期都校验。
- 重放策略：已轮换的 refresh token 再出现时撤销整个 token family（该族全部 refresh 与已签发 Access Token），并持久化。
- `/revoke`（RFC 7009）：需客户端认证，只能撤销自己名下的 Access Token 或整个 refresh family；未知令牌返回 200，不泄露存在性。
- `/introspect`（RFC 7662）：仅 confidential 客户端；只对自己名下的令牌返回 `active:true`，其他情况返回 `active:false`；未认证调用被拒绝。
- Discovery 同步：`grant_types_supported` 增加 `refresh_token`，新增 `revocation_endpoint`/`introspection_endpoint` 与对应 auth methods。
- 持久化：快照版本 2 增加 refresh 与 access-family 索引，仍可读取版本 1；重启后刷新族与重放墓标不丢。
- 验证：55 项单元测试通过；MoonBit 端到端 16 项 M1 + 8 项 M2 + 6 项 M4 + 4 项重启检查全部通过。Python 客户端补充了刷新轮换/重放/撤销检查（由 CI 执行）。

尚未完成：无。已知边界：退出只结束浏览器会话，不会作废已签发的 JWT（无回溯撤销列表）；没有前后通道全局退出；会话 cookie 是 HttpOnly + SameSite=Lax，未提供多标签/多应用同时退出的专门用例。

### M4：完整凭据生命周期、会话与退出

任务：Refresh Token 的签发/绑定/轮换及重放处理；撤销与受保护的内省端点；浏览器登录会话和退出登录。每次新增协议能力同步修改 Discovery、文档、客户端案例和测试。

完成条件：刷新不扩大 scope、不跨客户端，旧 refresh 重放按定义的 token family 策略处理；撤销后 UserInfo 和内省反映真实状态。内省端点有调用方认证与授权，不能向任意调用方泄露 token 资料。有效凭据、会话、授权记录有清晰关系和过期清理。

退出需区分浏览器会话失效、服务端授权撤销、Access Token 和离线 ID Token 的含义；不要声称本地退出能让所有离线 JWT 立即失效。若实现 RP-Initiated Logout，验证相关参数、信任关系及预登记 post_logout_redirect_uri。前后通道全局退出并非本期默认承诺。

### M5：真实接入、稳定化与验收材料

任务：保留现有独立客户端，增加可运行的真实 callback/客户端应用示例；让两个独立应用接入同一个服务，展示用户身份、凭据使用、会话和退出。至少增加一个维护中的现成 OIDC 客户端库来验证适配，不把自写脚本通过等同于第三方互操作。

完成条件：新检出环境按文档启动即可完成登录、授权、回调、换取凭据、访问资源、刷新、撤销和退出；重启与轮换案例可复现；Ubuntu/Windows 最新 CI 都绿，产物和报告能下载。演示输入输出由真实运行生成，不编辑旧报告冒充新版本验证。

整理 API/配置/存储说明、支持矩阵、迁移来源、许可证和已知限制。是否需要 Mooncakes 发布、最终截止与材料形式，以用户和赛事当期通知为准；不要自行编造日期或把额外平台发布当作已完成。

已完成（2026-12-07）：

- `cmd/demo-rp`：真实回调的 RP 应用（S256 授权、state 校验、换取令牌、UserInfo 渲染、RP 发起退出），两个实例分别服务 8080 demo-web 与 8081 demo-app。
- `scripts/rp_flow_check.py`：CI 启动 provider + 两个 RP，走完登录 → 回调 → 身份页 → 会话复用（第二个应用只显示同意页）→ 退出 → 退出后重新登录。
- `scripts/interop_authlib.py`：用维护中的第三方库 Authlib 作为 OIDC 客户端，完成授权码 + PKCE、用 Authlib JOSE 对照 JWKS 验签 ID Token、UserInfo、刷新轮换与撤销；CI 安装 `authlib requests cryptography` 后执行。
- 第三方互操作已在 CI 双平台通过（运行 47971001837）。之前两次失败分别是缺少 Authlib 的可选依赖与 interop 客户端未保存 cookie，均已修复。
- 新检出环境按 README 启动即可跑通：unit tests → client_demo → restart → 两个 RP → Authlib 互操作，均已固化为 CI 步骤。
- 已知限制（如实保留）：未做 OIDC 一致性认证或外部安全审计；单实例文件持久化；无动态注册与前后通道全局退出；`docs/mvp-example.json` 仍是 M1 时代证据，最新证据以 CI 上传的 mvp-evidence-* 为准。

## 9. 实现过程中不可退让的验证点

| 主题 | 应验证的行为 |
| --- | --- |
| 回调与请求 | 已登记 URI 精确匹配；恶意回调不重定向；重复、异常编码与未知参数的处理有定义 |
| PKCE | 使用原 verifier 计算 SHA-256/base64url；拒绝错误、缺失或降级；不能只检查长度 |
| 授权码 | 绑定客户端/回调/用户/scope/nonce；过期、并发、一用和失败消费策略被测试 |
| JWT / JWKS | 固定允许算法；签名、kid、issuer、audience、nonce 与过期验证；NumericDate 为数字；不泄露私钥 |
| 身份与 scope | 不返回另一用户的固定资料；scope 不越权；缺少授权字段不擅自填充 |
| 刷新与存储 | 原子消费、失败不产生半状态、refresh 重放、撤销、重启和过期清理 |
| 会话与部署 | 浏览器绑定与 CSRF；配置决定 issuer；代理头仅在明确信任时使用；HTTP 开发模式和 HTTPS 部署边界明确 |
| 信息处理 | 密码、私钥、会话和有效凭据不进入日志、Git 或普通 CI 产物 |

这张表是工程验收建议，不代表当前已完整满足。测试专用时钟、假 signer、确定性随机数只能用于单元测试；运行示例和端到端验证必须使用真实签名与熵源。

## 10. 接手时先处理的具体薄弱点

以下来自本次代码阅读，属于优先复核项，不等同于已完成的漏洞审计：

1. ~~flow.mbt 的 UserInfo 资料固定为 Alice~~ 已修复：UserInfo 现在走 AccountStore，按实际用户与授权 scope 返回。
2. ~~宿主的账户、单客户端、登录文案和 metadata 写死在 main.mbt~~ 已修复：客户端/账号/资料全部来自配置与适配器，Discovery 由 `Provider::metadata()` 生成。
3. parse_form 对 '='、query 拆分、百分号和 UTF-8 的支持偏保守；部分解码错误会落入通用 500。补充标准编码与错误响应测试后修复。
4. /token 的 Content-Type 识别可再严格；登录失败次数目前只限制单 interaction，尚非全局/账户速率限制。
5. 浏览器交互 cookie 当前只绑定单次登录；不要直接把它当持久登录会话。多标签和多应用同时登录需专门验证。
6. 清理触发在部分流程中，部分状态上限仍需复核；压力、失效、重启与拒绝服务边界不能只靠现有测试推断。
7. ~~authorization.mbt 和 config.mbt 中有 M0 旧注释及计划预览~~ 已修复：`discovery_preview` 删除，注释改为描述实际行为。
8. 配置文件包含 PBKDF2 记录，但文件本身没有完整性保护；生产部署应限制文件权限并把秘密放到外部密钥/密钥管理系统。
9. 两个演示账号密码是公开的本地演示凭据；不能用它们说明认证强度。换环境时应当用 cmd/admin 重新生成。

## 11. 日常开发节奏与停止标准

一次只完成一个可验收切片，改动前说明目标，改动后给出行为变化、必要测试和剩余边界。保持提交与开发记录可追踪。不要为普通可逆实现选择频繁询问；会改变已申报范围或破坏已有数据/部署的决定再与用户讨论。

每个阶段：更新源代码与必要测试 → moon fmt → Native check/test/build → 独立 HTTP 案例 → moon info（公开接口改变时）→ 文档 → 提交推送 → 确认对应 CI 的实际结论。CI 失败需读取日志修复，不能只交付工作流配置或报告本地通过。没有远端写权限或遇到网络问题，要说明本地提交与未上传状态，不谎称完成。

只改文档时做对应检查即可，避免机械重复全部测试。只有缺陷、变更或未解决风险需要时才扩大测试范围。现有 22 个测试是基线，不是未来必须固定不变的数字；新增测试应验证真实行为，不用重复断言凑数。

本期完成应同时满足：约定功能形成可用服务、真实示例可复现、关键拒绝路径与重启有证据、双平台 CI 通过、文档和来源许可完整、已知限制如实标明。不要以初审通过、代码达到万行、某几个端点返回 200 或时间快到为理由把项目标成已完成。

交接给下一轮模型时更新本文顶部基线、支持矩阵、完成里程碑、验证命令和剩余事项；不保留错误的“待实现”或“已完成”描述。

## 12. 上游与规范入口

- 上游：https://github.com/panva/node-oidc-provider ，MIT。已研究参考提交 48924b4be24cc0b9abb2ee2a6f8fde0167b9335b；升级参考版本前检查变化。
- 重点参考结构：lib/actions/authorization、lib/actions/token.js、lib/actions/grants、lib/actions/userinfo.js、lib/actions/revocation.js、lib/actions/introspection.js、lib/actions/end_session.js、lib/models。按版本实际路径读取，不能凭名字假设实现一致。
- 当前实现主要按规范自行组织，尚未完成逐文件移植；不要写成“已完整移植上游”。借用代码时保留许可证和原版权，并标注范围。
- OAuth 2.0：https://www.rfc-editor.org/rfc/rfc6749
- PKCE：https://www.rfc-editor.org/rfc/rfc7636
- 安全最佳实践：https://www.rfc-editor.org/rfc/rfc9700.html
- OIDC Core：https://openid.net/specs/openid-connect-core-1_0.html
- Discovery：https://openid.net/specs/openid-connect-discovery-1_0.html
- JWT / JWK：https://www.rfc-editor.org/rfc/rfc7519 、https://www.rfc-editor.org/rfc/rfc7517
- Token 撤销：https://www.rfc-editor.org/rfc/rfc7009.html
- Token 内省：https://www.rfc-editor.org/rfc/rfc7662.html
- RP-Initiated Logout：https://openid.net/specs/openid-connect-rpinitiated-1_0.html

RFC 9700 对 OAuth 的安全实践作了更新。实施刷新、客户端认证和退出时实际阅读对应规范；不要仅凭模型记忆，也不要为了模仿上游全部历史选项加入本期未承诺的旧授权方式。
