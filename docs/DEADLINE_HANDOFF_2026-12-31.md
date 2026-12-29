# MoonOIDC 剩余移植交接：2026 年 12 月 31 日验收

## 1. 接手任务与可信基线

你接手的是一个已经通过初审、能完成真实登录授权、仍在向上游完整移植的 MoonBit 项目。用户要求继续完成剩余功能和可观察行为，**12 月 31 日验收，时间紧张**。请直接检查源码、分片开发与验证，不要重新选题、重写已完成的模块或只回复开发计划。

| 项目 | 基线 |
| --- | --- |
| 仓库 | https://github.com/xiaobai718-ab/moon-oidc |
| 分支 | `main`；接手先检查远端是否又有更新 |
| 已通过 CI 的代码提交 | `3315eae0aa97e182857b4864073d822a3d0b5652` |
| 双平台绿色 CI | https://github.com/xiaobai718-ab/moon-oidc/actions/runs/52552100841 |
| 固定移植对象 | `node-oidc-provider v9.16.1` |
| 固定上游提交 | `6b5d64a4028a641e0f372bea4338394dc506cddc` |
| 上游源码 | https://github.com/panva/node-oidc-provider |
| 实现要求 | 服务端协议、状态、密钥和密码运算用 MoonBit；Node/Python用于参考服务与独立测试 |
| 当前验证 | 完整 Native **545/545**；签名和真实 HTTP 检查通过；双边 **75/77**观测一致 |
| 工作方式 | 本地分片修改、测试和提交，完成一批后集中推送，避免每个小修改都等待 CI |

最后的 `3315eae` 修复了 Windows Python 管道默认 cp1252 无法打印 Unicode 箭头的问题。CI 保留 `PYTHONUTF8=1`、`PYTHONIOENCODING=utf-8`；失败日志读取显式 UTF-8。加密/CIBA成功日志使用 ASCII 箭头。Linux、Windows均已通过。

**交接文档之后的提交可能只是文档更新，不要把本表的绿色 CI 误认为对所有未来改动也已验证。** 本文优先描述接手顺序；具体实现以接手时源码为准。

### 先执行这些动作

1. `git status --short`、`git log -8 --oneline`、`git fetch origin`，确认没有覆盖他人改动或遗漏远端新提交。
2. 先读本文，再读 [`CURRENT_IMPLEMENTATION.md`](CURRENT_IMPLEMENTATION.md) 和 [`PORTING_WORKLOG.md`](PORTING_WORKLOG.md) 的最近记录。
3. 需要查询某项时再看 [`parity/ACCEPTED-DIFF-REVIEW.md`](parity/ACCEPTED-DIFF-REVIEW.md)、[`parity/DIVERGENCES.md`](parity/DIVERGENCES.md)、对应 MoonBit 文件及固定上游源码。
4. 从下文 **A：客户端规则** 开始；若源码已经补了其中某项，验证并记录，不重复实现。

旧 `HANDOFF.md`、旧 `NEXT_AI_HANDOFF.md` 后文、S阶段日志、`CONFORMANCE.md` 及能力表部分 remaining 文字有历史内容，例如“没有实际CIBA投递”“没有HS签名”“没有缓存回调”等可能已失效。**不能据旧文字删除新实现或重复开发。** 69 verified / 53 partial 是能力表状态，既不是完成百分比，也不是53个功能完全没写。

## 2. 时间安排与交付原则

以下是建议的工程顺序，不是新增赛事规则，也不表示用户接受缩减完整移植范围。

- **第一阶段：先完成 A、B 中可完整交付的子项。** 它们直接影响客户端互操作、配置默认值和当前双边差异，先取得有测试的结果。
- **第二阶段：推进 C、D、E。** 优先真实模型缺口、已有CIBA流程缺失的上下文、明确的开关错误。完整异步Adapter、Session标识迁移、FAPI profile是大改，分成可验证的提交，避免几块同时改变而无法定位回归。
- **建议 30 日晚进入冻结候选状态，31 日预留连续半天用于完整回归、远端双平台CI、复现步骤与验收材料。** 若实际剩余时间不足，优先保住可工作的候选版本，单独提交尚未完成的代码并明确状态，不把半成品合并成“完成”。具体截止时点以用户和赛事实际安排为准。
- 剩余时间不足以交付全部范围时，交回“完成项、证据、未完成项、下一入口”。**不得擅自把缺失能力改成 accepted、删除失败断言或宣称100%移植。**
- 不承诺“两天一定做完”；优先级是执行顺序，剩余范围仍需完成。

## 3. 已经完成，必须保留

| 领域 | 当前已有能力 | 主要入口 |
| --- | --- | --- |
| 主流程 | 多客户端、登录/同意、授权码+S256 PKCE、可用ID/Access Token、UserInfo、刷新、撤销、内省、退出 | `flow*.mbt`、`authorization.mbt`、`cmd/server/`、`scripts/client_demo.py` |
| Cookie/交互 | Keygrip兼容`.sig`、密钥轮换、属性与路径、自定义Keygrip、interaction/resume分开、POST→303→恢复、remember/ts/grantId、持久化恢复 | `cookies.mbt`、`interaction*.mbt`、`consent_grant.mbt`、`scripts/cookie_check.py` |
| 签名 | HS256/384/512、RS256/384/512、PS256/384/512、ES256/384/512、Ed25519/EdDSA；客户端断言/JAR及按客户端算法签ID Token/UserInfo/JARM/内省 | `jose_key.mbt`、`client_jose.mbt`、`signing.mbt`、`native_signing.mbt` |
| JWE响应 | 13种key-management、6种enc、共享secret派生、RSA/EC、独立Authlib解密及内层验签 | `encryption_key.mbt`、`scripts/encryption_http_check.py` |
| JWE请求 | 对称JAR/PAR、RSA、ECDH三曲线、算法/功能开关、kid/use/alg/key_ops、原始认证头校验 | `request_encryption.mbt`、`request_object.mbt`、`scripts/request_encryption_check.py` |
| mTLS | 自签注册证书、PKI subject/SAN、证书获取/授权/匹配回调、绑定令牌、显式可信代理示例 | `mtls.mbt`、`scripts/mtls_check.py` |
| CIBA | poll/ping、异步hint/策略/user-code/设备触发/通知、实际审批/ping、失败退避/重启重试/去重、签名请求、注册元数据 | `ciba*.mbt`、`cmd/server/ciba_host.mbt`、`scripts/ciba_check.py` |
| 元数据/注册 | 偏好列表协商、CIMD认证选择、共享client_secret用于JOSE、客户端和轮换管理令牌持久化/原子恢复 | `metadata_choices.mbt`、`registration.mbt`、`client_secret.mbt`、`scripts/metadata_choices_check.py` |
| 账户/资源/fetch | AccountAdapter、上下文claims、资源服务器/额外claims/defaultResource/useGrantedResource回调、异步FetchAdapter | `account.mbt`、`resource_server.mbt`、`fetch_adapter.mbt`、`parity_hooks.mbt` |

注意：有实际成功流程不等于上述整个领域的上游行为都已等价。新CIBA配置只接受固定上游支持的poll/ping；旧Push枚举仅保留旧API/状态兼容。

### 特殊兼容补丁

[`vendor/jwe/README.md`](../vendor/jwe/README.md)说明本地JWE兼容包：来自mooncred 0.9.0，保留Apache-2.0许可证；仅给最小编码EC坐标补零后交原曲线点验证，**原始protected header和tag不改写**。这是为对齐固定上游接受的Authlib P-521请求。原始向量与篡改拒绝测试在 `vendor/jwe/compatibility_wbtest.mbt`。

不要改`.mooncakes`中的忽略文件来交付修复，不要删除这个补丁或丢弃许可证。

## 4. 剩余工作包：实现入口与完成标准

### A. 客户端schema、默认值和端点约束——建议首先做

**已知实际缺口**：`ClientDefaults::default()`仍是认证`none`、空`response_types`；上游默认`client_secret_basic`、`["code"]`。另外，强制签名请求、强制PAR、请求加密元数据、客户端级DPoP/mTLS绑定等字段和交叉校验尚未完整建模。

**本地文件**：`config.mbt`、`config_file.mbt`、`config_part2.mbt`、`registration.mbt`、`metadata_choices.mbt`、`extra_client_metadata.mbt`、`client_secret.mbt`；实际执行入口在 `cmd/server/main_part2.mbt`、`cmd/server/registration.mbt`、`request_object.mbt`、`par.mbt`、`dpop.mbt`、`mtls.mbt`。

**固定上游**：`lib/consts/client_attributes.js`、`lib/helpers/client_schema.js`、`lib/models/client.js`、`lib/actions/authorization/process_request_object.js`、`lib/actions/authorization/pushed_authorization_requests.js`；测试目录 `test/configuration/`、`test/dynamic_registration/`、`test/registration_management/`、`test/request/`、`test/pushed_authorization_requests/`。

**执行顺序**：

1. 将缺省与显式值分开：省略`response_types`与显式`[]`不能继续被混成“允许部署全部类型”。对照上游确定静态客户端、动态注册、CIMD三种来源各自的默认规则。
2. 将默认认证改为上游值。现有公共演示客户端、HTTP夹具和需要公共客户端的测试应**显式**配置`none`；需要hybrid的夹具显式登记对应响应类型。不要加“旧配置自动none”分支掩盖差异，也不要靠给所有测试套旧默认值绕过新行为。
3. 对照schema逐项补`require_signed_request_object`、`require_pushed_authorization_requests`、`request_object_encryption_alg/enc`、`dpop_bound_access_tokens`、`tls_client_certificate_bound_access_tokens`及互斥/依赖规则。字段命名可以类型化，协议元数据名称要一致。
4. 同时接通静态加载、POST注册、PUT更新、回显、存储/快照恢复、端点强制执行、Discovery及错误映射。只新增字段或发现成员不算完成。

**完成标准**：有省略/显式/非法值测试；同一配置在上游和原生端得到同样接受/拒绝；强制PAR客户端不能绕过PAR，强制签名客户端不能发送普通请求；绑定声明得到真实执行；注册更新和重启后规则仍生效；原有登录PKCE与同意流程不退化。

### B. 配置issuer JWKS与外部签名——建议接着做

**现状**：静态**客户端**`jwks.keys`已经支持；缺的是**发行方**私有JWKS配置及完整选键/外部签名等价行为。CLI当前自动生成/持久化多套RSA、EC、Ed密钥，发布14个公钥条目。当前双边仅剩的两项差异是上游示例2个钥匙与原生14个钥匙的数量/类型库存。

**本地文件**：`cmd/server/main.mbt`、`cmd/server/signing.mbt`、`keystore.mbt`、`jose_key.mbt`、`native_signing.mbt`、`signing.mbt`、`encryption_key.mbt`、`request_encryption.mbt`、`jwa.mbt`、`config*.mbt`。

**固定上游**：`lib/helpers/keystore.js`、`lib/helpers/configuration.js`、`lib/helpers/jwt.js`；`test/jwks/`、`test/external_signing/`、`test/encryption/`、`test/signatures/`。

**应补行为**：

- 程序化/配置文件注入发行方私有JWKS，严格校验；公钥端点不泄漏私有字段。
- 按用途、算法、kid、key_ops及曲线选键；签名和解密使用同一份受控库存。配置的key id和实际token/JARM/内省header对应。
- 与固定上游一致的外部签名边界，确保失败向上传播，不换算法或降级为未签名响应。
- 已发行凭据的验证与轮换关系保持连续；配置损坏不能悄悄生成新身份。
- 用相同显式JWKS重新跑双边，说明是否消除了库存差异。不要为变成77/77而删除观测、忽略类型或把Discovery硬编码成相同数组。

**完成标准**：两套不同配置能真实选择不同发行方key；公钥可独立验签；错误use/alg/kid/ops不能签发；重启/轮换有测试；原签名14算法、响应JWE及请求JWE回归仍通过。

X25519、固定上游可选ML-DSA等仍有缺口。先核实依赖的现有能力，再集成和独立互操作；不能只扩算法列表、写占位实现或用Node/Python替代原生服务端计算。它们仍属于完整目标，时间不足时列为明确未完成项。

### C. 模型、异步Adapter与Session生命周期——剩余大项

**本地文件**：`store.mbt`、`entities.mbt`、`flow.mbt`、`flow_part2.mbt`、`flow_part3.mbt`、`session_management.mbt`、`interaction_store.mbt`、`consent_grant.mbt`、`registration.mbt`、`cmd/server/registration.mbt`。

**固定上游**：`example/my_adapter.js`、`lib/adapters/memory_adapter.js`、`lib/models/base_model.js`、`base_token.js`、`session.js`、`initial_access_token.js`、`registration_access_token.js`、`grant.js`、`interaction.js`；`test/adapters/`、`test/sessions/`、`test/session_bound_tokens/`、`test/interaction/`。

**明确现状**：当前Store提供同步get/put/delete/take/list，支持JSON快照；这不是完整异步Adapter。动态客户端/管理令牌和交互已经能恢复，不能重做一遍就称Adapter完成。InitialAccessToken目前仍是`MOON_OIDC_INITIAL_ACCESS_TOKEN`静态bearer。

**建议分片**：

1. 先补真实InitialAccessToken模型、过期和查找，接上注册入口与存储；保留可配置静态token的等价部署形式。不可仅把环境变量改名。
2. 定义model-name分隔的异步Adapter边界并逐种模型接入。核对upsert(id,payload,expiresIn)、find、findByUid、findByUserCode、consume、destroy、revokeByGrantId。签名可以符合MoonBit习惯，但实际端点必须使用它。
3. 持久化正确的TTL、索引和消费状态，验证并发消费/重放与错误传播。上游await consume，返回false本身不等于拒绝；不能把空实现/总成功当作原子消费。
4. 将Session稳定内部uid与可轮换浏览器标识分开，补resetIdentifier/touch、客户端authorizations、transient及退出关联。对照`lib/actions/authorization/resume.js`、`lib/actions/end_session.js`和`lib/models/token_helpers.js`。

**完成标准**：注入会实际挂起的测试Adapter仍能完成登录/换码/刷新；授权码/刷新消费并发场景不重复成功；按grant撤销、按uid/userCode查找、TTL/重启恢复成立；浏览器标识轮换不能无意撤销原应有效的令牌，退出也不能漏撤销原应失效的记录；恢复失败不部分安装状态。

这是高风险跨模块工作。建议独立提交模型层、索引/消费、各协议入口和Session迁移，避免一次性替换全部公共API且没有可运行中间状态。保留现有迁移/快照兼容测试。

### D. CIBA完整结果与上下文——在已有流程上补

**本地文件**：`ciba.mbt`、`ciba_client.mbt`、`ciba_hooks.mbt`、`ciba_request.mbt`、`consent_grant.mbt`、`cmd/server/ciba_host.mbt`。

**固定上游**：`lib/provider.js`中的`backchannelResult`、`lib/actions/authorization/ciba.js`、`lib/models/backchannel_authentication_request.js`、`lib/models/grant.js`、对应`test/ciba/`。

**应补**：

- 请求中的nonce/claims/RAR等完整上下文贯穿保存、审批、轮询、ID Token与Access Token，不能中途丢失。
- 与backchannelResult等价的Grant或Grant ID结果处理：校验account/client，依据真实授权缩小scope/resources/claims，正确拒绝未获openid等情况。
- acr/amr/authTime/sessionUid/expiresWithSession/sid/rar与错误结果的等价映射。
- 完整生命周期事件、payload和触发顺序；已有hook不代表事件齐全。

**完成标准**：两账户/两客户端不能交叉审批；结果不能扩大授权；nonce和认证上下文可独立从ID Token验证；Grant撤销生效；错误/过期/重复结果与上游一致；保留真实ping、原始notification bearer、重启重试、在途去重、Origin/CSRF/浏览器绑定和签名请求测试。

### E. FAPI、所有开关和边界行为——不能用一个布尔值代替

**本地文件**：`features.mbt`、`config*.mbt`、`authorization.mbt`、`client_auth.mbt`、`request_object.mbt`、`dpop.mbt`、`mtls.mbt`、`par.mbt`及宿主对应路径。

**固定上游**：`lib/helpers/defaults.js`的features.fapi、`lib/helpers/configuration.js`的profile规范化、`lib/helpers/oidc_context.js`的isFapi，搜索全部`isFapi(`调用；`test/fapi/`、`test/configuration/`。

- 当前Provider.fapi和features.fapi存在分离，`Features::all_enabled()`及`config/demo.json`里fapi=true却未代表完整profile。修接线时，需为公共演示客户端显式配置合适profile，不要让所有示例突然强制非对称认证而整体失败。
- 支持上游`1.0 Final`/`2.0`及profile选择边界，逐条实现实际约束；不能给现有简化fapi=true贴上“完整FAPI”标签。
- 对requestObjects/encryption/jwtResponseModes/dPoP/mTLS/registration等，核查“配置解析→客户端元数据→Discovery→实际请求→错误/事件”的全链路。关闭功能时不得继续执行该功能或公布无效支持。

**完成标准**：为每个目标profile建立可复现配置、合法成功案例与违规拒绝；默认普通OIDC与demo主流程仍可用；关闭扩展有真实请求测试；错误名称与上游实测一致。OIDF适用计划未实际运行前，不写“已认证”。

### F. fetch、异步账户、事件及实验规范

| 子项 | 本地入口 | 上游/验证方向 |
| --- | --- | --- |
| fetch | `fetch_adapter.mbt`、`cmd/server/registration.mbt`、元数据/JWKS/CIBA网络调用 | `lib/helpers/fetch_request.js`、`fetch_body_check.js`；核查实际连接地址、重定向、超时、读取时体积上限、请求上下文；仅返回后检查body长度不等价于流限额 |
| 账户/claims | `account.mbt`、`claims.mbt`、资源回调与令牌签发调用点 | findAccount/claims的异步边界、请求上下文、已授予/拒绝claims；不能重新放开用户未同意的claims |
| 事件 | `events.mbt`、`entities.mbt`、各协议入口 | 对照固定上游事件定义、emit位置和测试，记录名字、payload、顺序、成功/错误路径；计数器不代替监听器上下文 |
| 实验扩展 | `vci.mbt`、`sd_jwt.mbt`、`mdoc.mbt`、`attestation.mbt`、`client_id_document.mbt`、`metadata_cache.mbt`等 | 对照固定v9.16.1内对应草案与`test/openid4vci/`、`attest_bindings/`、`client_id_metadata_document/`、`rich_authorization_requests/`，不追随最新上游改变比较目标 |

缓存策略回调、共享challenge secret、attester resolver、RAR validator已有实现基础，先读代码再判断缺口。缺少某条协议边界或完整算法支持仍须补，但“JSON不能表达函数”“交给宿主”不能作为排除等价API的理由。

## 5. 环境、构建与测试命令

### 环境

- 本机仓库路径：`E:\AAAAAAAAAAAAAAAAAAAAAA\2026.12\12月黑客松\xiaobai\moon-oidc`，PowerShell；其他机器使用自己的clone路径。
- MoonBit以`.github/workflows/ci.yml`为准：`1.0.0-rc1+3c0520448`；Node参考/互操作用`24.15.0`；CI Python 3.12。不要在临近验收时无理由升级依赖或上游。
- `_build/`、`.mooncakes/`、`.reference/`、`data/`为忽略目录。新clone没有本机venv、参考源码、密钥或历史原始报告，需自行建立；测试脚本会创建隔离的临时服务数据。
- 依赖模块以`moon.mod`为准，先`moon update`。缺失上游参考时，clone到`.reference/node-oidc-provider`、checkout本表固定SHA，再在其中`npm ci`；绝不能用参考Node进程代替交付的MoonBit服务。

Windows缺失第三方客户端环境时：

```powershell
python -m venv _build/interop-venv
.\_build\interop-venv\Scripts\python.exe -m pip install authlib requests cryptography
$env:PYTHONUTF8 = '1'
$env:PYTHONIOENCODING = 'utf-8'
```

Linux/macOS对应解释器为`_build/interop-venv/bin/python`。已有venv可直接复用，不必重建。

### 分片验证

```powershell
moon fmt
moon check --target native --deny-warn
moon test --target native --target-dir _build/client-schema-tests client_auth_wbtest.mbt config_file_wbtest.mbt s5_wbtest.mbt metadata_choices_wbtest.mbt
```

按改动增加实际新测试文件；不要机械只运行上面的旧文件。`moon test`直接传**文件路径**；`-f`是**测试名称**过滤，不是文件过滤，错误使用会出现0测试却以为通过。

Windows本机原生编译需要完整MSVC环境；若工具沙箱报D8050，是环境写入权限问题，按执行环境正常申请构建权限，不改协议代码来处理。**同一target-dir里的exe运行期间不能重新链接**，否则LNK1104。不同分片用不同target-dir。

### 最终验证：逐条执行，任一失败先修复

```powershell
moon fmt --check
moon check --target native --deny-warn
moon test --target native --deny-warn
moon build --target native --deny-warn
moon run tools/parity_report.mbtx --check

node scripts/jose_check.mjs
python scripts/client_demo.py --report _build/acceptance/mvp-example.json
python scripts/restart_check.py
python scripts/cookie_check.py
python scripts/signing_http_check.py
.\_build\interop-venv\Scripts\python.exe scripts/encryption_http_check.py
python scripts/mtls_check.py
python scripts/ciba_check.py
.\_build\interop-venv\Scripts\python.exe scripts/metadata_choices_check.py
.\_build\interop-venv\Scripts\python.exe scripts/request_encryption_check.py
python scripts/rp_flow_check.py
.\_build\interop-venv\Scripts\python.exe scripts/interop_authlib.py
python scripts/bilateral_check.py
```

最后的双边比较目前因2项库存差异返回非零；读报告逐项分析，不能把非零当作驱动坏了而删掉检查。新配置支持补齐后，用相同显式配置重跑并记录新的真实结果。

`moon run tools/parity_report.mbtx`会从`capabilities.json`和`capabilities-details.json`重新生成报告；修改清单后需要生成，再`--check`。状态只在有相应证据时改变。部分remaining文字可能滞后，修订要引用源码和测试。

## 6. 接手时已有的验证证据

- 545/545 Native通过，fmt/check/build及能力报告同步检查通过。
- 14算法双向Node↔MoonBit签名及断言/JAR验证；44个真实HTTP签名由cryptography独立验证。
- 78种JWE响应组合/156个响应由Authlib解密；126种加密请求组合及加密PAR完成真实授权交换与UserInfo。
- 主流程28项、重启4项、Cookie6项、RP演示4项、Authlib6项；mTLS、CIBA、注册更新/重启/共享secret均通过。
- 中立driver自测8项；双边75/77，两项差异保留在报告中。
- 已提交摘要：[`parity/latest-verification.json`](parity/latest-verification.json)、[`parity/latest-bilateral-summary.json`](parity/latest-bilateral-summary.json)。本机历史原始日志在`_build/final-native.log`、`_build/final-http/`、`_build/final-bilateral/`；不随clone交付。

以上证明的是基线和这些测试范围，不是你后续改动的测试结果，不是完整上游测试集/OIDF认证。

## 7. 验收前应交回的材料

以下是建议的项目交付清单，具体赛事提交格式仍以用户要求为准。

1. **可复现版本**：提交SHA、启动命令、依赖/工具版本，说明普通演示与FAPI等配置的选择，不让评审靠猜环境启动。
2. **真实案例**：客户端输入、登录同意、授权码+S256 PKCE交换、独立验证ID Token、Access Token调用UserInfo；另演示刷新/撤销/重启恢复中的代表性路径。以脚本生成结果，不手写虚构token或截图。
3. **最终证据**：同一候选提交的测试结果、双平台CI链接、双边报告和差异说明。不要复用旧545数字假装覆盖新增代码。
4. **变更清单**：工作包/子项、改了哪些入口、对应测试、结果、未完部分。推荐用表格：`任务 | 实际实现 | 测试命令/证据 | 状态 | 下一入口`。
5. **文档同步**：本交接入口、README、当前实现、能力明细、工作日志及示例配置；避免“支持某功能”却只有静态发现字段或空回调。
6. **边界与许可证**：保留固定上游MIT、vendored JWE Apache-2.0来源说明；测试密钥与服务私钥区分，公钥发布不包含私钥。不给尚未执行的认证/生产能力背书。

## 8. 提交与防回归约定

- 每个子项单独本地提交，标题反映真实行为。用户已表达要做后续移植；常规可逆改动和测试不必反复询问是否继续。
- 尽量先局部测试，候选版本稳定后完整跑一次，再集中推送。推送前fetch检查分叉，正常合并他人改动，不force push、不抹去绿色基线。
- 不通过删除负向测试、改成总是成功、返回假凭据、硬编码输出或隐藏driver差异“修复CI”。旧预期确实错误时，要引用固定上游源码或实测解释修改。
- 不把大量模型/会话/默认值改动堆成一个未经验证的大提交；每片都保留可运行路径。
- 31日只完成部分时，明确指出哪些仍是partial、哪些只增加了API而未接端点。无需再问“要不要继续”，直接交回准确可审查的结果与下一步。
- 交接是连续开发，不是证明100%完成的文字任务；优先提交真实实现和证据。

## 9. 可以直接发给接手模型的指令

> 接手 https://github.com/xiaobai718-ab/moon-oidc ，先读取 `docs/DEADLINE_HANDOFF_2026-12-31.md`。12月31日验收；绿色基线 `3315eae`，CI https://github.com/xiaobai718-ab/moon-oidc/actions/runs/52552100841 。目标仍是固定node-oidc-provider v9.16.1 / `6b5d64a4028a641e0f372bea4338394dc506cddc`的完整功能与行为移植。检查最新Git状态后直接继续：优先客户端schema/默认值/端点约束、issuer JWKS，再按文档推进模型/Adapter/Session、CIBA上下文、FAPI及其他缺口。不要重做已有JOSE/JWE、mTLS、实际CIBA和持久化。保留31日完整回归、双平台CI与验收材料的时间；分片本地提交，验证后集中推送。无法完成的子项如实保持partial，不删除断言、不硬编码77/77、不宣称完整移植或OIDF认证。交回实现、测试、提交SHA、CI与准确未完清单。
