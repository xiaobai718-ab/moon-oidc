# 当前实现与剩余移植工作

目标不变：**node-oidc-provider v9.16.1，提交 `6b5d64a4028a641e0f372bea4338394dc506cddc`，完整功能与可观察行为移植。** 初审/MVP通过不等于完整移植，不把缺少的算法、配置、模型、回调或事件重新归为默认接受差异。

本文是接手入口；[PORTING_WORKLOG.md](PORTING_WORKLOG.md)保留分片经过和实际测试记录。旧HANDOFF、S阶段计划、旧双边报告和旧测试数量仅作历史背景。推送状态以`git log`、远端分支和对应提交CI为准。

**31日验收接手优先读[独立交接书](DEADLINE_HANDOFF_2026-12-31.md)**：包含全部剩余工作包、源码入口、建议顺序、逐项完成标准、环境与最终验证命令。`3315eae`的[双平台CI已通过](https://github.com/xiaobai718-ab/moon-oidc/actions/runs/52552100841)，该提交修复Windows日志编码，不改变协议实现。

历史完整验证（代码`0dd1429`）：fmt/check/build通过，Native **545/545**通过；全部11个签名/HTTP/第三方客户端验证脚本通过，另有126组合请求加密矩阵通过。真实双边为**75/77**观测一致，两项为JWKS密钥数量和类型库存。见[验证摘要](parity/latest-verification.json)及[双边差异摘要](parity/latest-bilateral-summary.json)。这些是已执行测试的范围，不代表完整上游或OIDF认证。**本轮工作包C/D/E/F本地分片**（未推送）已通过fmt/check/build/能力报告检查及Native **587/587**，并重跑client_demo 28/28、CIBA真实HTTP、metadata_choices 5项、restart 4项、cookie 6项通过；详见[PORTING_WORKLOG.md](PORTING_WORKLOG.md)尾部。全部14个HTTP/互操作脚本均已复跑通过；双边75/77观测一致，保留2项JWKS库存差异（未删除观测）。远端双平台CI待推送后验证。

## 本批补齐的实现

| 领域 | 实际接线 | 验证入口 |
| --- | --- | --- |
| Cookie/交互 | Keygrip兼容`.sig`、轮换/属性/路径、interaction与resume分开、POST→303→恢复、嵌套结果、remember/ts/grantId、交互与ConsentGrant持久化及生命周期 | `cookie_check.py`、`interaction_result_wbtest.mbt` |
| 账户和资源 | AccountAdapter、上下文claims、资源服务器配置/额外令牌claims/defaultResource/useGrantedResource回调、资源audience和TTL | 相关`*_wbtest.mbt` |
| JOSE签名 | 14种HS/RS/PS/ES/Ed签名/验签，客户端公钥/断言/JAR，按客户端算法签ID Token/UserInfo/JARM/内省，JARM失败不降级 | `jose_check.mjs`、`signing_http_check.py` |
| JOSE响应加密 | 13种key-management×6种enc，客户端对称派生、RSA与三条NIST曲线、独立Authlib解密和内层验签 | `encryption_http_check.py`：78组合、156响应 |
| JOSE请求解密 | 同13种算法/6种enc，按客户端解对称JAR/PAR、三曲线、算法与功能开关限制、kid/use/alg/key_ops选择 | `request_encryption_check.py`：126组合及对称PAR，全流程PKCE/ID Token/UserInfo |
| mTLS | 证书获取/授权/subject匹配回调；自签注册证书匹配、PKI subject/SAN、证书绑定凭据、显式可信代理示例 | `mtls_check.py`、`mtls_wbtest.mbt` |
| CIBA | 异步hint/校验/user-code/触发/通知边界、真实审批和ping、outbox退避重试/重启恢复/在途去重、标准客户端元数据、独立签名请求对象 | `ciba_check.py`、`ciba_*wbtest.mbt` |
| RP元数据 | 偏好列表协商、静态配置/注册/更新/CIMD接线，CIMD优先private_key_jwt，协商列表不回显 | `metadata_choices_check.py` |
| 注册与密钥 | 动态客户端和轮换后的管理令牌原子恢复，成功响应前持久化；共享client_secret可用于JOSE与注册认证方法；标准静态jwks.keys/client_secret | `metadata_choices_check.py`、`client_secret_wbtest.mbt` |

CIBA新配置仅接受固定上游支持的poll/ping；push枚举仅为旧API/状态兼容保留，不代表上游功能。CLI设备审批是devInteractions示例，生产部署通过回调接入自己的认证设备和账户系统。

P-521跨库坐标编码兼容采用[本地JWE兼容包](../vendor/jwe/README.md)：源自mooncred 0.9.0，保留Apache-2.0许可证，仅补坐标表示长度；仍检查曲线点、原始认证头及tag。不要改`.mooncakes`忽略目录作为交付代码。

## 必须继续完成的范围

1. **标准客户端schema与默认值（工作包A已落地，仍可继续对齐细节）**：已改为上游默认`client_secret_basic`/`["code"]`，区分省略与显式`[]`的`response_types`，实现`require_signed_request_object`/`require_pushed_authorization_requests`/`request_object_encryption_alg,enc`/`dpop_bound_access_tokens`/`tls_client_certificate_bound_access_tokens`及其feature开关、clientDefaults、交叉校验、注册/更新/回显/恢复、授权/PAR/token端点强制执行和Discovery；演示/测试已显式配置。仍待逐项核对剩余客户端schema细节（如`use_mtls_endpoint_aliases`、全部redirect URI/application_type分支），不表示为完整schema替代。
2. **部署JWKS和JOSE剩余能力（工作包B基础已落地）**：配置/程序化注入私有JWKS（RSA/EC/OKP严格校验、公钥剥离、按alg/kid/use/曲线选键、签名与请求解密共享库存）、外部签名回调边界及失败传播、发行方密钥能力并入有效算法列表和Discovery已实现；X25519、可选ML-DSA等算法支持、完整异步/外部密钥生命周期、相同显式JWKS下的双边库存对比仍待完成；CLI在配置JWKS时仍保留原持久密钥文件fallback，需继续整合。
3. **FAPI与全部功能开关（工作包E核心已落地）**：支持 `fapi.profile` 的 `1.0 Final`/`2.0` 校验与配置解析，统一 Provider/fapiProfile；2.0禁止公共客户端与省略redirect_uri、客户端断言audience必须为issuer；1.0 Final要求nonce/state、PAR需PKCE、拒绝非JWT响应模式、请求对象nbf/exp≤3600；`Features::all_enabled()`和demo显式关闭fapi，演示OIDC不被迫成为受限部署；新增`fapi_profile_wbtest.mbt` 4项。仍待OIDF计划与更多profile细节，不宣传已认证。
4. **模型、Adapter、会话（工作包C核心分片已落地）**：新增真实`InitialAccessToken`模型与policies校验、查找/过期/撤销、snapshot恢复、注册入口静态/Adapter-backed门禁与策略执行/事件，保留`MOON_OIDC_INITIAL_ACCESS_TOKEN`等价部署；Session拆分稳定`uid`与可轮换浏览器标识，支持`reset_session_identifier`/`touch_session`、客户端`authorizations`（sid/grantId）、transient与退出关联、uid/alias索引恢复与单客户端退出轮换；新增按model-name分隔的异步Adapter契约、内存TTL/索引/原子consume/revokeByGrantId/snapshot及会挂起的测试Adapter，Session/AuthorizationCode/RefreshToken/AccessToken已由宿主授权/登录/换码/刷新路径调用。后续补齐：Device/CIBA/Interaction/PAR/InitialAccessToken/Client/RegistrationAccessToken/Grant的异步Adapter桥接及宿主异步路径、镜像payload带grantId的按grant撤销、Device userCode与Session uid/alias索引、CIBA/Device/PAR同步单次消费与关闭/单客户端退出轮换；ClientCredentials/PreAuthorizedCode/ReplayDetection尚以专用payload写入/事件为主，宿主CLI配置注入Adapter仍仅Provider API。
5. **CIBA完整结果与上下文（工作包D核心已落地）**：nonce/claims/RAR贯穿保存、审批、轮询、ID Token与Access Token；审批可按真实授权缩小scope/resources，拒绝扩大（显式rar结果选项保留上游`backchannelResult`语义）；拒绝未获openid；acr/amr/authTime/sessionUid/sid映射及3项上下文回归。仍待Grant对象式结果、全部事件参数/顺序与所有错误路径。
6. **宿主边界（本轮核心分片已落地）**：原生注册/元数据/fetch回退路径用`get_stream`读取时执行字节限额；拒绝localhost及IPv4/IPv6特殊用途地址字面量，回退路径在连接前解析主机并拒绝解析到特殊用途地址（FetchAdapter自管传输时仍只做字面量检查）；新增AsyncAccountAdapter及AccountStore异步认证/账户/claims上下文，宿主登录、交互登录、设备审批、UserInfo及授权码/刷新/Device/CIBA ID Token通过异步预取接入；补充device_authorization/PAR/grant.success/end_session/注册生命周期事件。仍待：隐式/混合授权端点直接签发ID Token的异步claims路径、FetchAdapter实际socket地址回调、剩余实验功能边界与全部事件对照。
7. **实验功能与一致性**：逐项固定OID4VCI/attestation/RAR等草案版本、完成回调/模型及错误场景；在相同显式配置下完整双边验证，运行适用OIDF计划。尚未做OIDF认证，不能宣传已认证或完整兼容。

## 本地验证与推送

先`moon fmt --check`、`moon check --target native --deny-warn`、完整Native test/build，再跑HTTP脚本。Authlib脚本在本机用`_build/interop-venv/Scripts/python.exe`，CI使用其隔离Python依赖。原生crypto较慢，完整测试需数分钟。

可以并行独立测试，但**不要重新链接正在运行的exe所在target-dir**，Windows会LNK1104。分片测试用独立`--target-dir`。`moon test`直接传文件路径；`-f`匹配测试名称，不能拿文件名充数。

`python scripts/bilateral_check.py`会启动固定上游和原生服务，执行同一个中立driver，报告保存到`_build/final-bilateral/`。差异必须逐项说明/修复，不能为了提高一致数量屏蔽真实差异。

保持本地分片提交，整批验证后集中推送一次。远端可能有其他智能体改动，推送前fetch并检查分叉；不要force push。最终报告只使用实际收取到的测试结果；历史539/539不能替代后续工作树的验证。

## 31日复核修复：Adapter权威与CIBA纯异步账户

- 配置`AdapterFactory`后，Adapter记录是Session、AuthorizationCode、AccessToken、RefreshToken、PushedAuthorizationRequest、DeviceCode、BackchannelAuthenticationRequest、Grant、Client和InitialAccessToken的权威来源：外部删除/已消费的记录会使对应桥接拒绝并清理本地副本，不再回退本地store或把删除的记录重新upsert；跨引擎共享Adapter时从payload恢复本地状态（授权码直接由`grant_restore`重建`CodeTicket`）。Device/CIBA在双方仍pending时保留本地轮询节流，远端已有审批结果时采用Adapter记录。
- CIBA的hint解析与账户加载改用`AccountStore::account_async`，纯`AsyncAccountAdapter`账户可直接完成backchannel authentication，后端错误映射为`server_error`；宿主CIBA hint与设备审批登录也使用异步账户/认证，push审批前预取异步claim。
- 新增`adapter_authority_wbtest.mbt` 9项回归覆盖上述行为；同时修复EC客户端JWK坐标前导零被省略时的定长补齐（`normalized_public_jwk`），避免配置校验因随机密钥偶发失败。完整Native **597/597**通过，`ciba_check.py`、`client_demo.py`、`cookie_check.py`、`restart_check.py`、`rp_flow_check.py`、`metadata_choices_check.py`均实际通过。
