# MoonOIDC 下一轮开发交接：先修小范围兼容问题

> **本文件后文基于54d7480，已被后续实现取代。接手先读[CURRENT_IMPLEMENTATION.md](CURRENT_IMPLEMENTATION.md)和[PORTING_WORKLOG.md](PORTING_WORKLOG.md)，再核对当前Git日志。** Cookie/交互、通用JOSE、mTLS、实际CIBA、RP元数据与注册恢复已有大量后续实现，不要按下方旧493测试基线重复开发。目标仍为完整功能与行为移植，剩余范围以新入口为准。

## 目标与范围

仓库：<https://github.com/xiaobai718-ab/moon-oidc>。最终目标是 **node-oidc-provider v9.16.1 的完整功能与行为移植**，上游固定提交 `6b5d64a4028a641e0f372bea4338394dc506cddc`。本轮先处理下列小范围任务，完成后用户会交回原协作 AI 核查。

本次变更基于 `54d7480`；接手以包含本文的最新提交为准，先检查 git status 和日志，保留其他人的改动。本地分片开发、测试和提交，本轮完成后集中推送一次，不要每个小改动都推送等待 CI。

阅读顺序：本文 → `parity/ACCEPTED-DIFF-REVIEW.md` → `parity/DIVERGENCES.md` → 对应源码和测试。`HANDOFF.md` 后文的 M/S 阶段、旧测试数和旧范围仅为历史，不能覆盖当前目标。

## 已完成且必须保留

- 扩展默认开关向固定上游对齐，Access Token 默认 opaque。`Features::all_enabled()` 是测试/示例的显式扩展配置，不代表完整兼容 profile。演示 JWT 格式显式配置。
- `extra_param_validators~` 接收完整授权请求、可选参数值和客户端，返回 OAuthError；参数不存在时也执行校验。
- `attestation_key_resolver~` 独立解析 attester 公钥，`attestation_validator~` 对已验签的 attestation/PoP 执行策略。
- `challenge_secret~` 支持共享 32 字节 secret；JSON `challengeSecret` 用 base64url；错误响应补 challenge 头。
- `metadata_cache.mbt` 实现 max-age/Expires、默认 30..86400 秒夹取、上游两代 LRU、allow_fetch/allow_client；缓存命中仍执行 allow_client。元数据客户端不再永久写入动态注册存储，宿主合并同批成功/失败取回。
- `accepted_diff_wbtest.mbt` 新增 8 条回归测试。旧扩展测试显式开启功能/JWT，保留原协议断言。
- 原 12 条 accepted 已复核：仅具体密钥（D-042）和 RAR 部署数据（D-043）保留；其余已修或恢复 open/in-progress。用户未接受缩小完整移植范围。

## 最近实际验证基线

| 检查 | 结果 |
| --- | --- |
| fmt / Native check / Native build | 通过 |
| Native 全量单元测试 | 493/493 |
| client_demo / restart_check / rp_flow_check / Authlib | 分别 28 / 4 / 4 / 6 项通过 |
| 真实上游双边比对 | 67/74 可比较观测一致 |
| 能力清单 | 92 verified、30 partial，不是完成百分比 |

已提交摘要：`parity/local-bilateral-summary.json`。本机原始报告在 `_build/accepted-bilateral/`，clone 不包含这些文件，须复跑。驱动各报告 75 个内存观测，undefined 经 JSON 序列化省略后只比较了 74 项；需修证据记录规则。

本机用过 MoonBit `0.1.20261126`；CI 固定版本以 `.github/workflows/ci.yml` 为准（本轮为 `1.0.0-rc1+3c0520448`）。若 MSVC 报 D8050 启动错误，记录环境问题并在正常编译环境复验，不能修改功能绕过。上一轮本地通过不等于下一提交的双平台 CI 已通过。

## 按顺序完成

### 1. D-048：授权 POST 错误页面

同一非表单 POST `/auth`，上游与 MoonOIDC 都返回 400，但上游为 HTML，MoonOIDC 在客户端未可信时返回 JSON invalid_request。

入口：`cmd/server/handlers_extra.mbt` 的 `handle_authorization_branch`、`cmd/server/main_part2.mbt` 的 `post_form_parameters`、`cmd/server/main.mbt` 的异常分派。已有 `send_authorization_error_page`，优先复用。对照固定上游授权错误处理及 enableHttpPostMethods 路径，不改变 token/UserInfo 的 JSON 错误协议。

验收：真实 HTTP 非表单 POST 的状态、HTML Content-Type 与上游一致，不向未验证 redirect 发送错误；合法表单 POST、空体、query 不合并等已有测试仍通过；双边 `authorization.http_post_content_type` 一致。不要只改驱动消除差异。

### 2. 差分证据序列化与归一化

入口：`tests/differential/upstream/drive.mjs` 的 put、写出和 compare。

- undefined 用显式 absent 表示或结构化状态，保证写出前后计数一致；缺失观测须报告，不能两边漏掉就忽略。
- 对象键顺序不能造成假差异。
- 随机 kid 可不同，但先验证 ID Token kid 指向本端 JWKS 中算法/用途匹配的公钥，再归一化随机值。不能直接删除 kid 和关联校验。
- JWKS 数量/类型保留可见；只有同配置证实为部署库存的差异才能标注，不能掩盖缺少算法。
- 添加可运行的合成报告检查，覆盖 absent、缺失、键顺序、kid 关联失败，再跑真实两端。

### 3. 对齐双边配置，收窄 D-044 的配置噪声

入口：`tests/differential/upstream/server.mjs`、`moonoidc.json`。两边显式配置相同逻辑 feature、客户端 grant/response_types、资源、RAR 类型。确认 request_object_encryption 等宿主配置实际开启；缺少加密实现不能称为部署差异。

通用夹具保持关闭上游没有的内建 token exchange 和默认关闭的 VCI，扩展另测。不要仅修改 Discovery 来公布不能执行的算法。完整算法仍缺失就保留 D-044 open，列出具体成员及实现缺口。

### 4. D-047：CIBA 客户端资格（比前三项稍复杂）

未登记 CIBA grant 的 public 客户端 diff-web：上游 backchannel 返回 400 invalid_request，轮询返回 400 unauthorized_client；MoonOIDC 却创建请求、返回 authorization_pending。这是实现缺口，不能归为部署差异。

对照固定上游客户端 schema、backchannel、共享 grant 校验和 token 分派。MoonBit 入口：`ciba.mbt`、`registration.mbt`、`config.mbt`、`config_part2.mbt`、`cmd/server/handlers_extra.mbt`、`cmd/server/main.mbt`。不要仅根据错误码打补丁。

先补未登记/不适用认证方式的拒绝路径，再添加满足上游元数据和非对称认证要求、真正登记 CIBA grant 的测试客户端验证成功路径。保留合法请求、approval、poll、过期和重放测试，不能一律改成拒绝。若需较大客户端模型改动，拆成单独本地提交并说明影响。

### 5. 同步文档、状态和证据

更新 DIVERGENCES、capabilities-details 的对应证据/remaining，重跑 parity_report。修复一个场景不能把整项复杂能力标记完整 verified。历史报告不能当作新提交结果；解释观测总数变化。核对 Features::all_enabled 中仍未完整接入的开关，继续公开缺口。

## 本轮不展开的较大任务

完整 JOSE 算法矩阵、self_signed_tls_client_auth、签名 Cookie/轮换、可变模型及 Adapter 生命周期、资源服务器格式/TTL/密钥回调、CIBA 通知闭环、InteractionResult 的 remember/ts/grantId/合并语义、完整 FAPI/实验 profile 和 OIDF 一致性套件。

这些是后续移植工作，不是用户接受的范围排除。见 ACCEPTED-DIFF-REVIEW 的 D-024 清单及 D-025/D-044。发现影响本轮正确性的关联问题应记录并做必要修复，不能隐藏。

## 验证与复现

```sh
moon fmt --check
moon check --target native --deny-warn
moon test --target native --deny-warn
moon build --target native --deny-warn
moon run tools/parity_report.mbtx --check
python scripts/client_demo.py --report _build/next-ai/mvp.json
python scripts/restart_check.py
python scripts/rp_flow_check.py
python scripts/interop_authlib.py
```

缺 Authlib 时在 `_build/` 建 venv，安装 CI 使用的 authlib、requests、cryptography。本机已有 `_build/interop-venv/Scripts/python.exe`。不提交环境、私钥、data 或可重用凭据。

测试上游：克隆到 `.reference/node-oidc-provider`，checkout 固定提交，npm ci。两个独立终端启动：

```powershell
# 终端 1：默认 43202
node tests/differential/upstream/server.mjs
```

```powershell
# 终端 2：使用新的临时数据目录
$env:MOON_OIDC_PORT = '43181'
$env:MOON_OIDC_ISSUER = 'http://127.0.0.1:43181'
$env:MOON_OIDC_CONFIG = 'tests/differential/upstream/moonoidc.json'
$env:MOON_OIDC_DATA = '_build/next-ai/data'
./_build/native/debug/build/cmd/server/server.exe
```

第三终端先创建 `_build/next-ai`，执行：

```sh
node tests/differential/upstream/drive.mjs --base http://127.0.0.1:43202 --out _build/next-ai/upstream.json
node tests/differential/upstream/drive.mjs --base http://127.0.0.1:43181 --out _build/next-ai/moonoidc.json
node tests/differential/upstream/drive.mjs --compare _build/next-ai/upstream.json _build/next-ai/moonoidc.json --out _build/next-ai/compare.json
```

端口占用时换空闲端口，同步 issuer/base。存在差异时 compare 非零退出是预期行为，保留差异和原因，不把非零改成成功。结束关闭自己启动的进程。

## 交回核查的材料

1. 提交 SHA、工作区状态；按 D 编号列实际修复文件和行为。
2. 实际命令、测试数及结果、双边原始报告及每项剩余差异；环境未跑/失败不能写成通过。
3. 夹具和上游提交；新旧观测计数变化原因。
4. 剩余移植缺口和文档更新，不给无依据的整体完成百分比。
5. 集中推送后的 CI 链接及状态；本地通过不能冒充 CI 通过。

用户会将结果交回原协作 AI 核查；目标是修复可复现行为并提供证据，不能只把状态表刷绿。
