# MoonOIDC

[![CI](https://github.com/xiaobai718-ab/moon-oidc/actions/workflows/ci.yml/badge.svg)](https://github.com/xiaobai718-ab/moon-oidc/actions/workflows/ci.yml)

使用 MoonBit 实现的 Native OAuth 2.0 / OpenID Connect 授权服务器。参考 [node-oidc-provider 9.16.1](https://github.com/panva/node-oidc-provider/tree/v9.16.1)，提供真实可运行的登录、授权码 + PKCE、身份和访问凭据签发、刷新、UserInfo 与会话管理。

本期交付以核心流程完整、可测试、可复现为目标。完整上游功能与行为对齐仍在推进；不声明完整移植或 OIDF 认证。已实现范围、待对齐项目与历史差分分别见 [当前实现](docs/CURRENT_IMPLEMENTATION.md)、[后续计划](docs/ROADMAP.md)、[逐项功能状态](docs/FEATURE_STATUS.md) 和 [历史协议测试映射](docs/CONFORMANCE.md)。

## 安装

需要 **moonc >= 1.0.0-rc3** 和 Native C 工具链。CI 固定 `1.0.0-rc3+59b6157b9`，在 Ubuntu、Windows 上检查、构建和测试。本轮已验证 Windows Native 和 Ubuntu Native，其他平台尚未验证。客户端示例需要 Python 3.10+；完整互操作验证还需要 Node.js 和 [Python 依赖](scripts/requirements-interop.txt)。

```sh
git clone https://github.com/xiaobai718-ab/moon-oidc.git
cd moon-oidc
moon update
moon build --target native --deny-warn
```

作为库使用：

```sh
moon add xiaobai718-ab/moon-oidc@0.4.1
```

公开导入路径为 `xiaobai718-ab/moon-oidc`，目标为 Native。**[0.4.1 已发布](https://mooncakes.io/docs/xiaobai718-ab/moon-oidc)**，已从注册表独立安装、检查和运行；实际结果见 [验收记录](docs/RELEASE_VERIFICATION.md)。

## 运行与示例

```sh
moon run cmd/server --target native
```

默认地址 `http://127.0.0.1:3000`，配置在 [config/demo.json](config/demo.json)。本地示例账号为 `alice` / `demo-password` 和 `bob` / `bob-password`。配置化账号、客户端、密码记录和环境变量说明见 [使用指南](docs/USAGE.md)。

一条命令执行实际客户端登录授权，获得凭据并独立验签：

```sh
python scripts/client_demo.py --report _build/acceptance/mvp-example.json
```

脚本自动启动并关闭临时服务，运行登录、同意、PKCE 换码、ID Token 验证、UserInfo、刷新、重放拒绝及多客户端隔离检查。成功输出 `PASS: authorization code + PKCE login, multi-user and multi-client profiles` 和验证后的身份；JSON 报告包含真实客户端输入与响应，测试凭据不能复用到其他实例。

直接使用公开 MoonBit API 的最小示例：

```sh
moon run examples/basic --target native
```

该示例加载配置并列出发行方、客户端和账号数量；服务端实现位于 `cmd/server`，第三方客户端仅用于独立验证。

## 功能与边界

| 范围 | 内容 |
| --- | --- |
| 核心授权 | 登录与同意、Authorization Code + PKCE S256、Discovery/JWKS、ID Token、Access Token、UserInfo |
| 账户与客户端 | 多账户/多客户端、公共与机密客户端、密码记录；核心代码流和 UserInfo 可接同步/异步账户，隐式/混合流的异步 claims 待补 |
| 生命周期 | 刷新、撤销、内省、会话复用、RP 退出；核心凭据和会话的文件恢复。Device/PAR 待授权状态不在 CLI 快照中；AsyncAdapter 需由库使用者接入 |
| 部分移植的扩展 | PAR/JAR、动态注册、Device、CIBA poll/ping、DPoP、mTLS、JOSE/JWE、JARM 已有实现和针对性测试；各自限制及证据见 [功能状态表](docs/FEATURE_STATUS.md)，不声明完整等价 |
| 继续对齐 | 全客户端 schema、全模型/事件语义、授权端点异步 claims、FAPI 一致性及实验草案等，见 [ROADMAP](docs/ROADMAP.md) |

扩展按功能开关和部署配置启用，代表性测试不表示整份规范完全兼容。默认 Access Token 为 opaque；演示 JWT 是显式配置。`tokenExchange` 是 MoonOIDC 的可选扩展。当前提供本地 loopback HTTP 演示，mTLS 需可信 TLS 终止代理；未内置 HTTPS 服务器，未完成生产安全审计或多实例部署验证。默认退出结束浏览器会话，已签发凭据按撤销端点或部署策略处理。

## 检查与测试

```sh
moon fmt --check
moon check --target native --deny-warn
moon test --target native --deny-warn
moon build --target native --deny-warn
```

完整验收使用与 CI 相同的入口：

```sh
python -m pip install -r scripts/requirements-interop.txt
python scripts/acceptance_check.py
```

建议使用隔离 Python 环境，详见 [USAGE](docs/USAGE.md)。自动示例服务使用隔离数据目录，不复用手动运行的 `data/`；`rp_flow_check.py` 需要本机 8080/8081 端口空闲。`--group core` 执行上述检查及核心 HTTP 示例，`--group interop` 执行全部外部互操作脚本。实际命令、工具链、提交、工作树状态、日志和结果写入 `_build/acceptance/`；失败即停止。CI 保留同类报告和日志作为 artifact。

独立脚本分别验证重启、Cookie、两个真实回调应用、Authlib、签名、响应/请求加密、mTLS、CIBA 和注册恢复。上游双边对照另见 `tests/differential/`；它不是完整上游套件或认证。

## 结构与许可证

[代码结构](docs/ARCHITECTURE.md) · [验收核对](docs/ACCEPTANCE.md) · [维护交接](docs/HANDOFF.md) · [开发记录](docs/PORTING_WORKLOG.md)

根包包含协议引擎及同包白盒测试；`cmd/server` 是 HTTP 宿主，`cmd/admin` 是配置与账户工具，`examples` 提供库示例，`scripts` 提供外部客户端和验收入口。

项目采用 [MIT](LICENSE)。固定上游的 MIT 原文、vendored JWE 的 Apache-2.0 及依赖来源见 [THIRD_PARTY_NOTICES](THIRD_PARTY_NOTICES.md)。服务端核心由 MoonBit 实现；Python、Node 用于测试与参考比对。
