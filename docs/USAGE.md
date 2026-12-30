# 安装、配置与使用

## 环境

- MoonBit：`moonc >= 1.0.0-rc3`，CI 固定 `1.0.0-rc3+59b6157b9`。用 `moon version --all` 核对。
- Native：Windows 使用 MoonBit 支持的 MSVC 工具链；Linux 按 CI 安装 `libssl-dev`、`pkg-config` 及 C 编译器。
- 外部客户端：Python 3.10+；完整互操作检查另需 Node.js，CI 使用 24.15.0。

```sh
git clone https://github.com/xiaobai718-ab/moon-oidc.git
cd moon-oidc
moon update
moon build --target native --deny-warn
```

## 运行授权服务器

```sh
moon run cmd/server --target native
```

默认监听 `http://127.0.0.1:3000`，读取 [config/demo.json](../config/demo.json)。发行方地址不从请求 Host 推导。该文件显式开启演示所需扩展；库默认配置不代表所有扩展均启用。

| 环境变量 | 用途 |
| --- | --- |
| `MOON_OIDC_PORT` | 监听端口 |
| `MOON_OIDC_CONFIG` | 配置文件路径 |
| `MOON_OIDC_ISSUER` | 显式覆盖配置里的 issuer |

PowerShell 示例：

```powershell
$env:MOON_OIDC_PORT = '3000'
$env:MOON_OIDC_CONFIG = 'config/demo.json'
moon run cmd/server --target native
```

示例账号 `alice` / `demo-password`、`bob` / `bob-password`；机密客户端 `demo-confidential` 的示例密钥为 `demo-secret`。这些值只供本地演示。配置中的账号密码以 PBKDF2 记录保存。

创建密码记录和检查配置：

```powershell
$env:MOON_OIDC_PASSWORD = 'replace-with-your-own-password'
moon run cmd/admin --target native -- hash-password
Remove-Item Env:MOON_OIDC_PASSWORD
moon run cmd/admin --target native -- check-config config/demo.json
```

客户端按 `client_id`、`redirect_uris`、`scopes`、`grant_types` 配置。公共客户端必须显式写 `token_endpoint_auth_method: "none"`；省略时默认 `client_secret_basic`。`response_types` 默认 `["code"]`。参考可直接运行的完整 JSON，而非从旧文档拼装配置。

程序化使用从 [examples/basic](../examples/basic/main.mbt) 开始，完整导出签名见 [pkg.generated.mbti](../pkg.generated.mbti)。`Provider::new` 可注入账户、持久化、HTTP fetch、事件及部署策略边界；JSON 不承载函数。默认 Access Token 格式为 opaque，演示中的 JWT 是显式配置。

## 重现真实客户端流程

构建后直接运行：

```sh
python scripts/client_demo.py --report _build/acceptance/mvp-example.json
python scripts/restart_check.py
python scripts/cookie_check.py
python scripts/rp_flow_check.py
```

脚本自动启动临时 loopback 服务并在结束后关闭。`client_demo.py` 给出客户端授权输入、换码请求、实际凭据响应、独立验证后的身份及 UserInfo；同时检查授权拒绝、错误 PKCE、重放、多客户端和刷新等路径。报告中的测试凭据可能已被撤销，不可复用于其他实例。

`rp_flow_check.py` 运行两个真实回调应用，验证会话复用、同意与退出。重启脚本检查密钥连续性、会话与已消费授权码。无需提前手动启动服务。

## 一次完成验收检查

```sh
python -m venv _build/interop-venv
# Windows:
_build/interop-venv/Scripts/python.exe -m pip install -r scripts/requirements-interop.txt
_build/interop-venv/Scripts/python.exe scripts/acceptance_check.py
# Linux/macOS 使用 _build/interop-venv/bin/python 执行相同命令。
```

`--group core` 运行格式、类型、完整 Native 单测、构建、MoonBit 示例、配置检查和核心 HTTP 路径。`--group interop` 在已有构建上执行全部外部 JOSE/HTTP 互操作检查。默认 `all` 顺序执行两组，和 CI 使用相同入口。请将正确版本的 `moon`、`moonc`、`node` 放入 PATH。

日志及 JSON 存在 `_build/acceptance/`，包含工具链、提交 SHA、工作树状态、实际命令、退出码和耗时。失败即停止，不把未执行步骤记为通过。完整运行较慢，可在一批修改完成后统一执行。

可选的上游双边检查是 `python scripts/bilateral_check.py`，需要另行准备固定版本的 `.reference/node-oidc-provider` 及其 Node 依赖。它不属于最小安装步骤，代表性差分不能代替完整上游或 OIDF 一致性测试。

## 主要 HTTP 接口

| 路径 | 用途 |
| --- | --- |
| `/.well-known/openid-configuration`、`/jwks` | 发现与发行方公钥 |
| `/auth`、`/interaction/:id` | 授权与登录/同意交互 |
| `/token`、`/me` | 换码/刷新及 UserInfo |
| `/token/revocation`、`/token/introspection` | 撤销与内省；以发现文档为准 |
| `/session/end` | RP 发起退出 |
| `/health`、`/metrics` | 运行状态与事件计数 |

扩展端点只在对应功能开启后可用，实际路径可经 `routes` 配置。设备授权、CIBA、PAR、注册及加密响应的完整配置与客户端案例见对应 `scripts/*_check.py`；不要仅凭发现字段宣称某一完整规范已通过。

## 部署边界

当前示例面向本地复现，未做生产安全审计或 OIDF 认证。持久化、账户与网络适配器的部署责任及未对齐范围见 [CURRENT_IMPLEMENTATION.md](CURRENT_IMPLEMENTATION.md)、[ROADMAP.md](ROADMAP.md)。不要将演示账号、临时密钥或显式信任代理的示例直接用于公网服务。
