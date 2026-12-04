# MoonOIDC

使用 MoonBit 实现的 OAuth 2.0 / OpenID Connect 授权服务器项目。

**当前阶段：M0 开发原型。可以运行配置检查和授权请求校验，尚不能完成登录或签发任何凭据。**

## 项目目标

以 [node-oidc-provider](https://github.com/panva/node-oidc-provider) 为主要移植参考，逐步建立可嵌入、可独立运行的 MoonBit 授权服务器，让网站、客户端和后端服务通过标准协议接入统一身份与应用授权服务。

上游核心实现约 2.1 万行，是本项目的功能与工程参考范围；当前仓库只完成起步里程碑，不代表已经移植上游全部功能，也不承诺与其 JavaScript API 一致。

## 已实现与边界

| 能力 | 当前状态 |
| --- | --- |
| MoonBit Native HTTP 开发服务 | 已实现，仅监听 127.0.0.1 |
| Issuer 配置、客户端注册表、重复 client_id 检查 | 已实现；配置仅支持不含路径的 origin，HTTP 需显式启用 loopback 开发模式 |
| redirect_uri 精确匹配、response_type 与 scope 检查 | 已实现；当前仅接受 code 和已登记的 OIDC scope |
| PKCE S256 challenge 格式检查 | 已实现；尚未实现 code_verifier 哈希验证和授权码交换 |
| Discovery 元数据预览 | 已实现，仅在 /dev/discovery 输出计划配置 |
| 登录、授权同意、授权码、Token、JWKS 密钥发布 | 待实现 |
| Refresh、撤销、内省、UserInfo、退出登录 | 待实现 |

标准协议端点当前统一返回 HTTP 503，避免客户端把尚未实现的服务当作可用的身份提供方。开发校验成功只表示输入通过检查，不表示用户已登录或已获授权。

## 快速运行

已验证工具链：MoonBit `0.1.20261126`；使用其标准库 core/async，不依赖 Node.js 或第三方 Mooncakes 包。

```sh
moon check --target native --deny-warn
moon test --target native --deny-warn
moon build --target native --deny-warn
moon run cmd/server --target native
```

服务默认运行于 `http://127.0.0.1:3000`。`MOON_OIDC_PORT` 可修改本地端口；`MOON_OIDC_ISSUER` 可指定预览元数据中的固定 issuer，默认与本地地址一致。它不从请求的 Host 头推导 issuer。当前仅验证 Native 目标。

Windows Native 构建需要 MoonBit 支持的 C 工具链。按 MoonBit 官方安装说明准备环境后运行上述命令。

```sh
curl http://127.0.0.1:3000/health
curl http://127.0.0.1:3000/dev/discovery
```

开发接口支持以下请求。保存为 request.json 后执行下方 curl 命令；PowerShell 可使用 curl.exe。

```json
{
  "client_id": "demo-web",
  "redirect_uri": "http://127.0.0.1:8080/callback",
  "response_type": "code",
  "scope": "openid profile",
  "code_challenge": "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
  "code_challenge_method": "S256"
}
```

```sh
curl -X POST http://127.0.0.1:3000/dev/validate-authorization -H "Content-Type: application/json" --data-binary @request.json
```

有效请求返回 valid=true、code_issued=false；未登记的回调地址、未知客户端、不允许的 scope 或 PKCE 方法会返回 HTTP 400，不重定向到请求提供的地址。开发请求体上限为 8 KiB，读取超时为 5 秒。

## 验证

12 个单元测试覆盖配置边界、客户端配置快照、回调地址精确匹配、scope 升权拒绝、PKCE 格式和元数据。构建后可运行真实 HTTP 冒烟测试，需要 Python 3：

```sh
python scripts/smoke.py
```

该脚本启动临时本地服务，验证正常请求、拒绝路径、Host 头隔离、错误 JSON、请求体限制及未实现端点，然后关闭服务。当前验证不是 OIDC 一致性认证。

## 本期开发计划

1. **M0：配置与请求校验**——当前已完成的起步原型。
2. **M1：授权码主流程**——账号认证接口、登录和授权同意、一次性授权码、S256 verifier 校验及存储接口。
3. **M2：身份与凭据**——非对称签名、ID/Access Token、真实 Discovery/JWKS/UserInfo、凭据过期与刷新轮换。
4. **M3：生命周期与互操作**——撤销、内省、退出登录、持久化适配、两个客户端应用接入演示及异常/互操作测试。

本期优先完成可运行、可测试、可复现的授权码 + PKCE 配置，其他高级协议扩展分阶段推进。最终交付包括可复用库、服务端示例、接入演示和运行文档。

## 生态定位

Mooncakes 已有 OAuth/OIDC 客户端、JWT/JOSE 与会话库。MoonHub 仓库也有面向工作流任务的 OIDC 签发实现。本项目重点建设供不同应用接入的通用授权服务器，复用适合的基础组件，逐步补齐服务端授权交互和完整凭据生命周期。

## 来源与许可证

本项目采用 [MIT](LICENSE) 许可证。目前代码围绕规范自行编写，尚未逐文件翻译上游源码；后续移植部分将在对应文件标注来源并保留原版权声明。项目与上游维护者无隶属关系。

- [node-oidc-provider](https://github.com/panva/node-oidc-provider)：MIT，主要移植参考，考察版本 48924b4be24cc0b9abb2ee2a6f8fde0167b9335b。
- [OAuth 2.0 / RFC 6749](https://www.rfc-editor.org/rfc/rfc6749)：授权流程与错误模型。
- [PKCE / RFC 7636](https://www.rfc-editor.org/rfc/rfc7636)：S256 请求格式；示例 challenge 来自附录 B。
- [OpenID Connect Discovery 1.0](https://openid.net/specs/openid-connect-discovery-1_0.html)：元数据结构。
