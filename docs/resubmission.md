# MoonOIDC 初审补充说明

此前报名版本仅有配置与请求校验。本次已补齐一条实际可运行的授权码 + PKCE 登录授权主流程。

## 复现方法

```sh
moon build --target native --deny-warn
python scripts/client_demo.py --report docs/mvp-example.json
```

客户端会启动真实 MoonBit Native 服务，读取 Discovery/JWKS，生成 verifier、S256 challenge、state 和 nonce，发起授权请求，保持 cookie 并提交演示账号 alice / demo-password 及授权同意。从 302 回调取得 code 后，提交原 verifier 换取真实的 Access Token 与 RS256 ID Token。

客户端从 JWKS 取公钥独立验签，检查 issuer、audience、expiry、nonce 和 subject，再用返回的 Access Token 访问 UserInfo，得到 demo-user 的身份。完整实际输入与输出见 [mvp-example.json](mvp-example.json)，不是静态伪造响应。报告内 Token 随后已被重放测试撤销，实例已关闭。

反向检查包括错误密码、跨浏览器登录、错误 Origin、错误 verifier、客户端及回调绑定、拒绝授权、重复参数、篡改 JWT、授权码重放及关联 Access Token 撤销。过期另用注入时钟的 MoonBit 单元测试覆盖。

## 可填写到报名表的补充说明

已按初审意见补充授权码 + PKCE 核心 MVP：MoonBit Native 服务可完成演示账号登录、授权同意、一次性授权码签发、S256 verifier 校验、RS256 ID Token 和 Access Token 签发，以及通过 Access Token 访问 UserInfo。README 提供启动和手工操作方法，scripts/client_demo.py 提供可复现的真实 HTTP 客户端与独立公钥验签，docs/mvp-example.json 提供实际客户端输入、交换请求及可用凭据的响应记录。当前为本地内存演示版本，后续继续完成持久化、刷新等生命周期功能。
