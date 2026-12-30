# 12 月项目验收

依据参赛者收到的赛事群通知：**取 2026-12-31 23:59 的 GitHub 仓库快照，2027 年 1 月第一周验收**；不是把开发截止日延后到一月。通知没有注明时区，截止时区以赛事方口径为准。

## 核心声明

MoonBit Native OAuth 2.0 / OpenID Connect 授权服务器，提供可运行的授权码 + PKCE 登录授权、凭据签发与独立验证、多客户端/账户、UserInfo、刷新、撤销/内省、会话/退出、持久化/重启。扩展能力按源码、测试和 [ROADMAP.md](ROADMAP.md) 标明范围，**不声明完整上游移植、生产审计通过或 OIDF 认证**。

## 九项核对

| 要求 | 仓库入口与核对方式 |
| --- | --- |
| MoonBit 为主要实现语言，moonc >= rc3 | `moon version --all`；CI 固定 `1.0.0-rc3+59b6157b9` |
| 公开 GitHub 和清晰记录 | [仓库](https://github.com/xiaobai718-ab/moon-oidc)、提交历史与 CI；本地修改必须在截止前推送才计入快照 |
| 源码结构和核心功能 | [ARCHITECTURE.md](ARCHITECTURE.md)、Native 测试及真实 HTTP 客户端 |
| README 与可复现安装/使用 | [README](../README.md)、[USAGE.md](USAGE.md)；新 clone 后运行验证 |
| CI 检查、构建、测试 | [ci.yml](../.github/workflows/ci.yml)，Ubuntu/Windows 使用统一验收入口 |
| 可运行示例 | `moon run examples/basic --target native`；`python scripts/client_demo.py` |
| 完整核心测试 | `moon test --target native --deny-warn`，再运行核心和外部互操作脚本 |
| Mooncakes 发布 | `moon publish --dry-run` 后发布；必须在独立消费项目中 `moon add xiaobai718-ab/moon-oidc@<版本>` 并检查 Native 导入，不能用本地路径依赖冒充成功 |
| OSI 许可及上游合规 | [MIT](../LICENSE)、[第三方声明](../THIRD_PARTY_NOTICES.md)、上游 MIT 原文及 vendored Apache-2.0 |

## 统一检查

准备 [USAGE.md](USAGE.md) 中的工具链、Python 环境和 Node 后：

```sh
moon update
python scripts/acceptance_check.py
moon package --list
moon publish --dry-run
```

脚本生成 `_build/acceptance/all.json` 或 CI 分组报告 `core.json`、`interop.json`，同时保留逐项日志与实际客户端案例。以实际退出码为准；检查报告的 `commit` 和 `dirty`，本地通过不等于远端同提交 CI 已通过。上传的 CI artifact 用于审查，README 不固定一个随时过期的测试总数。

正式发布前核对包清单，不包含 `_build`、运行状态、凭据、上游 checkout 和本地工具链。Mooncakes 登录由 `moon login` 完成；不得将 credentials 文件提交到仓库。发布版本和独立安装结果见本轮实际交付记录，未执行的步骤不能写“已发布”。

## abc2midi 参照的用法

通知给的 [Milky2018/abc2midi](https://github.com/Milky2018/abc2midi) 是一个完整可用的参照作品，不是检测其他仓库的验证器。按其提供的安装、库/CLI 使用、示例、CI、测试和 Mooncakes 发布方式检查交付完整性；不以功能数或代码行数换算比赛分数。
