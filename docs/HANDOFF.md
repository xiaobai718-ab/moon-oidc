# MoonOIDC 维护交接

## 当前目标

本期交付完整可复现的核心授权服务器；完整 node-oidc-provider 功能与行为对齐继续作为后续目标。验收取 **2026-12-31 23:59** 的仓库快照，2027 年一月第一周执行；不要理解成一月仍可补入本期快照。

先读 README、[CURRENT_IMPLEMENTATION](CURRENT_IMPLEMENTATION.md)、[RELEASE_VERIFICATION](RELEASE_VERIFICATION.md)、[ROADMAP](ROADMAP.md)，以及 [FEATURE_STATUS](FEATURE_STATUS.md)，再检查当前 Git 状态和对应 CI。不要沿用历史阶段文档中的测试数、待办和“未推送”状态。

## 环境与入口

- MoonBit 固定 `1.0.0-rc3+59b6157b9`，要求 moonc >= rc3；Node 参考环境 24.15.0、Python 3.10+。
- `moon update` 后用含 `scripts/requirements-interop.txt` 的 Python 环境运行 `python scripts/acceptance_check.py`。
- CI 与本地使用同一 core/interop 分组；日志在 `_build/acceptance/`。一次完整验证后集中推送，避免每个小改动都触发 CI。
- `moon package --list`、`moon publish --dry-run` 后才正式发布；登录凭据不能进仓库。发布后另建消费模块从 Mooncakes 拉取精确版本并 Native check。

## 保留的实现

授权码/PKCE、账户/客户端隔离、生命周期、会话/退出、重启、JOSE/JWE、mTLS、CIBA ping 投递与重试、Cookie 签名、动态注册恢复已实现并有对应测试，先读源码避免重复开发。Adapter 权威读取和 CIBA 纯异步账户已在 `efe04f7` 修复；未配置 AdapterFactory 的 CLI 文件存储和注入 Adapter 的库使用方式要区分。

根包及 `cmd/server` 的 API 边界暂不大规模改动。根包白盒测试不能直接移到独立 tests 包；结构和源码分组见 [ARCHITECTURE](ARCHITECTURE.md)。

## 后续优先级

先修破坏核心流程的可复现缺陷，保住 rc3 全量验证、最小示例、安装与发布。之后按 ROADMAP 对齐 schema、Adapter 全模型、异步授权端点 claims、CIBA 结果/事件、fetch 和 FAPI/实验扩展。每项提供上游期望、当前差异、回归测试及实际结果；不能把未实现项改为已兼容。

保留上游 MIT 和 vendored Apache-2.0 许可；不改 `.mooncakes` 忽略目录交付修复。Python/Node 仅做外部测试，不替代 MoonBit 服务端实现。

## 工作方式

1. 检查 git status/log/远端分叉，不覆盖其他人的修改。实际交付目录与主目录如不同，要明确路径和分支。
2. 分片本地实现和必要回归；不要同时重链接正在运行的 Windows exe，分片测试可使用独立 target-dir。
3. 最终完整 core/interop 后记录提交、工具链、退出码和限制；本地通过不冒充远端 CI 通过。
4. 推送前 fetch，禁止 force push；核对远端同提交 CI。已发布版本不可用另一个工作树内容冒充，修复需增加版本。
5. 更新 RELEASE_VERIFICATION 与 README 的实际发布状态，不在多处维护容易过期的固定测试数量。

历史能力清单和代表性双边差分均不等于完整兼容率。没有运行 OIDF 套件，不宣称认证。
