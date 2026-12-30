# 当前实现与交付边界

本期以可运行、可复现的 MoonBit 授权服务器核心功能验收。长期继续对齐 node-oidc-provider **9.16.1** / `6b5d64a4028a641e0f372bea4338394dc506cddc`，不宣称完整移植、生产审计通过或 OIDF 认证。

逐项声明、测试入口与未完成边界统一见 [FEATURE_STATUS.md](FEATURE_STATUS.md)。

## 当前实现

- 登录与授权同意、Authorization Code + PKCE S256、Discovery/JWKS、ID Token、opaque/JWT Access Token、UserInfo、多账户/多客户端。
- 刷新、撤销/内省、会话复用与 RP 退出，文件状态和密钥持久化、重启恢复。
- 可注入账户、同步/异步 claims、Store/AsyncAdapter、fetch、事件、资源服务器与部署回调。
- PAR/JAR、动态注册与管理、Device、CIBA poll/ping、DPoP/mTLS、JARM、签名/响应加密/请求解密等扩展及独立互操作脚本；实验扩展仍有未对齐范围。
- 配置了 AdapterFactory 的已桥接模型按 Adapter 权威读取；外部删除不能回退本地副本。跨引擎授权码和纯异步 CIBA 账户等最近四项复现已在 `efe04f7` 复核关闭。

这些是实现范围，不表示相应复杂规范所有行为已等价。异步 Adapter 主要通过库 API 使用，示例 HTTP 宿主默认使用文件持久化；Device/PAR 待授权状态未写入 CLI 文件快照，全部模型并发和多实例一致性尚未完整验证。隐式/混合授权端点直接签发 ID Token 的异步 claims 路径也尚未完成。CIBA 的 push 旧枚举不代表支持上游没有的完整 push 模式。

## 验证与发布

本次工具链要求改为 **moonc >= 1.0.0-rc3**，CI 固定 `1.0.0-rc3+59b6157b9`。旧 rc1 的绿色结果不能代替新工具链验证。最新实际执行结果、发布版本和 CI 链接统一写入 [RELEASE_VERIFICATION.md](RELEASE_VERIFICATION.md)。

历史结果包含 `efe04f7` 的绿色双平台 CI（[52734043061](https://github.com/xiaobai718-ab/moon-oidc/actions/runs/52734043061)）及本地 597 项结果；它们是历史基线，不能当作后续修改通过的证据。`parity/latest-verification.json` 标明其独立代码提交，文件名中的 latest 不代表整个仓库最新状态。

## 下一步

- 验收要求及证据入口：[ACCEPTANCE.md](ACCEPTANCE.md)。
- 安装、配置、示例与统一检查：[USAGE.md](USAGE.md)。
- 当前结构与后续拆分策略：[ARCHITECTURE.md](ARCHITECTURE.md)。
- 未对齐范围与开发优先级：[ROADMAP.md](ROADMAP.md)。
- 其他模型接手：[HANDOFF.md](HANDOFF.md)。

此前多份阶段交接和初审重报说明已移除，历史可从 Git 和 [PORTING_WORKLOG.md](PORTING_WORKLOG.md) 查阅。`CONFORMANCE.md` 和 `parity/` 保留协议断言/差异历史，不再作为与当前源码自动同步的完成率报告。
