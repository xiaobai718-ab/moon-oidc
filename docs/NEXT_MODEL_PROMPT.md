# 给接手 AI 的启动提示词

把下面这段交给接手模型，并让它访问仓库或同一工作区。

**31日验收的最新独立交接书：[DEADLINE_HANDOFF_2026-12-31.md](DEADLINE_HANDOFF_2026-12-31.md)。优先将该文件交给接手模型；末尾有可直接复制的指令。** 绿色基线为`3315eae`，[CI已通过](https://github.com/xiaobai718-ab/moon-oidc/actions/runs/52552100841)。下方通用提示作为补充，不覆盖该交接书的截止前顺序与完成标准。

> 请接手 MoonOIDC：https://github.com/xiaobai718-ab/moon-oidc 。先读 `docs/CURRENT_IMPLEMENTATION.md` 和 `docs/PORTING_WORKLOG.md`，再读 `docs/parity/ACCEPTED-DIFF-REVIEW.md`、`docs/parity/DIVERGENCES.md` 和实际源码。目标是固定 node-oidc-provider v9.16.1（6b5d64a4028a641e0f372bea4338394dc506cddc）的完整功能与行为移植。Cookie/交互、通用JOSE/JWE、mTLS、实际CIBA、RP元数据协商与注册持久化已有后续实现，不要按旧493测试交接重复开发。
>
> 最近真实双边比对为75/77观测一致，两项差异是自动生成的JWKS密钥库存；这不是完整兼容证明。已实测14算法双向签名、78组合加密响应、126组合加密JAR及PAR流程。最新完整测试结果和提交以实际日志/CI及 `docs/PORTING_WORKLOG.md` 为准。继续处理标准客户端schema与默认值、可配置issuer JWKS/外部签名、FAPI profile、公开模型/异步Adapter与会话生命周期、完整CIBA结果上下文、fetch连接策略与全部事件/实验规范，不得自行改为accepted或整体完成。
>
> 先检查 git status/日志，保留其他人的改动。对照固定上游源码和实测修复，补有意义的回归测试，保留合法成功路径，不跳过测试或放宽预期来隐藏差异。本轮先在本地分片开发、提交、完成验证，再集中推送一次，不要每个小改动都推送等 CI。交回时提供提交 SHA、真实验证命令和结果、双边报告及每项剩余差异，用户会再交回原协作 AI 核查。
