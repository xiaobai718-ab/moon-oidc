# 给接手 AI 的启动提示词

把下面这段交给接手模型，并让它访问仓库或同一工作区。

> 请接手 MoonOIDC：https://github.com/xiaobai718-ab/moon-oidc 。先读 `docs/NEXT_AI_HANDOFF.md`，再读 `docs/parity/ACCEPTED-DIFF-REVIEW.md`、`docs/parity/DIVERGENCES.md` 和实际源码。最终目标是固定 node-oidc-provider v9.16.1（6b5d64a4028a641e0f372bea4338394dc506cddc）的完整功能与行为移植；本轮按交接文档先修授权 POST 错误页面、差分观测序列化/kid 关联检查、同配置夹具、CIBA 客户端/grant 资格，并同步文档和验证证据。
>
> 交接基线为 493/493 单元测试、四项 HTTP/互操作验证通过，真实双边 67/74 一致。92 verified / 30 partial 不是完成百分比。较大的 JOSE、mTLS、Cookie、Adapter、交互模型及完整一致性计划仍未完成，不能自行标记 accepted 或整体完成。
>
> 先检查 git status/日志，保留其他人的改动。对照固定上游源码和实测修复，补有意义的回归测试，保留合法成功路径，不跳过测试或放宽预期来隐藏差异。本轮先在本地分片开发、提交、完成验证，再集中推送一次，不要每个小改动都推送等 CI。交回时提供提交 SHA、真实验证命令和结果、双边报告及每项剩余差异，用户会再交回原协作 AI 核查。
