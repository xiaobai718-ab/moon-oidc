# README 声明专项复核

复核基线：GitHub `3eecca9`、Mooncakes 0.4.0。新修复目标版本：0.4.1。以下区分实际缺陷、验证空缺和已公开的未完成范围，不用测试数代替完整兼容率。

| 发现 | 处理 | 回归证据 |
| --- | --- | --- |
| Device 验证地址写死 `/device`，与自定义 code_verification 路由不一致 | 使用 Provider 中实际配置的验证路由生成两个 URI | 新白盒用例修复前0/1、修复后1/1；README HTTP 检查实际访问自定义路由、审批并取得可用凭据 |
| 自动示例声称临时密钥/服务，实际复用仓库 data 并继承手动环境 | client_demo 使用临时目录；所有自动启动的原生验证服务经统一环境构造器显式设置配置，忽略父进程 MOON_OIDC_* 部署值 | 旧版在手动 MOON_OIDC_CONFIG 指向其他文件时实际失败；新增回归设置错误 config/issuer/password 和已有 data，自动示例仍通过28项，原数据逐字节不变 |
| 已有真实客户端主要验证显式 JWT 演示配置，默认 opaque 路径证据不足 | 新增独立 HTTP 路径验证默认配置格式 | 默认 opaque 换码/刷新、ID Token独立验签、UserInfo、内省active/跨客户端inactive、撤销后inactive/401 |
| Provider::new 被文档描述成账户注入入口 | 修正为 AccountStore -> AuthorizationServer::new(accounts~)，区分 Provider 的 Adapter/fetch 配置与 CLI 文件存储 | 与公开接口和宿主初始化调用核对 |
| 重启脚本被描述为覆盖会话恢复 | 按实际断言改为密钥、已有 Access Token、授权码消费及重启后新签发；Cookie脚本另测待交互恢复 | 按脚本中的实际检查逐项核对 |
| core 声称只需Python标准库，但 Node 缺失会在预检抛未处理异常 | 预检捕获缺失工具，core不要求Node；interop明确报需要Node | 缺失命令处理及分组入口复核 |
| Python优化模式可能跳过外部客户端的assert | 验收入口与主客户端在断言关闭时拒绝执行 | 实测 `python -O` 两个入口均返回非零并给出错误 |
| 未完成边界散落在后续计划，不容易从README发现 | README直接标注部分移植，新增FEATURE_STATUS，列出具体范围、代码入口和对应证据 | API/宿主/测试/快照逐项核对；见下文 |

新增 `scripts/readme_http_check.py` 共10项检查，纳入统一core分组。完整本地入口由18步变为19步；新增1项MoonBit路由回归。只有运行完成后的实际结果才能作为新提交通过的证据，记录统一放在 [RELEASE_VERIFICATION.md](RELEASE_VERIFICATION.md)。

## 明确标出的未完成范围

- Device/PAR 待授权状态不进入 CLI 文件快照，进程重启需重新发起；不能把“有文件持久化”理解为全部模型均可恢复。
- AsyncAdapter 是库侧接口与桥接，不是开箱即用的数据库或集群方案；CLI 未提供 JSON 注入。
- 异步账户支持核心换码/刷新/UserInfo等接线，隐式/混合流在授权端点直接签发 ID Token 的异步 claims 仍待补齐。
- CIBA poll/ping 有实际投递与恢复测试，不声明 push 或完整Grant/事件/上下文等价。
- mTLS 需要可信 TLS 终止代理；演示宿主不提供内置HTTPS握手。
- 全schema、全模型并发/事件、FAPI/OIDF和实验草案等仍是后续任务，不声明完整上游移植或认证。

完整说明及证据入口见 [FEATURE_STATUS.md](FEATURE_STATUS.md)。默认退出结束浏览器会话，不宣称自动撤销全部已签发Token。显式 `client_demo.py --base` 要使用专用的demo兼容实例，会改变其中的测试凭据。

## 本批最终结果

0.4.1已发布并经注册表独立安装、Native检查和运行；239个实现/接口/脚本文件与仓库一致。本地598/598、19步及README HTTP10项通过；[新双平台CI](https://github.com/xiaobai718-ab/moon-oidc/actions/runs/52753301848)全部成功。实际结果和提交绑定见RELEASE_VERIFICATION，不宣称完整上游或认证。
