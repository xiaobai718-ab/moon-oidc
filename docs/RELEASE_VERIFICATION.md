# 当前验收验证与发布记录

## 0.4.1 README 专项复核

修复代码 **`11fe049ab59cafbaba65bc246cb197819c57cb6f`** 在干净工作树上完成本地全量验证。后续提交仅补文档记录。结构化结果见 [readme-review.json](acceptance/readme-review.json)，审查发现见 [REVIEW_FINDINGS.md](REVIEW_FINDINGS.md)，每项能力的范围和证据见 [FEATURE_STATUS.md](FEATURE_STATUS.md)。

环境：Windows Native、moonc **1.0.0-rc3+59b6157b9**、Python 3.10.9、Node 24.15.0。CI使用同一编译器及Python3.12。

| 实际检查 | 结果 |
| --- | --- |
| 格式、严格类型检查、Native构建、MoonBit示例、配置检查 | 通过 |
| 完整 Native 单测 | **598/598通过**，新增设备自定义路由回归 |
| 真实客户端登录、PKCE、验签、UserInfo、刷新/撤销与拒绝路径 | **28项通过** |
| 新增README HTTP路径 | **10项通过**：默认opaque格式、内省/撤销、Device自定义路由审批换凭据、污染环境下的数据隔离 |
| 重启、Cookie、两个真实回调应用 | **4/6/4项通过** |
| Node双向JOSE | **14算法通过** |
| HTTP签名 | **11算法、44签名通过** |
| HTTP响应加密 | **78组合、156响应通过** |
| mTLS、CIBA实际通知与恢复、注册协商与恢复 | 通过 |
| 请求加密 | **126组合及对称PAR通过** |
| Authlib独立客户端 | **6项通过** |
| 统一入口总结果 | **19/19步骤通过** |

原始日志与实际客户端输入输出在 `_build/readme-review/`；仓库[客户端案例](mvp-example.json)已更新为本次自动隔离实例实际捕获的数据，测试凭据已撤销/实例已销毁，不可复用。完整入口还在父进程设置了无效手动config/issuer环境的条件下通过，验证了自动测试隔离。

设备路由回归修复前0/1、修复后1/1；旧版主示例继承手动配置的失败已复现，新增测试确认原数据不变。`python -O`下两个主验证入口均实测拒绝，避免assert被关闭后误报通过。

### 发布与远端

- **Mooncakes 0.4.1已发布**：发布预检通过，`moon publish` 返回200 OK。
- **独立注册表消费通过**：实际下载0.4.1，Native严格检查和运行均成功，输出`/token`、`opaque`，没有本地path override。
- **发布内容核对通过**：239个实现/接口/脚本文件与仓库一致（仅归一化CRLF/LF）；ZIP不含构建、运行数据、参考checkout或凭据目录，包含新隔离模块、README HTTP脚本、示例和许可证。源提交及ZIP SHA-256见结构化记录。
- 新CI：[52753301848](https://github.com/xiaobai718-ab/moon-oidc/actions/runs/52753301848)，受测提交 `9457f928d087d4ebdafd67807859aad9c9262573` 与本地已测源码相同，执行core/interop。**Ubuntu、Windows的core/interop全部完成，运行状态completed、结论success**。之后只补结果文档并跳过重复CI，源码/接口/依赖/脚本及CI配置均未变动。

### 明确边界

Device/PAR待授权状态不进入CLI文件快照；隐式/混合授权端点的异步claims、全schema/模型/事件、FAPI/OIDF及实验草案仍未完整对齐。未运行完整上游套件或OIDF认证，不给生产审计或多实例一致性背书。

## 历史结果

0.4.0曾完成597/597、18步与双平台绿色CI，并成功发布及独立安装；历史结构化记录保留在 [local-verification.json](acceptance/local-verification.json)。该历史结果不能代替0.4.1的新验证。
