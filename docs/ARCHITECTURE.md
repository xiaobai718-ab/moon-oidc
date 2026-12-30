# 代码结构

## 分层

```text
config/demo.json -> config_file.mbt -> Provider / AccountStore
                                      |
cmd/server (Native HTTP host) -> AuthorizationServer (protocol engine)
                                      |
                     Store / AsyncAdapter / AccountAdapter / FetchAdapter
                                      |
                      Native JOSE / moonbitstack dependencies
```

| 目录或文件 | 职责 |
| --- | --- |
| 根包 `config*.mbt`、`features.mbt`、`routes.mbt` | 类型化配置、客户端元数据、功能开关和路由 |
| `authorization.mbt`、`flow*.mbt`、`interaction*.mbt` | 请求验证、授权状态机、登录/同意与结果恢复 |
| `account*.mbt`、`claims.mbt` | 同步/异步账户、身份声明上下文和过滤 |
| `store.mbt`、`adapter*.mbt`、`session_model.mbt`、`persistence*.mbt` | 状态存储、模型桥接、Adapter 权威读取和快照恢复 |
| `signing*.mbt`、`client_jose.mbt`、`issuer_jwks.mbt`、`jwe.mbt` | JOSE、客户端/发行方密钥与算法选择 |
| `ciba*.mbt`、`device.mbt`、`par.mbt`、`registration*.mbt` | 可选协议扩展 |
| `cmd/server/` | HTTP、表单、Cookie、网络读取、状态文件和示例交互宿主 |
| `cmd/admin/` | 配置校验、密码记录和密钥管理 |
| `examples/basic/` | 从外部包视角调用公开 API 的最小 MoonBit 示例 |
| `scripts/` | 独立 HTTP 客户端、互操作验证和统一验收入口 |
| `tests/differential/` | 对固定上游的代表性双边对照 |
| `tools/` | 差分能力报告、JOSE 互操作辅助程序 |
| `vendor/jwe/` | 保留 Apache-2.0 许可的 JWE 兼容副本 |

## 为什么根包保留测试

根目录的 `*_wbtest.mbt` 是 MoonBit 同包白盒测试，依赖内部状态机、恢复及错误分支。直接移动到独立 `tests/` 包会改变可访问范围，不能当作无行为改动的整理。`sNN_wbtest.mbt` 是历史阶段命名，并非当前项目阶段；断言及对应关系见 [CONFORMANCE.md](CONFORMANCE.md)。

本次保留稳定的包边界、公开导入路径和白盒测试位置。后续可逐组将阶段编号改为领域命名，再拆 `flow`、`config` 和 Adapter 桥接大文件；每次保持 API 与行为不变并完整回归。暂不为目录整齐而进行大范围拆包。

## 维护规则

- 协议引擎保持可注入 clock、entropy、signer、accounts、store；HTTP 与文件操作留在宿主边界。
- 配置了 `AdapterFactory` 的模型路径以 Adapter 记录为准；不能回退本地副本恢复已删除的凭据。
- Native 服务的协议和凭据处理由 MoonBit 实现。Python、Node 仅作为独立测试客户端或固定上游参考。
- 新增行为同时更新针对性回归。报告必须标明提交和实际执行范围；历史测试数与能力计数均不是完整移植百分比。
