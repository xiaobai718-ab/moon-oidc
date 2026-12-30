# 本轮验收验证与发布记录

基于 `efe04f7`，测试代码提交 **`ae600aa34ec6ab67cee7565beb1d309824709a09`**；本地验证在干净工作树上执行。后续记录提交只更新文档，不改变已测代码。结构化结果见 [local-verification.json](acceptance/local-verification.json)。

## 实际执行结果

环境：Windows Native；**moonc 1.0.0-rc3+59b6157b9**、moon 0.1.20261218、Python 3.10.9、Node 24.15.0。CI 使用同一固定编译器，Python 3.12。

`python scripts/acceptance_check.py` **18/18 步通过**：

| 检查 | 结果 |
| --- | --- |
| 格式 / Native 严格检查 / 构建 | 全部通过 |
| 完整 Native 单元测试 | **597/597** |
| MoonBit 公开 API 示例 / 演示配置 | 通过 |
| 实际客户端登录 + PKCE + 凭据 / UserInfo / 刷新 / 拒绝路径 | **28 项通过** |
| 重启 / Cookie / 两个真实回调应用 | **4 / 6 / 4 项通过** |
| Node 双向签名互操作 | **14 算法通过** |
| 签名 HTTP（ID Token / UserInfo / 内省 / JARM） | **11 算法、44 签名通过** |
| Authlib 解密原生响应 | **78 组合、156 响应通过** |
| mTLS / CIBA 实际通知与恢复 / 注册协商与恢复 | 全部通过 |
| Authlib 加密请求，原生解密并完成登录授权 | **126 组合及对称 PAR 通过** |
| Authlib OIDC 客户端 | **6 项通过** |

原始逐步日志、工具链信息和实际客户端案例位于 `_build/acceptance/`。验收入口另实测拒绝旧 rc1，在执行构建和测试之前退出。rc3 的 E0102 迁移未关闭警告；迁移前后的公开函数和常量列表一致。

## 包与发布

- 发布目标：`xiaobai718-ab/moon-oidc@0.4.0`。
- 实际打包 ZIP 检查通过：排除 `_build`、`.git`、`.reference`、`.mooncakes` 和运行数据；保留示例、上游 MIT 原文、vendored Apache-2.0。
- `moon publish --dry-run` 通过，包括解压后的独立 `moon check`；服务端返回 202 Accepted。
- 正式发布、独立注册表安装和远端 CI 正在本轮后续执行；完成后以实际结果更新，不把预检当成已发布。

## 验证边界

本次未重新运行上游完整套件、双边差分或 OIDF 认证。历史 75/77 不是本次新结果，也不是完整兼容率。长期缺口见 [ROADMAP.md](ROADMAP.md)。本地通过不代替远端同提交 CI。
