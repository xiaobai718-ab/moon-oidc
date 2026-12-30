# 当前验收验证与发布记录

## 0.4.1 README 专项复核

本轮修复代码为 `11fe049ab59cafbaba65bc246cb197819c57cb6f`。发现、修复和明确标注的未完成范围见 [REVIEW_FINDINGS.md](REVIEW_FINDINGS.md)，声明与实现逐项对应见 [FEATURE_STATUS.md](FEATURE_STATUS.md)。

当前已实际完成：rc3 格式/严格检查/构建、**598/598 Native 单测**及主客户端28项通过；设备路由原回归修复前失败、修复后通过；新增README HTTP10项已单独通过；Python禁用断言的两项拒绝检查通过。

本轮完整19步回归仍在进行，原始记录为 `_build/readme-review/all.json`。0.4.1尚未正式发布，远端新CI待核查；不得将下方0.4.0的旧绿色记录当作本轮结果。后续完成时以实际退出码补充。

## 0.4.0 历史验证

以下保留历史结果；0.4.0仍为本次新补丁发布前的注册表版本。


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
- **正式发布成功**：`moon publish` 返回 `200 OK`；发布代码为 `1b7eb76`（相对已测 `ae600aa` 只更新验证文档）。
- **独立注册表安装通过**：新消费模块执行 `moon add xiaobai718-ab/moon-oidc@0.4.0`，实际下载该版本，没有本地 path override；Native 严格检查和 `moon run . --target native` 均通过，输出 `/token`、`opaque`。
- [Mooncakes 包](https://mooncakes.io/docs/xiaobai718-ab/moon-oidc) 可用；ZIP SHA-256 和独立消费结果记录在结构化摘要。
- **远端 rc3 双平台 CI 全部成功**：[52745175738](https://github.com/xiaobai718-ab/moon-oidc/actions/runs/52745175738)，核查提交 `995a998348ad60deb2a4fb4a0aa177249f1b46bf`；Ubuntu、Windows 均完成 core 与 interop。后续仅补文档记录，使用 `[skip ci]` 避免重复整套测试，协议源码、构建配置与验收脚本未再变动。

## 验证边界

本次未重新运行上游完整套件、双边差分或 OIDF 认证。历史 75/77 不是本次新结果，也不是完整兼容率。长期缺口见 [ROADMAP.md](ROADMAP.md)。本地验证与远端结果已分别记录，不将历史基线当作新版本结果。
