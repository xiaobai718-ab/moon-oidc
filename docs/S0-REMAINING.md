# S0 收尾清单：删除内存 Map

当前提交：`66c82d1`（工作区干净，`check --deny-warn` 通过，64/64 测试通过）。
目标：完成 S0 的最后一步 —— 删除 `flow.mbt` 里的 7 个内存 Map，使 Store 成为唯一状态源。

## 已完成的前提（不要重做）

- `store.mbt`：同步 Store 端口（Json 值，`get/put/delete/take/list`），`memory_store()` 默认实现。
- 五步写穿：codes、access、refresh+family、sessions+consents、used 均已镜像进 Store。
- 10/10 读取点已走 Store：`session`、`consent_allows`、`consume`、`userinfo`、`refresh`、`revoke`、`introspect`、`revoke_family`、`cleanup`、`snapshot`。
- 快照仍为 v3 文档，从 Store 导出；重启/重放/轮换语义未变。

## 第 1 步：先把测试改成用公开结果观测（不改行为，必须仍 64/64）

- `flow_wbtest.mbt` 的 `issue_code`：现在用 `engine.codes.keys().next()`。
  改为：
  ```moonbit
  let (_, query) = engine.login(id, "browser", Some("demo-user"), consent=true).unwrap()
  // query 形如 "code=<code>"
  query.unwrap().split("=").collect()[1].to_owned()
  ```
- `flow_wbtest.mbt` 中三处 `engine.access.keys().next().unwrap()`：改为从 `exchange` 的返回值取
  `{"access_token": String(token), ..}`。
- `client_auth_wbtest.mbt:123` 的 `engine.codes.keys()` 同上（用 `login` 返回串）。
- 跑 `moon test --target native --deny-warn`，确认仍 64/64，再提交。

## 第 2 步：删字段与初始化

`flow.mbt` 结构体只保留：

```moonbit
  pending : Map[String, Interaction]
  store : Store
```

`AuthorizationServer::new` 的初始化只剩 `provider/accounts/clock/random/sign/pending/store`。

## 第 3 步：删残留写入（编译器会逐条列出）

- `insert_code`：`self.codes[code] = grant`
- `remember_consent`：`self.consents[key] = approved`
- `open_session`：`self.sessions[sid] = session`
- `close_session`：`self.sessions.remove(sid)`
- `consume`：`self.access.remove(token)`、`self.codes.remove(code)`
- `redeem`：`self.access[access_token] = access_grant`、`self.used[ticket.code] = ...`、`self.access_family[access_token] = family`、`self.refresh[refresh_token] = {...}`
  → refresh 记录改为局部变量，`store.put(..., refresh_entry(refresh_token, grant))` 引用它。
- `refresh`：`self.access[...]`、`self.access_family[...]`、`self.refresh[rotated] = {...}`（同样改局部变量）
- `revoke`：`self.access.remove`、`self.access_family.remove`
- `revoke_family`：`self.refresh.remove`、`self.access_family.remove`、`self.access.remove`
- `restore`：`self.codes[code]`、`self.access[token]`、`self.used[code]`、`self.refresh[token]`、`self.access_family[token]`、`self.sessions[sid]`、`self.consents[key]` 七处赋值（Store 写入保留）

每完成 2–3 处就 `moon check --target native --deny-warn`，最后统一跑测试。

## 第 4 步：补“共用 Store”的测试

在 `persistence_wbtest.mbt` 增加：两个 `AuthorizationServer` 用同一个 `memory_store()` 构造，A 签发码/令牌，B 能消费并校验；证明状态不依赖进程内 Map。

```moonbit
test "two engines sharing one store see the same grants" {
  let store = memory_store()
  let now = Ref(1000L)
  // engine_a/engine_b 都用 store~ 构造（clock/random/sign 可用测试替身）
  // A 签发 code；B consume 成功；A 再 consume 失败
}
```

## 第 5 步：验证与提交

```sh
moon fmt
moon check --target native --deny-warn
moon test  --target native --deny-warn
moon build --target native --deny-warn
```

再跑端到端：`python scripts/client_demo.py`、`scripts/restart_check.py`、`scripts/rp_flow_check.py`（需 Python 3.12 + `authlib requests cryptography`）。
本地若无 Python，至少确认 64+1 项单元测试与 `check` 全绿，然后推送并核对双平台 CI。

## 注意事项

- `snapshot` 那一段曾因不可见字符差异无法用 `edit` 匹配，已用受控脚本整段替换；若再遇到，按同样方式处理，不要重写整个文件。
- Store 是同步端口：不要在引擎内引入 async；文件刷盘仍由宿主 `persist_state` 负责。
- 键命名空间：`codes:`、`access:`、`used:`、`refresh:`、`family:`、`session:`、`consent:`；`store.list(kind)` 按前缀列举，`key.split(":").collect()[1:].join(":")` 还原 id。
- 不要为了通过而放宽断言；`used` 墓碑、重放撤销、重启不复活这三条语义必须保持。
