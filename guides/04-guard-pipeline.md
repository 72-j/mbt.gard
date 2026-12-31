# 04 · 四段管线与 Guard 全形

Guard 是认证门的单构造点:三个钩子由你注入，签名/信封可换挡；四段顺序
与核心校验链固定。本篇讲全形与高级用法。

## 四段语义

```
verify      票真不真:mac → 定型 → iss/aud → 时间窗(±allowed_drift)
revocation  票被吊销没:查 RevocationStore(登出/紧急下线的即时面)
resolve     主体装载:sub → 你的领域对象(查库/查缓存,你说了算)
dispatch    业务到达:已认证主体处理请求,应答原路折回
audit       全程每段一行 AuditEvent,拒绝短路带拒因
```

段间纯值;任何一段拒即短路,后续段不执行;审计事件照发(拒因携带,
供定罪)。

## Guard 全形(进阶)

```moonbit
let door = @moongard.Guard::new(
  config=config,
  verifier=verifier,
  revocations=revocations,
  resolve=async fn(sub : String) -> Result[User?, @moongard.HookError] noraise {
    Ok(load_user(sub)) // Ok(None) = 陌生人拒;Err = fail-closed
  },
  dispatch=async fn(u : User, req : Req) -> Result[Resp, @moongard.HookError] noraise {
    Ok(handle(u, req))
  },
  audit=async fn(e : @moongard.AuditEvent) -> Result[Unit, @moongard.HookError] noraise {
    Ok(())
  }, // 可省,省略 = 吞流(Ok)
  protocol=my_protocol, // 可省,省略 = bearer token
)
let resp = door.run(now_ms(), access_token, req) // 泛型 TReq/TResp 任意
```

> 可编译片段见仓内 `snippets/snippets.mbt`;钩子体无异步操作时写 `fn`
> (避免 `unused_async` 告警),需要 await 时写 `async fn ... noraise`。

- 主体型 `TSubj` 泛型:你的 User/Session 结构直接用,框架不假设任何
  用户库(类型从 `resolve` 钩子推断,免 turbofish)。
- hooks 为 `noraise`,显式返回 `Result[_, HookError]`:resolve/dispatch/audit
  任一失败都 fail-closed(`GuardErr::Resolve/Dispatch/Audit`),不静默放行。
  预期失败必须放进 `Result`;panic/abort 属进程级失败,不会被包装成可恢复的
  `HookError`。`Guard::run` 与公开 async API 同为 `noraise`。错误分支审计
  同时失败时返回结构化双错误
  `GuardErr::AuditFailed(GuardDualErr{primary, audit})`,保留排障主因。
- `Guard` 字段不透明:只能经 `Guard::new` 构造,外部不可篡改内部钩子/
  配置/协议槽。`Claims`/`AuditEvent` 同为只读不透明值,经稳定访问器读取
  (`claims.sub()`、`e.stage()` 等);`GuardConfig` 只能经校验构造。
- 业务错误仍**不走** `GuardErr`——dispatch 的 `Resp` 可自行表达业务失败;
  `HookError` 只代表钩子基础设施失败(查库/审计 sink 故障等)。

## GuardErr 形状

| 错误 | 段 | 含义 |
|---|---|---|
| `Verify(VerifyErr)` | verify | 票不合法(过期/篡改/型错……内含细节) |
| `Revoked` | revocation | 票或会话族在吊销表(登出/紧急下线) |
| `Unresolved(sub)` | resolve | 主体装载失败(查无此人) |
| `Store(StoreError)` | revocation | 吊销存储故障(fail-closed) |
| `Resolve(HookError)` | resolve | resolve 钩子失败(fail-closed) |
| `Dispatch(HookError)` | dispatch | dispatch 钩子失败(fail-closed) |
| `Audit(HookError)` | audit | 仅审计失败(成功路径;fail-closed) |
| `AuditFailed(GuardDualErr{primary, audit})` | 错误段+audit | 结构化双错误:保留 primary 并标明审计失败 |

## 认证信封换挡(AuthProtocol)

缺省协议 = bearer token(核心 `TokenProtocol`)。换认证信封 = 实现
trait,构造时挂上;**协议只能交付待验 payload/mac,不能直接返回 Claims**:

```moonbit
struct PrefixProtocol {
  prefix : String
}

pub impl @moongard.AuthProtocol for PrefixProtocol with fn extract(
  self : PrefixProtocol,
  raw : String,
  typ : @moongard.TokenType,
) -> Result[@moongard.SignedPayload, @moongard.VerifyErr] {
  if !raw.has_prefix(self.prefix) {
    return Err(@moongard.VerifyErr::Malformed("missing protocol prefix"))
  }
  // 只剥信封前缀；内部仍委托默认 bearer 信封解包。
  let inner = @moongard.TokenProtocol::new()
  inner.extract(raw[self.prefix.length():].to_owned(), typ)
}
```

Guard 与 `refresh(..., protocol=...)` 随即把 `SignedPayload` 送入核心固定链:
`Verifier.verify(kid, payload, mac) → claims 解析 → iss/aud → 时间窗 →
typ 校验`。协议不能跳过或提前认定 Claims;`extract(raw, typ)` 同时覆盖
access 与 refresh。`extract` 为 `noraise`:预期失败返回
`Result[_, VerifyErr]`;panic/abort 属进程级失败,不转为 `GuardErr`。
`Verifier` 本身仍是可信实现;恶意实现可以自行放行,
框架不承诺阻止可信计算基主动作恶。

注意:协议在**构造期钉死**,不做运行时协商(降级攻击面)。换信封不改变
续命策略。

## 与回调方言的关系

`style/handler` 的 `DoorHandler` + `mount` 是本全形的**具象特例**
(主体 = sub 字符串,req/resp = Json,三回调即三钩子)。初级走方言,
需要泛型主体/自定义凭据型时下到本全形——语义完全同一。

## 测试建议

- 每段拒绝一罐(verify 拒/revoked/unresolved),断言 audit 行数与行序。
- 协议换挡一罐:自定义信封解出的签名有效则过，伪造 `kid/payload/mac`
  则拒;协议不能直接产出 Claims。
- 参考实作:`memstore/guard_test.mbt`(全链/短路/换挡齐全)。
