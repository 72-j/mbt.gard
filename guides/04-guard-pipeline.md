# 04 · 四段管线与 Guard 全形

Guard 是认证门的单构造点:三个钩子由你注入,协议与算法可换挡,四段
语义框架私产。本篇讲全形与高级用法。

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
  signer=signer,
  revocations=revocations,
  resolve=async fn(sub : String) -> User? { ... },      // None = 陌生人拒
  dispatch=async fn(u : User, req : Req) -> Resp { ... },
  audit=async fn(e : @moongard.AuditEvent) -> Unit { ... }, // 可省,省略 = 吞流
  protocol=my_protocol,                                   // 可省,省略 = bearer token
)
let resp = door.run(now_ms(), access_token, req)  // 泛型 TReq/TResp 任意
```

- 主体型 `TSubj` 泛型:你的 User/Session 结构直接用,框架不假设任何
  用户库(类型从 `resolve` 钩子推断,免 turbofish)。
- `audit` 不可失败:返回 `Unit`,写败是 sink 自己的事,管线不被拖死。
- 业务错误**不走** `GuardErr`——dispatch 的失败语义由你的 `Resp` 自己
  表达(如 `Result` 内嵌),框架只管认证拒。

## GuardErr 三形

| 错误 | 段 | 含义 |
|---|---|---|
| `Verify(VerifyErr)` | verify | 票不合法(过期/篡改/型错……内含细节) |
| `Revoked` | revocation | 票在吊销表(登出/紧急下线) |
| `Unresolved(sub)` | resolve | 主体装载失败(查无此人) |

## 认证信封换挡(AuthProtocol)

缺省协议 = bearer token(核心 `TokenProtocol`)。换认证信封 = 实现
trait,构造时挂上;**协议只能交付待验 payload/mac,不能直接返回 Claims**:

```moonbit
pub(open) trait AuthProtocol {
  async fn extract_access(
    self : Self,
    raw : String,
  ) -> Result[SignedPayload, VerifyErr]
}

// 例:自定义 "v2|token" 信封,只剥前缀并解出 payload/mac
pub impl AuthProtocol for PrefixProtocol with extract_access(self, raw) {
  let token = strip_v2_prefix(raw)
  decode_to_signed_payload(token) // SignedPayload{ payload, mac }
}
```

Guard 随即将 `SignedPayload` 送入核心固定链:`Signer.verify → claims
解析 → iss/aud → 时间窗 → typ == Access`。协议不能跳过或提前认定 Claims。
`Signer` 本身仍是可信实现;恶意 Signer 可以自行放行,框架不承诺阻止可信
计算基主动作恶。

注意:协议在**构造期钉死**,不做运行时协商(降级攻击面);refresh 旋转
不属于 `AuthProtocol`。换信封不改变续命策略。

## 与回调方言的关系

`style/handler` 的 `DoorHandler` + `mount` 是本全形的**具象特例**
(主体 = sub 字符串,req/resp = Json,三回调即三钩子)。初级走方言,
需要泛型主体/自定义凭据型时下到本全形——语义完全同一。

## 测试建议

- 每段拒绝一罐(verify 拒/revoked/unresolved),断言 audit 行数与行序。
- 协议换挡一罐:自定义协议下合法凭据过、非法凭据拒。
- 参考实作:`memstore/guard_test.mbt`(全链/短路/换挡齐全)。
