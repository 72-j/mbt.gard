# 03 · token 核与旋转

签发、校验与带门校验是纯函数；换发把原子账本操作委托给 async
`RefreshStore::rotate`。时间与熵全参数注入(核心零时钟零随机——测试
不睡不 mock,生产用真钟 + CSPRNG)。

## 线形

```
v1 "." base64url(kid) "." base64url(定序 JSON 载荷) "." base64url(mac)
载荷字段(定序):sub / sid / iss / aud / iat / exp / typ / jti
kid = 签发密钥标识;sid = 会话族号(与 refresh family_id 对齐,空串=非会话票)
```

- 线形对消费方是**黑盒字符串**——只该由 `issue` 产出、`verify` 消费,
  不要自己拼解。
- 线形长度上限 16KiB:超长票在 base64 解码前按 `Malformed` 拒。
- 载荷是 base64url 明文(只签名、不加密):claims 对持票方可读,勿放
  敏感数据。
- 核心校验序(mac 核 → 定型 → iss/aud → 时间窗)固定,任何一段拒即
  短路;`AuthProtocol` 只能解包，不能跳过它。mac 校验**先于**载荷解析,
  不可信字节不碰。

## 三式

```moonbit
// 签发:exp = now + (typ 对应的 ttl);jti 由你注入(CSPRNG)
// 返回 Result[Issued, IssueErr]:空 sub/jti 为 EmptySub / EmptyJti
let issued = match @moongard.issue(config, signer, now, "alice", @moongard.TokenType::Access, "jti-1") {
  Ok(issued) => issued
  Err(e) => // IssueErr:空标识或期限溢出 TimeOverflow
}

// 校验(任一 typ)
let r = @moongard.verify(config, signer, now, issued.token)

// 带门校验(业务门只收 access;refresh 门只收 refresh)
let r2 = @moongard.verify_for(config, signer, now, token, @moongard.TokenType::Access)
```

`verify` 系列接受 `&Verifier`(Hmac/Ed25519 实现同时可验签);`refresh` 为
async 函数(存储 trait 为 async + `Result`),并发正确性仍由 `rotate` 契约承载。
签发入口 `issue`/`issue_with_sid` 校验空 `sub`/`jti`/`sid`、期限 checked 拒绝
溢出并返回 `Result[_, IssueErr]`;`verify` 对空 `sub`/`jti` 按 `Malformed` 拒;
`issue_session` 返回 `Result[_, IssueSessionErr]`(独立 `SessionInputErr` 校验
空标识与 `access_jti == refresh_jti`,重复 refresh `jti` 经存储 `put` 返回
`IssueSessionErr::Store(StoreError::Conflict(_))`)。
claims 固定八字段(`sub/sid/iss/aud/iat/exp/typ/jti`),只读不透明值经稳定
访问器读取(`claims.sub()` 等),不内置 scopes/extra 扩展位。

严格一次性旋转:同一 refresh 票的并发刷新或响应丢失后原样重试会命中
`used` → `Replayed` 并撤全族。客户端必须串行化刷新;需要幂等重试的消费方
应在业务层按 `(old_jti, next_jti)` 做去重/结果回放:

```moonbit
// key = old_jti + "|" + next_jti;重试必须复用同一 next_jti
match cache.get("\{old_jti}|\{next_jti}") {
  Some(cached) => Ok(cached) // 上次已成功但响应丢失:直接回放
  None => // 未命中才调 refresh_session;成功结果写回 cache
}
```

可编译封装见 [snippets/snippets.mbt](../snippets/snippets.mbt) 的
`snippet_idempotent_refresh`。

## 时间窗与 drift

有效判定:`iat - now ≤ drift` 且 `now ≤ exp + drift`。默认
`allowed_drift = 5000ms`;时钟不同步的集群可放大:

```moonbit
let loose = match @moongard.GuardConfig::make(
  issuer="demo-iss", audience="demo-app",
  access_ttl_ms=60000L, refresh_ttl_ms=600000L,
  allowed_drift_ms=60000L,
) {
  Ok(config) => config
  Err(e) => // ConfigError
}
```

配置校验:`GuardConfig::make` 构造期拒绝空 issuer/audience、非正 TTL 与负
`allowed_drift_ms`(返回 `ConfigError`),不做运行期归一化。时间算术:签发/
换发期限 checked 加法,不可表示返回 `TimeOverflow`;verify 的 drift 比较、
清理与撤族期限饱和加法,不因回绕误拒/提前删除;`exp <= iat` 的票一律按
`Expired` 拒绝。

## 换发与旋转(会话续命)

access 短命、refresh 长命。access 过期后拿 refresh 换发,**旧 refresh
立即作废**,新 refresh 入同族:

```moonbit
match @moongard.refresh(config, signer, signer, store, now, refresh_token, next_jti) {
  Ok(r) => {
    // r.refresh:新 refresh 票;旧票消费与后继入账已由 store.rotate 原子完成
    // 新 access 必须用 issue_with_sid(..., r.family_id) 重绑会话族,
    // 否则 sid 为空,后续按族吊销覆盖不到它:
    // issue_with_sid(config, signer, now, r.sub, Access, 新 jti, r.family_id)
  }
  Err(@moongard.RefreshErr::NextCollision) => // next_jti 已占用,旧票未消费
  Err(@moongard.RefreshErr::Verify(@moongard.VerifyErr::Expired(_))) => // refresh 也过期了:回握手重登录
  Err(e) => // 其他拒
}
```

## 重放检测与撤全族

已 used 的 refresh 再次出现 = **被盗信号**。存储层的单次原子
`rotate` 在该分支内撤 refresh family——该族所有 refresh(含最新那张)
一并作废;多实例存储必须用事务、Lua 或等价 CAS 实现这一线性化语义:

```moonbit
match @moongard.refresh(config, signer, signer, store, now, old_token, "jti-new") {
  Err(@moongard.RefreshErr::Replayed(family)) => println("族 \{family} 已全撤")
  ...
}
```

登出/紧急下线同理:`store.revoke_family(family_id)` 一行走人。这里撤销的
是 refresh family;access 票的即时失效仍由独立 `RevocationStore` 管理。
> 换发后的新 access 仍须带同一族号:用 `issue_with_sid(config, signer, now,
> r.sub, @moongard.TokenType::Access, 新 jti, r.family_id)` 签发;若改用
> `issue(...)`,access 的 `sid` 为空,后续 `revoke_session`/
> `revoke_session_family` 与重放触发的按族吊销都覆盖不到它。

会话场景请用高层
`refresh_session(config, signer, verifier, store, revocations, now, token, next_jti)`:
底层委托同一个 `refresh`(不绑定第二个 Store);命中 `Replayed(family)` 时
强制调用 `revoke_session` 撤销该族 access 墓碑后再返回 `Replayed(family)`,
撤族存储失败返回 `RefreshErr::RevokeFailed(errors)`;空 `next_jti` 返回
`RefreshErr::Input(SessionInputErr::EmptyJti)`。

```moonbit
match @moongard.refresh_session(
  config, signer, signer, store, revocations, now, refresh_token, next_jti,
) {
  Ok(r) => // 正常换发:新 refresh 入同族;新 access 用 issue_with_sid(..., r.family_id) 重绑族号
  Err(@moongard.RefreshErr::Replayed(family)) => // refresh 族已撤,access 族也已强制吊销
  Err(@moongard.RefreshErr::RevokeFailed(errors)) => // 重放已确认但撤 access 族失败;可重试 revoke_session
  Err(e) => // 其他错误
}
```

登出/吊销用 `revoke_session`:要求 `family_id`/`access_jti` 非空(空标识返回
`RevokeSessionErr::Input(SessionInputErr::...)`,不伪装 `StoreError`);三项吊销
best-effort 全部尝试后聚合错误,已成功部分保持生效,可用同一参数幂等重试:

```moonbit
match @moongard.revoke_session(
  store, revocations, family_id, access_jti, expires_at,
) {
  Ok(_) => ()
  Err(@moongard.RevokeSessionErr::Failed(errors)) => // Array[StoreError]:按失败项重试
  Err(@moongard.RevokeSessionErr::Input(_)) => // 空 family_id/access_jti
}
```

只按族登出(不需要具体 access jti)用 `revoke_session_family`:

```moonbit
match @moongard.revoke_session_family(
  store, revocations, family_id, expires_at,
) {
  Ok(_) => ()
  Err(@moongard.RevokeSessionErr::Failed(errors)) => // 聚合刷新/access 族失败
  Err(@moongard.RevokeSessionErr::Input(_)) => // 空 family_id
}
```

> 账本清扫注意:memstore 应优先用
> `sweep_after(now, config.allowed_drift_ms)`，让记录活过 verify 的 drift
> 窗。只用 `sweep(now)` 会在漂移窗内把已用票清掉，使重放降级为
> `UnknownToken` 而不触发撤族。

## 错误面(token 核)

| 错误 | 含义 | 处置建议 |
|---|---|---|
| `Malformed(_)` | 线形/编码/定型败,或空 sub/jti | 不是本框架签的票或载荷缺标识,直接拒 |
| `BadMac` | 签名不符(篡改/异钥) | 安全事件,记审计 |
| `Expired(claims)` | 过期或 `exp <= iat` 畸形时间窗(带 claims 供审计) | access → 引导刷新;refresh → 回登录 |
| `NotYetValid(claims)` | 生效未到(未来票) | 查两端时钟 |
| `WrongIssuer / WrongAudience` | iss/aud 不配 | 多系统混用票,配置错了 |
| `IssueErr::EmptySub / EmptyJti / EmptySid` | 签发入参含空 sub/jti/sid | 检查调用方注入值(issue/issue_with_sid) |
| `IssueErr::TimeOverflow` | 签发期限 now+ttl 超出 Int64 | 检查注入的钟/TTL |
| `IssueErr::Store(StoreError)` | 入账失败(如 jti 已存在 `Conflict`) | 换 jti 重试/查存储;不覆盖原记录 |
| `IssueSessionErr::Input(SessionInputErr)` | issue_session 空 sub/jti/family_id 或同 jti | 检查调用方会话参数 |
| `IssueSessionErr::TimeOverflow` | issue_session 期限溢出 | 检查注入的钟/TTL |
| `IssueSessionErr::Store(StoreError)` | issue_session 入账失败(含 `Conflict`) | 换 jti 重试/查存储 |
| `RevokeSessionErr::Input(SessionInputErr)` | revoke_session/family 空 family_id 或空 access_jti | 检查调用方标识 |
| `RevokeSessionErr::Failed(errors)` | 吊销中部分失败(已成功项保留) | 用同一参数幂等重试 |
| `RefreshErr::Store(StoreError)` | 存储后端故障 | fail-closed;可重试/告警,勿吞 |
| `RefreshErr::Issue(IssueErr)` | 签发入参/后继 family_id 非法或期限溢出 | 检查注入的 jti/family/TTL |
| `RefreshErr::Input(SessionInputErr)` | refresh_session 空 next_jti 等会话输入非法 | 检查调用方参数 |
| `RefreshErr::RevokeFailed(errors)` | 重放时撤 access 族失败 | 吊销存储故障;可幂等重试 |
| `WrongType(claims)` | access/refresh 走错门 | 用 `verify_for` 钉死每扇门的 typ |

## 下一步

- 想把这套票装进四段门:[04 · 四段管线与 Guard 全形](04-guard-pipeline.md)
- 想换签名算法(HMAC → Ed25519 等):[05 · 换挡位](05-swap-points.md)
