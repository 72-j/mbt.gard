# MoonGard

Guardian 式认证管道框架(MoonBit):access/refresh 双 token 会话与
refresh token rotation(原子一次性换发 + 重用检测 + 令牌族撤销)及四段
分发管线(verify → revocation → resolve → dispatch,段段审计)。设计
借鉴 Elixir Guardian:refresh 旋转、时钟漂移容忍、段间纯值管线。

核心包零依赖:不内置传输、存储与密码学实现。算法藏在 `Signer` /
`Verifier` trait 后(参考实现绑定 mooncry);安全信道属 TLS 层
职责,不在本框架范围,token 由既有信道承载。

## 包结构

| 包 | 内容 |
|---|---|
| `thy1016/moongard` | token 核、会话助手与四段门 |
| `thy1016/moongard/memstore` | 内存账本(测试与单机用) |
| `thy1016/moongard/style/handler` | 回调方言(具名回调,免写 async) |
| `thy1016/moongard/adapter/mooncry` | 真加密面(HMAC-SHA256 / Ed25519) |
| `thy1016/moongard/conformance` | 存储协议 v1 跨实现一致性检查 `check_*` / `*_problems` |

**状态**:0.3.1。0.3.0 为 0.3 系列首次发布（存储 trait async+Result、
Signer/Verifier 拆分与线形 v1/kid、会话 sid 绑定、AuthProtocol 覆盖
refresh、Guard 不透明化与 hooks fail-closed、时间算术溢出收口、会话输入
错误与公开面收敛等破坏性重构）；0.3.1 补丁收口 conformance 问题列表 API、
0.2→0.3 升级清单、幂等刷新示例、文档族号绑定修正与测试数对账门。
0.x 实验期,API 仍可能随反馈调整;未经独立安全审计。安全报告与威胁模型见
[SECURITY.md](SECURITY.md)。设计决策表
(D-G1~D-G24)见 [spec.md](spec.md);注册表页:
[thy1016/moongard on mooncakes.io](https://mooncakes.io/docs/thy1016/moongard)。

## 特性

- **token 核**:双 token 签发/校验/带门校验,线形
  `v1.<kid>.<base64url(定序 JSON)>.<base64url(mac)>`;HMAC/Ed25519 等算法
  经 `Signer`/`Verifier` 换挡,`KeyRingVerifier` 支持旧钥/新钥并行宽限期;
  时间与熵全参数注入(核心零时钟零随机);签发返回 `Result[_, IssueErr]`,
  空 `sub`/`jti`/`sid` 显式拒且 `verify` 对空 `sub`/`jti` 统一按
  `Malformed` 拒;存储 `put` 重复 `jti` 返回 `StoreError::Conflict` 而非覆盖;
  签发期限 checked 拒绝溢出,校验/清理/撤族期限饱和不回绕。
- **claims**:固定字段 `sub/sid/iss/aud/iat/exp/typ/jti`,只读不透明值经稳定
  访问器读取;`sid` 绑定会话族(与 refresh family_id 对齐,空串表示非会话票);
  `exp <= iat` 等异常 fail-closed;`GuardConfig::make` 构造期校验 issuer/
  audience 非空、TTL 为正、allowed_drift_ms >= 0,不保留运行期归一化兜底。
- **旋转语义**:refresh 的消费、重放撤族与后继入账由
  `RefreshStore::rotate` 一次原子事务完成(async + `Result`);已用票再现
  判定为重放(reuse detection),整族 refresh 撤销;`next_jti` 已存在时
  零消费报 `NextCollision`;`sweep_after(now, grace_ms)` 覆盖 drift 窗口。
- **会话助手**:`issue_session` 一次签发绑 sid 的 access+refresh 并入账;
  `revoke_session_family` 只撤 refresh 族与对应 access 族墓碑(不伪造 access
  jti);`revoke_session` best-effort 完成三项吊销(撤 refresh 族 + 按族吊销
  access + 指定 jti)并聚合返回 `RevokeSessionErr::Failed(Array[StoreError])`,
  可幂等重试;`refresh_session` 在低层 `refresh` 之上,命中 `Replayed(family)`
  时强制撤销该族 refresh 与 access 墓碑。会话入口统一用独立
  `SessionInputErr` 与各自错误类型(`IssueSessionErr`/`RevokeSessionErr`)
  拒绝空 `sub`/`jti`/`family_id` 与 `access_jti == refresh_jti`(不伪装
  `StoreError`)。
- **四段门**:段段审计、拒绝短路带拒因;hooks 为 `noraise`,显式返回
  `Result[_, HookError]`(panic/abort 属进程级失败,不转成 `HookError`),
  resolve/dispatch/audit/存储任一失败都 fail-closed;错误分支审计同时失败时
  返回结构化双错误 `GuardErr::AuditFailed(GuardDualErr{primary, audit})`,
  不以 `Audit` 覆盖主因;
  `Guard` 字段不透明,只能经 `Guard::new` 构造;回调方言 / 标签钩子 /
  泛型钩子三种接入方式。
- **五个 trait 换挡位**:Signer、Verifier、AuthProtocol、RefreshStore、
  RevocationStore——`AuthProtocol` 按 `TokenType` 只把凭据解包为待验
  `SignedPayload`,access 与 refresh 均可换信封;核心仍固定执行验签、claims、
  时间窗与 typ 校验。`AuthProtocol::extract` 与两个存储 trait 的 async 方法
  均为 `noraise`,预期失败只走 `Result`。
- **预制回调与运行时换装**:名单准入、回声派工、审计三形现成;
  `FlexDoor` 不透明字段 + `swap_*` 运行时替换,即时生效。

## 安装

```bash
moon add thy1016/moongard@0.3.1
```

消费包 `moon.pkg` 按需添加 import:`thy1016/moongard`(`@moongard`),
及子包 `style/handler`(`@handler`)、`adapter/mooncry`(`@mooncry`)、
`memstore`(`@memstore`)、`conformance`(`@conformance`,适配器一致性检查)。

## 快速上手

分步文档见 `guides/`:入门[五分钟上一门](guides/01-getting-started.md)、[门房回调](guides/02-handler-callbacks.md);进阶[token 核与旋转](guides/03-token-core.md)、[四段管线](guides/04-guard-pipeline.md)、[换挡位与 adapter](guides/05-swap-points.md)。
完整可编译片段见 `snippets/snippets.mbt`。

### 签发与校验(token 核)

```moonbit
let config = match @moongard.GuardConfig::make(
  issuer="demo-iss",
  audience="demo-app",
  access_ttl_ms=60000L,
  refresh_ttl_ms=600000L,
) {
  Ok(config) => config
  Err(e) => // ConfigError:空 issuer/audience、非正 TTL 或负 drift
}
let signer = @mooncry.HmacSha256Signer::new(session_key)
// 签发:时间与熵(jti)由调用方注入;登录建议用 issue_session(见下)
// 签发返回 Result:空 sub/jti 为 IssueErr::EmptySub / EmptyJti
let access = match @moongard.issue(config, signer, now, "alice", @moongard.TokenType::Access, jti_a) {
  Ok(token) => token
  Err(e) => // 入参非法,拒绝签发
}
// 仅演示 token 核:此 refresh 票无 sid 且未入 RefreshStore,不能用于 refresh;
// 完整会话(双票+入账)请直接看下方 issue_session。
let _refresh = match @moongard.issue(config, signer, now, "alice", @moongard.TokenType::Refresh, jti_r) {
  Ok(token) => token
  Err(e) => // 同上
}
// 业务门:typ 不对即拒
match @moongard.verify_for(config, signer, now, access.token, @moongard.TokenType::Access) {
  Ok(claims) => // claims.sub() / claims.sid()(只读访问器)
  Err(e) => // 拒因:过期/签名不符/型不符……
}
```

### 登录会话与吊销

```moonbit
let s = match @moongard.issue_session(
  config, signer, store, now, "alice", family_id, access_jti, refresh_jti,
) {
  Ok(s) => s
  Err(e) => // IssueSessionErr:Input(空/同 jti) · TimeOverflow · Store(StoreError)
}
// s.access / s.refresh 均带 sid=family_id,refresh 记录已入账
match @moongard.revoke_session(store, revocations, family_id, access_jti, expires_at) {
  Ok(_) => ()
  Err(e) => // RevokeSessionErr::Failed(errors):三项均已尝试;可幂等重试
}
// 只需按族登出(无需具体 access jti):revoke_session_family(store, revocations, family_id, expires_at)
```

### 多钥轮换(KeyRing)

```moonbit
let old_key = @mooncry.HmacSha256Signer::with_kid(old_key_bytes, "k-old")
let new_key = @mooncry.HmacSha256Signer::with_kid(new_key_bytes, "k-new")
let ring = @moongard.KeyRingVerifier::new([
  ("k-old", old_key),
  ("k-new", new_key),
])
// 签发切 new_key;旧钥在宽限期内保留,过期后从 ring 移除
```

### 四段门(三种接入方式)

方式一,回调方言:实现三个具名回调,`mount` 即得一门;主体即 sub,
req/resp 走 Json,全程不写 async:

```moonbit
pub impl @handler.DoorHandler for MyDoor with fn admit(self : MyDoor, sub : String) -> Bool { ... }
pub impl @handler.DoorHandler for MyDoor with fn dispatch(self : MyDoor, sub : String, req : Json) -> Json { ... }
pub impl @handler.DoorHandler for MyDoor with fn audit(self : MyDoor, e : @moongard.AuditEvent) -> Unit { ... }

let door = @handler.mount(config=config, verifier=verifier,
                          revocations=revocations, handler=my_door)
let resp = door.run(now, access_token, req)
```

方式二,标签钩子:hooks 显式返回 `Result[_, HookError]`,audit 可省
(省略即吞流):

```moonbit
let door = @moongard.Guard::new(
  config=config, verifier=verifier, revocations=revocations,
  resolve=async fn(sub : String) -> Result[User?, @moongard.HookError] noraise {
    Ok(load_user(sub)) // Err(HookError::Failed(...)) = fail-closed
  },
  dispatch=async fn(u : User, req : Req) -> Result[Resp, @moongard.HookError] noraise {
    Ok(handle(u, req))
  },
)
```

方式三,挂审计与认证信封换挡:每段落一行审计事件;`protocol=` 可换
凭据解包协议(缺省 bearer token),`extract(raw, typ)` 同时覆盖 access 与
refresh,输出仍由核心固定验签:

```moonbit
let door = @moongard.Guard::new(
  config=config, verifier=verifier, revocations=revocations,
  resolve=..., dispatch=...,
  audit=async fn(e : @moongard.AuditEvent) -> Result[Unit, @moongard.HookError] noraise {
    log(e)
    Ok(())
  },
  protocol=my_protocol,
)
```

钩子体无异步操作时写普通 `fn`(避免 `unused_async`),需要 await 时写
`async fn ... noraise`。钩子预期失败只走 `Result[_, HookError]`;panic/abort
属进程级失败,不会转成可恢复的 `HookError`。

### 换发与旋转

```moonbit
match @moongard.refresh(config, signer, signer, store, now, refresh_token, next_jti) {
  Ok(r) => // 新 refresh 到手(sid 继承 family);新 access 用 issue_with_sid(..., r.family_id) 重绑族号
  Err(@moongard.RefreshErr::Replayed(family)) => // 重放:refresh 全族已自动作废
  Err(@moongard.RefreshErr::Store(_)) => // 存储故障:fail-closed,可重试/告警
  Err(@moongard.RefreshErr::Verify(@moongard.VerifyErr::Expired(_))) => // 转登录,重新认证
  ...
}
```

`refresh` 为 async 函数(存储 trait 为 async + `Result`)。

会话场景可用高层 `refresh_session(config, signer, verifier, store, revocations,
now, token, next_jti, protocol?)`:底层委托同一个 `refresh`(不绑定第二个
Store);命中 `Replayed(family)` 时强制调用 `revoke_session` 撤销该族 access
墓碑,再返回 `Replayed(family)`;撤族存储失败返回
`RefreshErr::RevokeFailed(errors)`。低层 `refresh` 仍只撤 refresh 族。

### 预制回调与运行时换装

```moonbit
let handler = @handler.FlexDoor::demo(allow=["alice"], prefix="[admin] ")
// 运行时替换,已挂门即时生效:
handler.swap_admit(admit=@handler.admit_none())   // 紧急停门
handler.swap_admit(admit=@handler.admit_allowlist(allow=["alice", "carol"]))
handler.swap_audit(audit=@handler.audit_collector(log=lines))
```

`@handler` 提供七个预制工厂:`admit_allowlist` / `admit_all` /
`admit_none` / `dispatch_echo` / `audit_println` / `audit_silent` /
`audit_collector`。

### 示例

四个可运行示例:

```bash
moon run examples/walkthrough          # 全链六幕:登录/门/旋转/重放撤族(含 access)/篡改拒
moon run examples/session_lifecycle    # 会话一生五幕:登录→过期→低层 refresh 换发→登出
moon run examples/handler_demo         # 回调方言三幕
moon run examples/signer_swap          # 换 verify 算法三幕(HMAC-SHA512/CMAC/Ed25519)
```

## API 总览

| 入口(`@moongard`) | 作用 |
|---|---|
| `GuardConfig::make(issuer~, audience~, access_ttl_ms~, refresh_ttl_ms~, allowed_drift_ms?)` | 配置校验构造(Result[GuardConfig, ConfigError];drift 默认 5000ms) |
| `issue(config, signer, now, sub, typ, jti)` | 纯签发不入账(Result;空 sub/jti 拒、期限溢出 TimeOverflow,sid 空);会话登录用 `issue_session` |
| `issue_with_sid(config, signer, now, sub, typ, jti, sid)` | 签发并绑定会话族号(空 sid 拒) |
| `issue_session(config, signer, store, now, sub, family_id, access_jti, refresh_jti)` | async 登录:双票 + 入账(Result[_, IssueSessionErr]) |
| `revoke_session(store, revocations, family_id, access_jti, expires_at)` | async 登出:要求标识非空,三项 best-effort,错误聚合(Result[Unit, RevokeSessionErr]) |
| `revoke_session_family(refresh_store, revocations, family_id, expires_at)` | async 族登出:只撤 refresh/access 族,不涉及具体 access jti |
| `verify(config, verifier, now, token)` | 校验(任一 typ) |
| `verify_for(config, verifier, now, token, typ)` | 带门校验 |
| `refresh(config, signer, verifier, store, now, token, next_jti, protocol?)` | async 换发(旋转 + 重放撤 refresh 全族) |
| `refresh_session(config, signer, verifier, store, revocations, now, token, next_jti, protocol?)` | async 会话换发:重放时强制撤 access 族,空 next_jti Input |
| `Guard::new(config~, verifier~, revocations~, resolve~, dispatch~, audit?, protocol?)` | 四段门单构造点 |
| `Guard::run(now, token, req)` | 过门 |
| `KeyRingVerifier::new(keys)` | 多钥校验环(旧钥/新钥宽限;不可变快照) |
| trait 五位 | `Signer` `Verifier` `RefreshStore` `RevocationStore` `AuthProtocol` |
| `Claims::sub()/sid()/iss()/aud()/iat()/exp()/typ()/jti()` | Claims 只读访问器 |
| `AuditEvent::stage()/sub()/jti()/ok()/detail()` | 审计事件只读访问器 |
| `GuardConfig::issuer()/audience()/allowed_drift_ms()/access_ttl_ms()/refresh_ttl_ms()` | 配置只读访问器 |

| 入口(`@handler`) | 作用 |
|---|---|
| `DoorHandler`(admit/dispatch/audit)+ `mount(...)` | 回调方言接线 |
| `admit_allowlist` / `admit_all` / `admit_none` | 预制准入 |
| `dispatch_echo` | 预制派工 |
| `audit_println` / `audit_silent` / `audit_collector` | 预制审计 |
| `FlexDoor::new / demo` + `swap_admit / swap_dispatch / swap_audit` | 运行时换装 |

| 入口(`@mooncry` / `@memstore`) | 作用 |
|---|---|
| `HmacSha256Signer::new(key)` / `with_kid(key, kid)` | HMAC 签名+验签 |
| `Ed25519Signer::new(seed)` / `Ed25519Signer::with_kid` | Ed25519 签名(+验签) |
| `Ed25519Verifier::new(public)` / `with_kid(public, kid)` | Ed25519 纯验签器 |
| `MemRefreshStore::new / sweep / sweep_after` | 单进程内存参考账本(async trait;put 重复 jti 返回 Conflict;内部表私有) |
| `MemRevocationStore::new / sweep` | 单进程内存吊销表(async trait;内部墓碑私有) |

| 入口(`@conformance`) | 作用 |
|---|---|
| `check_refresh_store_v1(store, prefix)` / `check_revocation_store_v1(revocations, prefix)` | 存储协议 v1 跨实现一致性检查（有违约即 abort） |
| `refresh_store_v1_problems(store, prefix)` / `revocation_store_v1_problems(revocations, prefix)` | 收集全部违约项不 abort（返回 `Array[String]`） |

## 错误面

```
VerifyErr   Malformed(线形/编码/定型败,含空 sub/jti) · BadMac(签名/kid 不符或篡改)
            · Expired(claims;含 exp<=iat) · NotYetValid(claims)
            · WrongIssuer(claims) · WrongAudience(claims) · WrongType(claims)
ConfigError EmptyIssuer · EmptyAudience · NonPositiveAccessTtl
            · NonPositiveRefreshTtl · NegativeAllowedDrift
StoreError  Backend(message)(存储故障;核心一律 fail-closed)
            · Conflict(message)(键已存在;put 不覆盖)
IssueErr    EmptySub · EmptyJti · EmptySid · TimeOverflow · Store(StoreError)
SessionInputErr  EmptySub · EmptyJti · EmptyFamilyId · SameJti
IssueSessionErr  Input(SessionInputErr) · TimeOverflow · Store(StoreError)
RevokeSessionErr  Input(SessionInputErr) · Failed(Array[StoreError])
HookError   Failed(message)(resolve/dispatch/audit 钩子失败;hooks 为 noraise,
            panic/abort 属进程级失败,不作为 HookError;fail-closed)
RefreshErr  Verify(内含 VerifyErr;Expired = 重新认证信号)
            · UnknownToken(mac 过但账本无记录) · Replayed(family)(已撤族)
            · Revoked(claims) · NextCollision(后继 jti 已存在,零消费)
            · Store(StoreError) · Issue(IssueErr)(签发入参/后继字段非法/期限溢出)
            · Input(SessionInputErr)(会话入口输入非法)
            · RevokeFailed(Array[StoreError])(重放时撤 access 族失败)
GuardErr    Verify(内含) · Revoked(含族吊销) · Unresolved(sub)
            · Store(StoreError) · Resolve(HookError) · Dispatch(HookError)
            · Audit(HookError)(仅审计失败) · AuditFailed(GuardDualErr{primary, audit})
```

语义五条:核心面全 `Result`/`Option` 化,无 abort 无 trap;hooks、协议与
存储扩展点及公开 async API 均为 `noraise`,预期失败只走 `Result`
(panic/abort 属进程级失败);mac 校验前
的错误不携带载荷,mac 后的错误携带 claims 供审计;拒绝一律无 oracle;
存储/钩子/审计失败一律 fail-closed;审计与主因同时失败经 `GuardDualErr`
保留两者;`revoke_session`/`revoke_session_family` 尽力完成全部吊销并聚合
成 `RevokeSessionErr`,便于幂等重试。

## 设计边界

四段顺序与拒绝短路固定。默认 bearer 校验由核心固定链完成；开放
`AuthProtocol` 只能把外部凭据解包为未认证的 `SignedPayload`，不能直接
返回 Claims。`Signer` / `Verifier` 与存储实现仍是可信计算基——恶意
plugin 可以自行放行，文档承诺限定为“协议不能跳过核心验证链”。

`Claims` / `AuditEvent` 为只读不透明值（字符串访问器返回稳定 `String`）；
`GuardConfig` 只能经校验构造。

| 扩展点 | 形 |
|---|---|
| `Signer` / `Verifier` / `AuthProtocol`(算法/信封协议面) | trait |
| `RefreshStore` / `RevocationStore`(存储协议 v1,多式共享状态,async + Result) | trait |
| `resolve` / `dispatch` / `audit`(单钩子,Result + HookError) | 闭包 |
| TTL / drift / issuer / audience | 校验构造配置(`GuardConfig::make` → `Result`) |
| 核心验证序、Claims 形状、typ 门、refresh 原子消费语义 | **钉死** |

已知边界(0.x):核心不提供加密/解密 trait 或占位类型，也未把加密接入
认证/refresh 主链；低层 `refresh` 重放只撤 refresh family(不绑定第二个
存储)，access 的即时失效由 `RevocationStore`(含按 sid 的族吊销)与
`revoke_session`/`revoke_session_family` 管理——高层 `refresh_session` 会在
重放分支强制撤 access 族，直接用低层 `refresh` 的消费方须自行调用；
`revoke_session` 为 best-effort，三项均尝试并聚合返回，可用同一参数幂等
重试。存储协议 v1 规范与 `conformance` 跨实现检查钉住适配器契约。G 边界:
`Mem*Store` 定位为单进程参考实现，不是跨线程生产存储(核心不引入锁)；
记录加密与 rekey 归持久化适配器(后续按真实需求定型 `key_id`/`version`
封装)，核心不内置半套加密协议；`KeyRingVerifier` 保持不可变快照，动态
换钥由适配器原子替换引用，核心不引入可变密钥环。CMAC 未随
`adapter/mooncry` 出厂(`signer_swap` 内自行封装),Ed25519 已出厂。
另外:refresh 无内置审计回调(消费方按错误分支自行审计);Claims 固定字段
不内置 scopes/extra 扩展位;严格一次性旋转要求客户端串行化刷新(并发刷新/
原样重试会触发整族撤销,幂等重试需消费方在业务层实现)。未经独立安全审计
——公网部署请配合信道层 PFS 并自行评审。

## 测试与验证

```bash
moon test --target native        # 125 项测试
```

覆盖 token 核线形/转义/整数边界、签发入参校验、旋转与账本、重复 jti 冲突、
会话族吊销与撤族聚合、refresh_session 重放撤 access 族与低层 refresh 边界、
四段管线与
钩子 noraise/fail-closed、回调方言与换装;含 RFC 4231 HMAC 已知答案向量与
Ed25519 负向测试与存储协议 v1 跨实现一致性检查。四个示例即文档,可直接运行
(`moon run examples/<名称> --target native`)。
文档核心用法另有编译门包 `snippets/`(随 `moon check --deny-warn` 检查);
钩子体无异步操作时写 `fn`(避免 unused_async),需要 await 时写
`async fn ... noraise`。README 测试数与 `moon test` 实际总数的对账由
`ci/test-count-check.sh` 在 CI 静态门执行。

## 许可证

Apache-2.0。
