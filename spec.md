# MoonGard spec —— 协议形态与演进锚

Guardian 式认证管道框架。本卷 = 协议形态定谳 + 升级演进锚:每个可换维度
钉一条**不变式**,升级换内脏不破消费方。

## 一、两层切分(D-G7)

| 层 | 职责 | 住处 |
|---|---|---|
| token 面 | 谁能干什么到什么时候:签发/校验/刷新/旋转 | **本仓** |
| 信道面 | 字节怎么保密过网:PSK-CR 握手 + HKDF + AEAD seq-IV + 滑窗 | moonkcp secchan,**永不进本仓** |

不变式:token 走信道传,信道无需解析 token 内容;两层各自独立可换。
注意 token 载荷只是 base64url 明文编码(框架只保完整性、不保机密性),
不要把敏感数据放进 claims。

## 二、token 面协议形态(G0 已落)

- bearer 双 token 会话:access(业务门)/ refresh(换发门);refresh 的旧票
  消费、重放撤族、后继碰撞检查与新记录入账由存储层单次原子 `rotate`
  完成,已用再现 = 重放,整族 refresh 撤销(D-G3)。
- 线形 = `v1.<kid>.<payload>.<mac>` 四段无垫 base64url;payload 为定序 JSON
  claims(`sub/sid/iss/aud/iat/exp/typ/jti`),`kid` 为密钥标识。
- 签发入口 `issue`/`issue_with_sid` 返回 `Result[_, IssueErr]`、`issue_session`
  返回 `Result[_, IssueSessionErr]`、`revoke_session`/`revoke_session_family`
  返回 `Result[_, RevokeSessionErr]`;统一校验空 `sub`/`jti`/`sid`/`family_id` 与
  `access_jti == refresh_jti`(独立 `SessionInputErr`,不伪装 `StoreError`);
  `verify` 对空 `sub`/`jti` 统一按 `Malformed` 拒;存储 `put` 对已存在 `jti`
  返回 `StoreError::Conflict`,不静默覆盖。
- `GuardConfig::make` 返回 `Result[GuardConfig, ConfigError]`,构造期校验
  issuer/audience 非空、TTL > 0、allowed_drift_ms >= 0;核心不做运行期归一化。
- 时间算术:签发/换发做 checked 加法,不可表示返回 `TimeOverflow`;verify 的
  drift 比较、sweep_after 清理与撤族期限用饱和加法,溢出不回绕/不早删。
- `Claims`/`AuditEvent` 为只读不透明值(稳定访问器读取,字符串访问器返回
  `String`);`GuardConfig` 只能经校验构造;存储协议对象(`RefreshRecord` 等)
  作为**存储协议 v1** 契约维护(版本号不进对象)。
- 默认 bearer 校验序:版本/分段 → 解码 → `Verifier.verify(kid,payload,mac)`
  → 定型(含空 sub/jti 拒) → iss/aud → 时间窗(漂移界),拒绝短路带原因。开放 `AuthProtocol`
  只能按 `TokenType` 把外部凭据解包为 `SignedPayload`;核心随后固定执行同一
  验签与 claims 链(D-G10),access 与 refresh 同走该口。`AuthProtocol::extract`
  与存储 trait 方法均为 `noraise`,预期失败走 `Result`。

不变式:外层信封可通过 `AuthProtocol` 换挡(JWT/COSE/二进制包装)，
但最终必须交回核心认可的 `payload + mac`;claims JSON 与核心验证链固定。
`Issued.token : String` 对消费方仍是黑盒。

## 三、签名算法(G3 定谳)

签发与验签面拆分为 `Signer`(key_id/sign)与 `Verifier`(verify(kid,...));
算法落 **HMAC-SHA256**(对称)或 **Ed25519**(非对称,可分发验签),实现住
adapter/mooncry(D-G6)。现阶段出厂实现含 `HmacSha256Signer`、
`Ed25519Signer`/`Ed25519Verifier`(纯验签器);核心不提供加密 trait 或占位类型;
`KeyRingVerifier` 支持新旧 kid 并行宽限轮换,是不可变快照(动态换钥由适配器
原子替换引用,核心不提供可变密钥环)。

不变式:换算法 = 换 adapter 包,核心与消费方零改;换算法 ≠ 关校验。

## 四、慢哈希律(D-G16)

**PBKDF2 / Argon2 是口令拉伸器,永不进 token 校验路**——校验是每请求
高频路径,慢哈希放那里 = 每请求白交税 + 自我 DoS。校验路只有
mac + 时间窗 + iss/aud,快是特性。

合法落点三个,全在框架外:

| 口子 | 用法 | 归属 |
|---|---|---|
| PSK 伸展 | 管理员口令 → Argon2/PBKDF2 → 信道 PSK 种子(启动期一次性) | moonkcp secchan / A0,mooncry 直调 |
| 口令存储 | Argon2id 落库 | 存储侧;现状 CouchDB `_users` 自带 PBKDF2,不做 |
| 静态加密 | refresh 族谱落盘加密(若将来需要) | 消费方 |

依赖账:mooncry 全有(PBKDF2/scrypt/Argon2),零新增依赖。真到要进框架
那天,唯一路径 = 照 `Signer` 模式立 `PasswordHasher` trait + argon2
adapter(D-G6 同构)——YAGNI,不预铺。

## 五、信道认证的取舍(在位/备位;详表 = moonkcp `.mingspace/secchan_ming.md` §七)

| 位 | 方式 | 取舍 |
|---|---|---|
| **在位** | PSK-CR(三消息挑战应答,双向互认) | 无 PFS——内网/白名单/PSK 可控分发够用;先通不卡工期 |
| **备位·主** | Noise IKpsk2(X25519 临时 DH + psk2 互认 + 服务端静态公钥钉死) | 有 PFS + 免 MITM——公网运维必选;A2 触发时评审上座 |
| **备位·族** | Noise NK/KK/XX、Ed25519 签名挑战、TLS 1.3/mTLS、ML-KEM 混合 | 按需触发:客户端匿名走 NK;身份不预分发走 XX;已有 PKI 走 TLS;抗量子远期 |

取舍三问:**在哪**(内网 A 够/公网 PFS 必选)、**能预置什么**(PSK 可安全
分发走 A,只能发公钥走 IK/NK,都不能走 XX)、**PFS 要不要**(内容价值期
长于 PSK 泄露窗口则必须)。两条红线:协议构造期钉死禁在线协商(降级面);
白名单场景双向互认是底线。

不变式:握手可插拔——`SessionKeys` 是唯一交换物,换挡 = 换 Handshake
实现,记录层与上层零改(D-S1)。

## 六、存储协议 v1(RefreshStore / RevocationStore)

核心与存储适配器间的语义契约定名为 **存储协议 v1**。不把 `protocol_version`
字段塞进 `RefreshRecord`/`RotateOutcome`：版本号无法单独证明原子性，且
序列化编码属于具体存储适配器；适配器自有 Redis/CouchDB 线格式单独带
`schema_version`。版本演进与不兼容变更以本表与一致性检查为准。

### RefreshStore v1 字段不变式

| 对象/操作 | 不变式 |
|---|---|
| `RefreshRecord` | 字段 `family_id`/`sub`/`issued_at`/`expires_at`/`used`/`revoked`；`used=true` 表示已消费（再现即重放），`revoked=true` 表示族已撤 |
| `put(jti, record)` | 新键写入并返回 `Ok`；已存在 `jti` 返回 `StoreError::Conflict` 且不覆盖原记录 |
| `get(jti)` | 返回写入记录原样；未知 `jti` 返回 `Ok(None)`；存储故障返回 `Err(StoreError)` |
| `rotate(old,next,ia,ea)` | 一次线性化操作：`Missing`(无旧记录) / `Revoked(observed)`(旧记录已撤，不写后继) / `Replayed(family)`(旧票 `used=true`，撤同族全部 refresh) / `NextCollision`(后继已存在，零消费零覆盖) / `Rotated(successor)`(旧票 `used=true`，后继写入 `next_jti`，`family_id`/`sub` 继承旧记录，`used=false`/`revoked=false`，`issued_at`/`expires_at` 等于入参且与 `get(next_jti)` 逐字段一致) |
| `revoke_family(family)` | 撤销该族全部记录并返回 `Ok`；不得影响其他族 |

### RevocationStore v1 字段不变式

| 对象/操作 | 不变式 |
|---|---|
| `revoked(jti, now)` | 存在 jti 墓碑且 `now <= expires_at` 返回 `true`；无墓碑或过期返回 `false` |
| `revoke(jti, expires_at)` | 写入/重写 jti 墓碑期限，幂等返回 `Ok` |
| `family_revoked(family, now)` | 存在族墓碑且 `now <= expires_at` 返回 `true`；无墓碑或过期返回 `false` |
| `revoke_family(family, expires_at)` | 写入/重写族墓碑期限，幂等返回 `Ok`；不得写同键 jti 墓碑 |

所有存储 trait 方法均为 `async + noraise + Result[_, StoreError]`。跨实现一致性
测试住在 `conformance/`：任何适配器可用 `&RefreshStore` / `&RevocationStore`
运行 `check_refresh_store_v1` / `check_revocation_store_v1`（首错 abort），
或 `refresh_store_v1_problems` / `revocation_store_v1_problems` 一次收集全部
违约项；仓库测试对 `MemRefreshStore` / `MemRevocationStore` 执行同一套检查。`rotate` 返回的
`Rotated` 后继必须继承旧 `family_id`/`sub`；核心会复核非空，且 `sub` 须与已验签
claims 的 `sub` 一致——存储违约返回空值或他主体 `sub`，按
`RefreshErr::Issue(EmptySid/EmptySub)` 拒绝（此时 `rotate` 已执行、旧票已消费，
fail-closed）。`family_id` 只复核非空、不与旧票 `sid` 比对：低层 `issue()` 票
`sid` 为空配带族账本是受支持路径，后继以记录族号为准。

## 七、演进锚点总表

| 维度 | 现状 | 升级形 | 不变式 |
|---|---|---|---|
| 外信封格式 | bearer `v1.<kid>.<payload>.<mac>` | JWT / COSE / 二进制包装经 AuthProtocol `extract(raw, typ)` 解包(access/refresh 通用) | 仍交 SignedPayload;核心 claims 与验证链固定 |
| 签名算法 | **已落:HMAC-SHA256 + Ed25519**(adapter/mooncry,RFC 4231 KAT 过 trait);`Signer`/`Verifier` 拆分 + `KeyRingVerifier` | 后量子 ↔ 多钥环扩展 | `Signer`/`Verifier` trait 即接口 |
| 存储 | G1 memstore 已落(单进程参考实现,内部表私有;族谱+吊销表+sweep_after,TTL 墓碑);`RefreshStore`/`RevocationStore` 全 async + `noraise` + `Result[_,StoreError]`,fail-closed;`put` 重复 jti 报 `Conflict` 不覆盖;契约定名**存储协议 v1**(§六),`conformance` 包提供跨实现一致性检查 | CouchDB / redis 以事务、Lua 或等价 CAS 实现同一线性化契约;记录加密/rekey 归持久化适配器(核心不提供占位,待真实需求再定型 key_id/version 封装) | `RefreshStore`/`RevocationStore` trait(存储协议 v1) |
| 会话 | `Claims.sid` 绑 family(Claims 只读不透明,访问器读取);`issue_session`(错误 `IssueSessionErr`)/`revoke_session`/`revoke_session_family`(best-effort 聚合 `RevokeSessionErr::Failed`,独立 `SessionInputErr` 校验空标识)/`refresh_session`(重放强制撤 access 族);Guard 吊销核支持按族 | 多会话管理扩展 | 低层 `refresh` 只撤 refresh 族;access 靠 `RevocationStore` 族墓碑 |
| **管线** | **G2 runner 已落**(Guard[TSubj,TReq,TResp] 四段:verify→revocation→resolve→dispatch,段段审计;Guard/FlexDoor 字段不透明;hooks 为 `noraise` 且返回 `Result[_,HookError]` fail-closed;`Guard::run` 等公开 async API 同为 `noraise`;错误分支双失败返回 `GuardErr::AuditFailed(GuardDualErr{primary,audit})`) | 段增删/审计分流 | 段间纯值;AuthProtocol 只解包;核心固定验签与 claims;拒绝短路带原因 |
| 信道 | **在位 PSK-CR(已通);备位 Noise IKpsk2(A2 评审上座)** | NK/KK/XX/签名挑战/TLS/ML-KEM 按需 | 信道永不在本仓;SessionKeys 唯一交换物 |
| 口令拉伸 | 框架外 | `PasswordHasher` trait(触发才立) | 慢哈希不进校验路 |
| hooks 异步色 | async fn 型零 import;hooks 为 `noraise` 且显式 `Result[_,HookError]` fail-closed(panic/abort 属进程级失败) | 段级错误策略扩展 | 核心零依赖 |
| 会话认证协议 | **AuthProtocol trait 已落**(TokenProtocol 缺省;`extract(raw, typ)`;`protocol?` 可选举参;refresh 同口) | 自定义信封 = 新解码 impl | 协议不能直接产出 Claims;核心验证链与短路固定 |

## 附录、设计决策表(D-G1~D-G24;公开版)

| # | 裁定 |
|---|---|
| D-G1 | 核心包零外部依赖:transport / storage / crypto-impl 三不进;依赖只在 adapter 与消费方 |
| D-G2 | 时间注入纯函数化:`now : Int64` 参数进,核心不读钟 |
| D-G3 | refresh 旋转由存储层单次原子 `rotate` 完成:旧票消费、重放撤 refresh family、后继碰撞与新记录入账不可拆分;`next_jti` 冲突零消费 |
| D-G4 | 四段管线 verify→revocation→resolve→dispatch,段段审计,段间纯值,拒绝短路带原因 |
| D-G5 | `GuardConfig::make` 构造期校验(issuer/audience 非空、TTL>0、allowed_drift_ms>=0)并返回 `Result[_, ConfigError]`;drift 默认 5000ms,无全局无环境变量 |
| D-G6 | Signer/Verifier trait 在核心,实现在 adapter/mooncry;核心不 import mooncry;核心不提供加密 trait 或占位类型 |
| D-G7 | 安全信道(PSK-CR / HKDF / GCM seq-IV / 滑窗)不进本框架,住 moonkcp secchan |
| D-G8 | 文档律:moduledoc 即教程,示例内嵌可跑形 |
| D-G9 | 模块名 moongard(MoonGard),Apache-2.0;受众 = 所有需要在 MoonBit 里做认证的服务作者 |
| D-G10 | 扩展面三档:多式有状态 = trait、单钩子 = 闭包、验签/claims 链 = 核心固定；AuthProtocol 按 typ 仅解包成 SignedPayload，不得直接认领 Claims |
| D-G11 | audit 钩子显式 `Result[Unit, HookError]`,hooks 统一走 `noraise` + `Result` 错误通道,失败即 fail-closed;error 分支审计同时失败返回 `GuardErr::AuditFailed(GuardDualErr{primary, audit})` 保留主因;panic/abort 属进程级失败,不转为 `HookError` |
| D-G12 | hooks 全 async 型(案 A 定谳):async fn 型语言级,零 import 可写字段/定义/传参直调;async trait 方法已证——核心保零依赖 |
| D-G13 | Guard 单构造点收拢全部钩子:消费方一处组装,不零散传参 |
| D-G14 | 加密供应商维持 mooncry;experimental_crypto 为补件库(getrandom/noise 按子包取用);moonvault 经评审否决 |
| D-G15 | 熵源分层:核心零随机(jti/盐参数注入);消费侧熵源候选 = experimental_crypto/getrandom(mooncry 无随机面已核) |
| D-G16 | 慢哈希律:PBKDF2/Argon2 永不进 token 校验路(校验高频,快是特性);合法落点全框架外——PSK 伸展(信道层)/口令存储(存储侧)/静态加密(消费方) |
| D-G17 | 初级方言:Guard::new 全标签实参 + audit 可省(省略 = 吞流 no-op);泛型从内联钩子推断,免 turbofish |
| D-G18 | style 廊:每目录 = 一家方言的活代码包(型 = 核心正门,方言 = 侧门);首录 style/handler——DoorHandler 三具名回调 + mount 接线 |
| D-G19 | 会话认证信封位走 trait 非 enum:AuthProtocol + TokenProtocol 缺省，`extract(raw, typ)` noraise + `protocol?` 可选举参；协议只交 SignedPayload，核心固定验签/claims/typ；构造期钉死禁在线协商 |
| D-G20 | 柔性规程四分法:部署期换算法 → trait;运行期换行为 → 回调(热换走 swap 形);部署期调数值 → 字段配置;安全语义/线形/封闭枚举 → 钉死并写明 |
| D-G21 | 时间算术:签发/换发期限 checked 加法,不可表示返回 `TimeOverflow`;verify 的 drift 比较、sweep_after 清理与撤族期限饱和加法,溢出不回绕/不提前删除 |
| D-G22 | 标识不变量:verify 统一按 `Malformed` 拒绝空 sub/jti(旧票与自定义协议同门);会话入口用独立 `SessionInputErr` 与拆分后的 `IssueSessionErr`/`RevokeSessionErr` 校验空标识与同 jti,不伪装 `StoreError` |
| D-G23 | 0.x 边界:Mem*Store 单进程参考实现(非跨线程生产存储,核心不引入锁);加密/rekey 归持久化适配器(核心不提供加密 trait 或占位类型,待真实适配器需求再定型 key_id/version 封装);`KeyRingVerifier` 不可变快照、动态换钥由适配器原子替换;核心不引入可变密钥环或半套加密协议 |
| D-G24 | 存储协议 v1:`RefreshStore`/`RevocationStore` 契约以 `spec.md` §六字段不变式与 `conformance` 包跨实现一致性检查钉住;版本号不进 `RefreshRecord`/`RotateOutcome`,适配器自有线格式单独带 `schema_version` |

> 完整设计卷(含考据与评审底账)为内部工作卷,未随仓发布;本表为对外锚点。
