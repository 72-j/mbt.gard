# 05 · 换挡位与 adapter 编写

moongard 有六个 trait 换挡位。判据一条:**部署期换算法/实现 → trait;
运行期换行为 → 回调;调数值 → 字段;安全语义 → 钉死**(柔性规程
D-G20)。

| 位 | trait | 缺省/参考实现 |
|---|---|---|
| 签名 | `Signer`(key_id/sign) | adapter/mooncry `HmacSha256Signer` / `Ed25519Signer` |
| 验签 | `Verifier`(verify(kid, payload, mac)) | 同上 + 只持公钥的 `Ed25519Verifier`;`KeyRingVerifier` 多钥环 |
| AEAD | `Cipher`(seal/open) | adapter/mooncry `AesGcmCipher` |
| refresh 存储 | `RefreshStore`(async noraise put/get/rotate/revoke_family → Result) | memstore(单进程参考实现,含 sweep/sweep_after) |
| 吊销存储 | `RevocationStore`(async noraise revoked/revoke + 族吊销,带 expires_at) | memstore(单进程参考实现) |
| 认证信封 | `AuthProtocol`(extract(raw, typ) noraise → SignedPayload) | 核心 `TokenProtocol` |

## 编写一个 Signer / Verifier(以 Ed25519 为例)

```moonbit
///|
pub struct MyEd25519Signer {
  seed : Bytes     // 签名私钥(32B seed)
  public : Bytes   // 验签公钥
  kid : String     // 密钥标识(轮换用)
}

///|
pub impl @moongard.Signer for MyEd25519Signer with fn key_id(self) -> String {
  self.kid
}

///|
pub impl @moongard.Signer for MyEd25519Signer with fn sign(self, payload) -> Bytes {
  @lib.ed25519_sign(self.seed, payload)
}

///|
pub impl @moongard.Verifier for MyEd25519Signer with fn verify(
  self, kid : String, payload : Bytes, mac : Bytes,
) -> Bool {
  kid == self.kid && @lib.ed25519_verify(self.public, payload, mac)
}
```

要点:

- `pub impl`(**带 pub**)——裸 impl 包私有,跨包不可见([4018] 教训)。
- 验签用常量时比较(`@lib.bytes_equal`),别用 `==` 直比大数组;kid 必须
  与票据携带的 `kid` 一致(不符即拒)。
- 非对称形:`Signer` 只签、`Verifier` 只验;纯验签方用只持公钥的
  `@mooncry.Ed25519Verifier`,`adapter/mooncry` 已出厂
  `Ed25519Signer`/`Ed25519Verifier`。轮换时把新旧 verifier 装进
  `@moongard.KeyRingVerifier` 即可并行宽限；它保持不可变快照，动态换钥由
  适配器原子替换整个 ring 引用，核心不提供可变密钥环或锁。

## 编写一个 Cipher

```moonbit
///|
struct ChaChaCipher {
  key : Bytes
}

///|
pub impl @moongard.Cipher for ChaChaCipher with fn seal(
  self, plaintext : Bytes, nonce : Bytes, aad : Bytes,
) -> Bytes {
  // ct ‖ tag 线形自定,open 对称撕开
  ...
}

///|
pub impl @moongard.Cipher for ChaChaCipher with fn open(
  self, ciphertext : Bytes, nonce : Bytes, aad : Bytes,
) -> Bytes? {
  ... // 验签失败返回 None,不抛不 abort
}
```

## 编写一个存储(如 CouchDB 族谱)

```moonbit
///|
pub impl @moongard.RefreshStore for CouchStore with fn put(
  self, jti : String, record : @moongard.RefreshRecord,
) -> Result[Unit, @moongard.StoreError] {
  // trait 方法为 async;实现 fn 体在 async 上下文执行,直接 await/返回 Result
  ...
}

pub impl @moongard.RefreshStore for CouchStore with fn get(
  self, jti : String,
) -> Result[@moongard.RefreshRecord?, @moongard.StoreError] {
  ...
}

pub impl @moongard.RefreshStore for CouchStore with fn rotate(
  self,
  old_jti : String,
  next_jti : String,
  issued_at : Int64,
  expires_at : Int64,
) -> Result[@moongard.RotateOutcome, @moongard.StoreError] {
  // 必须在一个事务/Lua/CAS 中完成:
  // Missing / Revoked / Replayed+revoke_family / NextCollision /
  // Rotated(后继新记录,与 store.get(next_jti) 逐字段一致;旧票 used=true)
  ...
}

pub impl @moongard.RefreshStore for CouchStore with fn revoke_family(
  self, family_id : String,
) -> Result[Unit, @moongard.StoreError] {
  ...
}
```

异步 + 错误约定:存储 trait 方法均为 async + `noraise` +
`Result[_, StoreError]`;故障经 `Result` 显式上抛,核心一律 fail-closed
(不静默放行);panic/abort 属进程级失败。`put` 遇到已存在的 `jti`
必须返回 `StoreError::Conflict` 而非覆盖(核心在 `issue_session` 中映射为
`SessionErr::Store`)。`RevocationStore` 的 `revoke/revoke_family` 带
`expires_at` 墓碑期限,`revoked/family_revoked` 按 `now` 判定;两者应幂等,
`revoke_session` 会依次尝试三项吊销并聚合为 `SessionErr::RevokeFailed`,便于
调用方安全重试。多实例部署必须让 `rotate` 与 `revoke_family` 在同一线性化
状态机上执行；否则不能宣称一次性旋转。

边界(G):`MemRefreshStore`/`MemRevocationStore` 是单进程参考实现(不是跨线程
生产存储,内部字段私有,核心不引入锁);记录加密与 rekey 归持久化适配器,
采用带 `key_id`/`version` 的封装;`KeyRingVerifier` 保持不可变快照,动态换钥
由适配器原子替换引用,核心不引入可变密钥环或半套加密协议。

## 信道位(外置，不属于上述六 trait)

独立位 `Handshake` 住 moonkcp `secchan`(PSK-CR 已通,Noise IKpsk2
备位)。会话密钥以 `SessionKeys{key_c2s, key_s2c}` 为唯一交换物——
任何握手产出这对钥即可与记录层对接。选型参考 secchan 设计卷 §七
(PSK-CR / Noise IKpsk2 / NK·KK·XX / 签名挑战 / mTLS / ML-KEM 对照表)。

## 慢哈希边界(D-G16)

PBKDF2/Argon2 是口令拉伸器,**永不进 token 校验路**(校验高频,快是
特性)。合法落点:启动期 PSK 伸展(信道层)、口令存储(存储侧)、
静态加密(消费方)——全框架外,mooncry 直调。

## 换挡即换构造参数

进入管线的换挡位由 `Guard` / `mount` 构造参数注入；refresh store 传给
`refresh`，Cipher 由调用方在对应记录面使用:

```moonbit
let door = @moongard.Guard::new(
  config=config,
  verifier=my_ed25519_verifier, // 换算法/换钥环
  revocations=my_revocation_store, // 换吊销存储
  protocol=my_envelope_protocol,   // 换信封解包(可省)
  resolve=..., dispatch=..., audit=...,
)
```

新实现 = 新 impl + 换一个构造参数,框架与管线零改。
