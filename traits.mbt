// traits.mbt — 扩展面 trait(D-G10:多式有状态面走 trait;单钩子闭包归 Guard,G2 落)

///|
/// 签名面:mac 签发。核心只定义,实现在 adapter/mooncry(G3);
/// 换算法 ≠ 关校验——verify 段调用序是框架私产,不开放回调(D-G10)。
pub(open) trait Signer {
  fn key_id(Self) -> String
  fn sign(Self, payload : Bytes) -> Bytes
}

///|
/// 验签面:只持公钥/共享钥均可实现;`kid` 为 token 携带的密钥标识,
/// 多钥轮换时按 kid 选钥(缺失/不符验签失败)。
pub(open) trait Verifier {
  fn verify(Self, kid : String, payload : Bytes, mac : Bytes) -> Bool
}

///|
/// 多钥校验环:按 token 的 `kid` 选钥,支持旧钥/新钥并行宽限期。
/// 保持不可变快照(动态换钥由适配器原子替换整个引用,核心不提供可变密钥环
/// 或锁);宽限期结束后移除旧钥即可;未知 kid 一律验签失败(无 oracle)。
pub struct KeyRingVerifier {
  keys : Array[(String, &Verifier)]
}

///|
/// 构造:每项 = (kid, verifier)。若同 kid 重复,先匹配者生效。
pub fn KeyRingVerifier::new(
  keys : Array[(String, &Verifier)],
) -> KeyRingVerifier {
  { keys, }
}

///|
pub impl Verifier for KeyRingVerifier with fn verify(
  self,
  kid : String,
  payload : Bytes,
  mac : Bytes,
) -> Bool {
  for pair in self.keys {
    let (k, verifier) = pair
    if k == kid {
      return verifier.verify(kid, payload, mac)
    }
  }
  false
}

///|
pub extend KeyRingVerifier with Verifier::{verify}

///|
/// AEAD 面(可选腿):封/启。核心定义,adapter/mooncry 提供 AES-GCM 实现
/// (D-G6);该能力尚未接入认证与 refresh 主链。记录加密与 rekey 归持久化
/// 适配器(采用带 key_id/version 的封装),核心不内置半套加密协议。
pub(open) trait Cipher {
  fn seal(Self, plaintext : Bytes, nonce : Bytes, aad : Bytes) -> Bytes
  fn open(Self, ciphertext : Bytes, nonce : Bytes, aad : Bytes) -> Bytes?
}

///|
/// 存储协议 v1 协议对象:refresh 族谱记录。同 family_id = 同一会话的历次
/// refresh 串(重放检测撤全族的底座,D-G3)。used = 已消费(再现即重放);
/// revoked = 族被撤(盗用或登出)。版本号不属于本对象(序列化编码归具体
/// 适配器线格式的 schema version)。
#derive(Eq, Debug)
pub(all) struct RefreshRecord {
  family_id : String
  sub : String
  issued_at : Int64
  expires_at : Int64
  used : Bool
  revoked : Bool
}

///|
/// 存储协议 v1:refresh 原子旋转结果。`rotate` 必须在一个线性化操作内完成
/// 旧票判定、重放撤族、后继冲突检查与账本更新；本枚举是框架唯一认可的
/// 旋转返回值。
///
/// 载荷契约：
/// - `Rotated(record)` 是本次原子操作实际写入 `next_jti` 的后继新记录，
///   不是被消费的旧记录；`family_id`/`sub` 继承旧记录，`used=false`、
///   `revoked=false`，`issued_at`/`expires_at` 等于本次 `rotate` 入参。
/// - `Revoked(record)` 是拒绝时观察到的旧记录。
/// - 等价判词：`Rotated(new_record)` 必须与操作刚结束后
///   `store.get(next_jti)` 的记录逐字段相同。
#derive(Eq, Debug)
pub(all) enum RotateOutcome {
  /// 已写入 next_jti 的后继记录（family_id/sub 继承旧记录，used=false，
  /// revoked=false，issued_at/expires_at 等于本次 rotate 入参）。
  Rotated(RefreshRecord)
  Replayed(String)
  Revoked(RefreshRecord)
  Missing
  NextCollision
}

///|
/// 存储协议 v1 存储层错误。所有存储 trait 方法为 `noraise` 且以
/// `Result[_, StoreError]` 上报;核心遇错一律 fail-closed(认证/刷新拒绝,
/// 不静默放行)。
#derive(Eq, Debug)
pub(all) enum StoreError {
  Backend(String)
  /// 键冲突(如 put 的 jti 已存在);调用方应换号重试而非覆盖。
  Conflict(String)
}

///|
/// 存储协议 v1:refresh 存储面(旋转/重放检测的底座)。方法均为 async +
/// noraise + Result(远端存储不阻塞事件循环,故障有显式错误通道);`put` 对
/// 已存在的 `jti` 必须返回 `StoreError::Conflict`,不得覆盖原记录;
/// `rotate` 与 `revoke_family` 必须由同一线性化状态机实现——单进程存储用
/// 临界区,多实例存储用事务、Lua 脚本或等价 CAS，核心不再自行拼
/// `get → mark → put`。`rotate` 返回的 `Rotated` 载荷契约见 `RotateOutcome`;
/// 跨实现一致性检查见 `conformance` 包的 `check_refresh_store_v1`。
pub(open) trait RefreshStore {
  async fn put(Self, jti : String, record : RefreshRecord) -> Result[
    Unit,
    StoreError,
  ] noraise
  async fn get(Self, jti : String) -> Result[RefreshRecord?, StoreError] noraise
  async fn rotate(
    Self,
    old_jti : String,
    next_jti : String,
    issued_at : Int64,
    expires_at : Int64,
  ) -> Result[RotateOutcome, StoreError] noraise
  async fn revoke_family(Self, family_id : String) -> Result[Unit, StoreError] noraise
}

///|
/// 存储协议 v1:吊销表(access 即时吊销/会话族吊销面)。墓碑按 `expires_at`
/// 过期(由存储自身按 now 判定或清扫),所有方法 async + Result + noraise;
/// jti 与 family 键空间隔离;跨实现一致性检查见 `conformance` 包
/// `check_revocation_store_v1`。
pub(open) trait RevocationStore {
  async fn revoked(Self, jti : String, now : Int64) -> Result[Bool, StoreError] noraise
  async fn revoke(Self, jti : String, expires_at : Int64) -> Result[
    Unit,
    StoreError,
  ] noraise
  async fn family_revoked(Self, family_id : String, now : Int64) -> Result[
    Bool,
    StoreError,
  ] noraise
  async fn revoke_family(Self, family_id : String, expires_at : Int64) -> Result[
    Unit,
    StoreError,
  ] noraise
}
