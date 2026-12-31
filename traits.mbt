// traits.mbt — 扩展面 trait(D-G10:多式有状态面走 trait;单钩子闭包归 Guard,G2 落)

///|
/// 签名面:mac 签发/核验。核心只定义,实现在 adapter/mooncry(G3);
/// 换算法 ≠ 关校验——verify 段调用序是框架私产,不开放回调(D-G10)。
pub(open) trait Signer {
  fn sign(Self, payload : Bytes) -> Bytes
  fn verify(Self, payload : Bytes, mac : Bytes) -> Bool
}

///|
/// AEAD 面(可选腿):封/启。G0 仅定义,G3 落 mooncry 实现(D-G6)。
pub(open) trait Cipher {
  fn seal(Self, plaintext : Bytes, nonce : Bytes, aad : Bytes) -> Bytes
  fn open(Self, ciphertext : Bytes, nonce : Bytes, aad : Bytes) -> Bytes?
}

///|
/// refresh 族谱记录:同 family_id = 同一会话的历次 refresh 串
/// (重放检测撤全族的底座,D-G3)。used = 已消费(再现即重放);
/// revoked = 族被撤(盗用或登出)。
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
/// refresh 原子旋转结果。`rotate` 必须在一个线性化操作内完成旧票判定、
/// 重放撤族、后继冲突检查与账本更新；本枚举是框架唯一认可的旋转返回值。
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
/// refresh 存储面:旋转/重放检测的底座。G0 同步色(memstore G1 即用);
/// `rotate` 与 `revoke_family` 必须由同一线性化状态机实现——单进程存储用
/// 临界区,多实例存储用事务、Lua 脚本或等价 CAS，核心不再自行拼
/// `get → mark → put`。`rotate` 返回的 `Rotated` 载荷契约见 `RotateOutcome`。
pub(open) trait RefreshStore {
  fn put(Self, jti : String, record : RefreshRecord) -> Unit
  fn get(Self, jti : String) -> RefreshRecord?
  fn rotate(
    Self,
    old_jti : String,
    next_jti : String,
    issued_at : Int64,
    expires_at : Int64,
  ) -> RotateOutcome
  fn revoke_family(Self, family_id : String) -> Unit
}

///|
/// 吊销表:access 即时吊销面(登出/被盗)。
pub(open) trait RevocationStore {
  fn revoked(Self, jti : String) -> Bool
  fn revoke(Self, jti : String) -> Unit
}
