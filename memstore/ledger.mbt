// ledger.mbt — 内存账本:refresh 族谱 + 吊销表(G1;测试与单机用,
// 生产存储按 trait 自带 CouchDB/redis 实现)

///|
/// refresh 族谱内存实现:jti → 记录。进程内单点用,无并发保证。
pub(all) struct MemRefreshStore {
  mut table : Map[String, @moongard.RefreshRecord]
}

///|
pub fn MemRefreshStore::new() -> MemRefreshStore {
  { table: Map([]), }
}

///|
pub impl @moongard.RefreshStore for MemRefreshStore with fn put(
  self,
  jti : String,
  record : @moongard.RefreshRecord,
) -> Unit {
  self.table[jti] = record
}

///|
pub impl @moongard.RefreshStore for MemRefreshStore with fn get(
  self,
  jti : String,
) -> @moongard.RefreshRecord? {
  self.table.get(jti)
}

///|
/// 单次原子旋转:重放先撤全族;后继已存在则零消费返回冲突。
pub impl @moongard.RefreshStore for MemRefreshStore with fn rotate(
  self,
  old_jti : String,
  next_jti : String,
  issued_at : Int64,
  expires_at : Int64,
) -> @moongard.RotateOutcome {
  let old = match self.table.get(old_jti) {
    Some(r) => r
    None => return @moongard.RotateOutcome::Missing
  }
  if old.revoked {
    return @moongard.RotateOutcome::Revoked(old)
  }
  if old.used {
    revoke_family_in_table(self, old.family_id)
    return @moongard.RotateOutcome::Replayed(old.family_id)
  }
  if self.table.get(next_jti) is Some(_) {
    return @moongard.RotateOutcome::NextCollision
  }
  self.table[old_jti] = {
    family_id: old.family_id,
    sub: old.sub,
    issued_at: old.issued_at,
    expires_at: old.expires_at,
    used: true,
    revoked: false,
  }
  let successor : @moongard.RefreshRecord = {
    family_id: old.family_id,
    sub: old.sub,
    issued_at,
    expires_at,
    used: false,
    revoked: false,
  }
  self.table[next_jti] = successor
  @moongard.RotateOutcome::Rotated(successor)
}

///|
fn revoke_family_in_table(self : MemRefreshStore, family_id : String) -> Unit {
  let hits : Array[(String, @moongard.RefreshRecord)] = []
  for jti, r in self.table {
    if r.family_id == family_id {
      hits.push((jti, r))
    }
  }
  for pair in hits {
    let (jti, r) = pair
    self.table[jti] = {
      family_id: r.family_id,
      sub: r.sub,
      issued_at: r.issued_at,
      expires_at: r.expires_at,
      used: r.used,
      revoked: true,
    }
  }
}

///|
pub impl @moongard.RefreshStore for MemRefreshStore with fn revoke_family(
  self,
  family_id : String,
) -> Unit {
  revoke_family_in_table(self, family_id)
}

///|
/// 清扫过期记录(返回清除数)——守护进程周期调,防账本无限长。
/// 注意:按 `now > expires_at` 清除;若配置的 `allowed_drift_ms` 较大,
/// 调用方应把 sweep 的 `now` 延后到 `expires_at + allowed_drift_ms` 之后,
/// 否则漂移窗内重放已用票会因记录缺失降级为 UnknownToken(不触发撤族)。
pub fn MemRefreshStore::sweep(self : MemRefreshStore, now : Int64) -> Int32 {
  let dead : Array[String] = []
  for jti, r in self.table {
    if now > r.expires_at {
      dead.push(jti)
    }
  }
  for jti in dead {
    let _ = self.table.remove(jti)
  }
  dead.length()
}

///|
/// access 吊销表内存实现:jti → 墓碑。
pub(all) struct MemRevocationStore {
  mut tomb : Map[String, Bool]
}

///|
pub fn MemRevocationStore::new() -> MemRevocationStore {
  { tomb: Map([]), }
}

///|
pub impl @moongard.RevocationStore for MemRevocationStore with fn revoke(
  self,
  jti : String,
) -> Unit {
  self.tomb[jti] = true
}

///|
pub impl @moongard.RevocationStore for MemRevocationStore with fn revoked(
  self,
  jti : String,
) -> Bool {
  match self.tomb.get(jti) {
    Some(_) => true
    None => false
  }
}

///|
/// trait 方法显式晋升([0079] 标准动作)。
pub extend MemRefreshStore with @moongard.RefreshStore::{
  revoke_family,
  put,
  get,
  rotate,
}

///|
pub extend MemRevocationStore with @moongard.RevocationStore::{revoked, revoke}
