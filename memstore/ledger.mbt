// ledger.mbt — 内存账本:refresh 族谱 + 吊销表(G1;测试与单机参考实现,
// 生产存储按 trait 自带 CouchDB/redis 实现)

///|
const MEM_I64_MAX : Int64 = 9223372036854775807L

///|
const MEM_I64_MIN : Int64 = -9223372036854775807L - 1L

///|
/// 饱和加法:sweep 逾期阈值溢出时贴边,绝不回绕提前清理。
fn mem_saturating_add_i64(a : Int64, b : Int64) -> Int64 {
  if b > 0L {
    if a > MEM_I64_MAX - b {
      MEM_I64_MAX
    } else {
      a + b
    }
  } else if b < 0L {
    if a < MEM_I64_MIN - b {
      MEM_I64_MIN
    } else {
      a + b
    }
  } else {
    a
  }
}

///|
/// refresh 族谱内存实现:jti → 记录。单进程参考实现(非跨线程生产存储),
/// 无并发保证;内部 table 私有。
struct MemRefreshStore {
  table : Map[String, @moongard.RefreshRecord]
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
) -> Result[Unit, @moongard.StoreError] {
  if self.table.get(jti) is Some(_) {
    return Err(
      @moongard.StoreError::Conflict("refresh jti already exists: \{jti}"),
    )
  }
  self.table[jti] = record
  Ok(())
}

///|
pub impl @moongard.RefreshStore for MemRefreshStore with fn get(
  self,
  jti : String,
) -> Result[@moongard.RefreshRecord?, @moongard.StoreError] {
  Ok(self.table.get(jti))
}

///|
/// 单次原子旋转:重放先撤全族;后继已存在则零消费返回冲突。
pub impl @moongard.RefreshStore for MemRefreshStore with fn rotate(
  self,
  old_jti : String,
  next_jti : String,
  issued_at : Int64,
  expires_at : Int64,
) -> Result[@moongard.RotateOutcome, @moongard.StoreError] {
  let old = match self.table.get(old_jti) {
    Some(r) => r
    None => return Ok(@moongard.RotateOutcome::Missing)
  }
  if old.revoked {
    return Ok(@moongard.RotateOutcome::Revoked(old))
  }
  if old.used {
    revoke_family_in_table(self, old.family_id)
    return Ok(@moongard.RotateOutcome::Replayed(old.family_id))
  }
  if self.table.get(next_jti) is Some(_) {
    return Ok(@moongard.RotateOutcome::NextCollision)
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
  Ok(@moongard.RotateOutcome::Rotated(successor))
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
) -> Result[Unit, @moongard.StoreError] {
  revoke_family_in_table(self, family_id)
  Ok(())
}

///|
/// 清扫过期记录(返回清除数)——守护进程周期调,防账本无限长。
/// `sweep_after(now, grace_ms)` 保留 `expires_at + grace_ms` 内的记录;
/// 建议 grace_ms 取配置的 `allowed_drift_ms`,避免漂移窗内重放已用票
/// 因记录缺失降级为 UnknownToken(不触发撤族)。
pub fn MemRefreshStore::sweep_after(
  self : MemRefreshStore,
  now : Int64,
  grace_ms : Int64,
) -> Int32 {
  let grace = if grace_ms < 0L { 0L } else { grace_ms }
  let dead : Array[String] = []
  for jti, r in self.table {
    if now > mem_saturating_add_i64(r.expires_at, grace) {
      dead.push(jti)
    }
  }
  for jti in dead {
    let _ = self.table.remove(jti)
  }
  dead.length()
}

///|
/// 无宽限清扫(= `sweep_after(now, 0)`);自定义 drift 请用 `sweep_after`。
pub fn MemRefreshStore::sweep(self : MemRefreshStore, now : Int64) -> Int32 {
  self.sweep_after(now, 0L)
}

///|
/// access 吊销表内存实现:jti/族号 → 墓碑(带过期时间)。单进程参考实现
/// (非跨线程生产存储),无并发保证;内部墓碑表私有。
struct MemRevocationStore {
  tomb : Map[String, Int64]
  families : Map[String, Int64]
}

///|
pub fn MemRevocationStore::new() -> MemRevocationStore {
  { tomb: Map([]), families: Map([]), }
}

///|
/// 清扫过期墓碑(返回清除条数)。
pub fn MemRevocationStore::sweep(
  self : MemRevocationStore,
  now : Int64,
) -> Int32 {
  let dead_jti : Array[String] = []
  for jti, exp in self.tomb {
    if now > exp {
      dead_jti.push(jti)
    }
  }
  for jti in dead_jti {
    let _ = self.tomb.remove(jti)
  }
  let dead_fam : Array[String] = []
  for fam, exp in self.families {
    if now > exp {
      dead_fam.push(fam)
    }
  }
  for fam in dead_fam {
    let _ = self.families.remove(fam)
  }
  dead_jti.length() + dead_fam.length()
}

///|
pub impl @moongard.RevocationStore for MemRevocationStore with fn revoke(
  self,
  jti : String,
  expires_at : Int64,
) -> Result[Unit, @moongard.StoreError] {
  self.tomb[jti] = expires_at
  Ok(())
}

///|
pub impl @moongard.RevocationStore for MemRevocationStore with fn revoked(
  self,
  jti : String,
  now : Int64,
) -> Result[Bool, @moongard.StoreError] {
  Ok(
    match self.tomb.get(jti) {
      Some(exp) => now <= exp
      None => false
    },
  )
}

///|
pub impl @moongard.RevocationStore for MemRevocationStore with fn revoke_family(
  self,
  family_id : String,
  expires_at : Int64,
) -> Result[Unit, @moongard.StoreError] {
  self.families[family_id] = expires_at
  Ok(())
}

///|
pub impl @moongard.RevocationStore for MemRevocationStore with fn family_revoked(
  self,
  family_id : String,
  now : Int64,
) -> Result[Bool, @moongard.StoreError] {
  Ok(
    match self.families.get(family_id) {
      Some(exp) => now <= exp
      None => false
    },
  )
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
pub extend MemRevocationStore with @moongard.RevocationStore::{
  revoked,
  revoke,
  family_revoked,
  revoke_family,
}
