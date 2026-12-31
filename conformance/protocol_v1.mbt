// protocol_v1.mbt — 存储协议 v1 跨实现一致性检查(RefreshStore/RevocationStore)

///|
/// 把收集到的问题合并后 abort(空数组 = 通过)。
fn abort_problems(problems : Array[String]) -> Unit {
  if problems.is_empty() {
    return
  }
  let sb = StringBuilder()
  for p in problems {
    sb.write(p)
    sb.write("\n")
  }
  abort(sb.to_string())
}

///|
/// 存储协议 v1 一致性检查实现(RefreshStore):把违约项收集进 `problems`,不 abort。
async fn refresh_store_v1_collect(
  store : &@moongard.RefreshStore,
  prefix : String,
  problems : Array[String],
) -> Unit noraise {
  let require : (Bool, String) -> Unit = fn(cond, msg) {
    if !cond {
      problems.push("refresh store v1: \{msg}")
    }
  }
  let mk : (String, String, Int64, Int64, Bool, Bool) -> @moongard.RefreshRecord = fn(
    family_id,
    sub,
    issued_at,
    expires_at,
    used,
    revoked,
  ) {
    { family_id, sub, issued_at, expires_at, used, revoked, }
  }
  let old_jti = "\{prefix}-old"
  let taken_jti = "\{prefix}-taken"
  let next_jti = "\{prefix}-next"
  let family = "\{prefix}-fam"
  let old_rec = mk(family, "alice", 100L, 1000L, false, false)
  match store.put(old_jti, old_rec) {
    Ok(_) => ()
    Err(_) => require(false, "put 应成功")
  }
  match store.get(old_jti) {
    Ok(Some(got)) => require(got == old_rec, "put/get 应逐字段一致")
    Ok(None) => require(false, "get 应返回写入记录")
    Err(_) => require(false, "get 应成功")
  }
  match store.get("\{prefix}-unknown") {
    Ok(None) => ()
    _ => require(false, "未知键 get 应返回 Ok(None)")
  }
  match store.put(old_jti, mk("other", "mallory", 1L, 2L, false, false)) {
    Err(@moongard.StoreError::Conflict(_)) => ()
    _ => require(false, "重复 put 应返回 Conflict")
  }
  match store.get(old_jti) {
    Ok(Some(got)) => require(got == old_rec, "Conflict 不得覆盖原记录")
    _ => require(false, "Conflict 后原记录应保持")
  }
  match store.rotate("\{prefix}-missing", "\{prefix}-m2", 100L, 1000L) {
    Ok(@moongard.RotateOutcome::Missing) => ()
    _ => require(false, "rotate 无记录应 Missing")
  }
  match store.get("\{prefix}-m2") {
    Ok(None) => ()
    _ => require(false, "Missing 不应写入后继")
  }
  let taken_rec = mk("\{prefix}-taken-fam", "bob", 100L, 1000L, false, false)
  match store.put(taken_jti, taken_rec) {
    Ok(_) => ()
    Err(_) => require(false, "put taken 应成功")
  }
  let expected = mk(family, "alice", 200L, 2000L, false, false)
  match store.rotate(old_jti, next_jti, 200L, 2000L) {
    Ok(@moongard.RotateOutcome::Rotated(successor)) => {
      require(successor == expected, "Rotated 后继字段不符")
      match store.get(next_jti) {
        Ok(Some(got)) =>
          require(
            got == successor,
            "Rotated 应与 get(next_jti) 逐字段一致",
          )
        _ => require(false, "get(next_jti) 应返回后继")
      }
    }
    _ => require(false, "rotate 应返回 Rotated")
  }
  match store.get(old_jti) {
    Ok(Some(got)) =>
      require(got.used && !got.revoked, "旧票应 used=true 且未 revoked")
    _ => require(false, "get(old) 应成功")
  }
  let collide_old = "\{prefix}-collide-old"
  match
    store.put(
      collide_old,
      mk("\{prefix}-collide-fam", "carol", 100L, 1000L, false, false),
    ) {
    Ok(_) => ()
    Err(_) => require(false, "put collide 应成功")
  }
  match store.rotate(collide_old, taken_jti, 200L, 2000L) {
    Ok(@moongard.RotateOutcome::NextCollision) => ()
    _ => require(false, "next_jti 已存在应返回 NextCollision")
  }
  match store.get(collide_old) {
    Ok(Some(got)) =>
      require(!got.used && !got.revoked, "NextCollision 应零消费")
    _ => require(false, "get(collide_old) 应成功")
  }
  match store.get(taken_jti) {
    Ok(Some(got)) =>
      require(got == taken_rec, "NextCollision 不得覆盖占用项")
    _ => require(false, "get(taken) 应成功")
  }
  let sibling_jti = "\{prefix}-sibling"
  match store.put(sibling_jti, mk(family, "alice", 150L, 1500L, false, false)) {
    Ok(_) => ()
    Err(_) => require(false, "put sibling 应成功")
  }
  match store.rotate(old_jti, "\{prefix}-ghost", 300L, 3000L) {
    Ok(@moongard.RotateOutcome::Replayed(rep_family)) =>
      require(rep_family == family, "Replayed 应返回旧票族号")
    _ => require(false, "已用旧票应返回 Replayed")
  }
  for jti in [old_jti, next_jti, sibling_jti] {
    match store.get(jti) {
      Ok(Some(got)) =>
        require(got.revoked, "Replayed 后同族记录应全部 revoked")
      _ => require(false, "Replayed 后族记录应可读")
    }
  }
  match store.get("\{prefix}-ghost") {
    Ok(None) => ()
    _ => require(false, "Replayed 不应写入后继")
  }
  match store.get(taken_jti) {
    Ok(Some(got)) =>
      require(!got.revoked && !got.used, "Replayed 不得波及其他族")
    _ => require(false, "get(taken) 应成功")
  }
  let rev_jti = "\{prefix}-rev"
  let rev_family = "\{prefix}-rev-fam"
  match store.put(rev_jti, mk(rev_family, "dave", 100L, 1000L, false, false)) {
    Ok(_) => ()
    Err(_) => require(false, "put rev 应成功")
  }
  match store.revoke_family(rev_family) {
    Ok(_) => ()
    Err(_) => require(false, "revoke_family 应成功")
  }
  match store.rotate(rev_jti, "\{prefix}-rev-next", 200L, 2000L) {
    Ok(@moongard.RotateOutcome::Revoked(observed)) =>
      require(
        observed.family_id == rev_family && observed.revoked,
        "Revoked 应携带观察到的已撤记录",
      )
    _ => require(false, "已撤记录应返回 Revoked")
  }
  match store.get("\{prefix}-rev-next") {
    Ok(None) => ()
    _ => require(false, "Revoked 不应写入后继")
  }
  match store.revoke_family(rev_family) {
    Ok(_) => ()
    Err(_) => require(false, "revoke_family 重复调用应幂等成功")
  }
  match store.get(taken_jti) {
    Ok(Some(got)) =>
      require(!got.revoked && !got.used, "revoke_family 不得波及其他族")
    _ => require(false, "revoke_family 后 taken 应可读")
  }
}

///|
/// 存储协议 v1 问题收集(RefreshStore):返回全部违约项,不 abort;空数组即通过。
/// 调用方应传入全新存储,或保证 `prefix` 命名空间未被占用。
pub async fn refresh_store_v1_problems(
  store : &@moongard.RefreshStore,
  prefix : String,
) -> Array[String] noraise {
  let problems : Array[String] = []
  refresh_store_v1_collect(store, prefix, problems)
  problems
}

///|
/// 存储协议 v1 一致性检查(RefreshStore):以 trait 对象验证字段不变式与
/// rotate 原子契约;有违约即 abort。需要一次收集全部违约项改用
/// `refresh_store_v1_problems`。调用方应传入全新存储,或保证 `prefix`
/// 命名空间未被占用。
pub async fn check_refresh_store_v1(
  store : &@moongard.RefreshStore,
  prefix : String,
) -> Unit noraise {
  abort_problems(refresh_store_v1_problems(store, prefix))
}

///|
/// 存储协议 v1 一致性检查实现(RevocationStore):把违约项收集进 `problems`,不 abort。
async fn revocation_store_v1_collect(
  revocations : &@moongard.RevocationStore,
  prefix : String,
  problems : Array[String],
) -> Unit noraise {
  let require : (Bool, String) -> Unit = fn(cond, msg) {
    if !cond {
      problems.push("revocation store v1: \{msg}")
    }
  }
  let jti = "\{prefix}-jti"
  let fam = "\{prefix}-fam"
  match revocations.revoked(jti, 100L) {
    Ok(false) => ()
    _ => require(false, "未知 jti 应返回 false")
  }
  match revocations.revoke(jti, 1000L) {
    Ok(_) => ()
    Err(_) => require(false, "revoke 应成功")
  }
  match revocations.revoked(jti, 1000L) {
    Ok(true) => ()
    _ => require(false, "expires_at 端点应仍生效")
  }
  match revocations.revoked(jti, 1001L) {
    Ok(false) => ()
    _ => require(false, "过期后应返回 false")
  }
  match revocations.family_revoked(fam, 1000L) {
    Ok(false) => ()
    _ => require(false, "未知族应返回 false")
  }
  match revocations.revoke_family(fam, 2000L) {
    Ok(_) => ()
    Err(_) => require(false, "revoke_family 应成功")
  }
  match revocations.family_revoked(fam, 2000L) {
    Ok(true) => ()
    _ => require(false, "族端点应仍生效")
  }
  match revocations.family_revoked(fam, 2001L) {
    Ok(false) => ()
    _ => require(false, "族过期后应返回 false")
  }
  match revocations.revoke(jti, 3000L) {
    Ok(_) => ()
    Err(_) => require(false, "重写 revoke 应幂等成功")
  }
  match revocations.revoked(jti, 2500L) {
    Ok(true) => ()
    _ => require(false, "重写后的 jti 期限应生效")
  }
  match revocations.revoke_family(fam, 4000L) {
    Ok(_) => ()
    Err(_) => require(false, "重写 revoke_family 应幂等成功")
  }
  match revocations.family_revoked(fam, 3500L) {
    Ok(true) => ()
    _ => require(false, "重写后的族期限应生效")
  }
  match revocations.revoked(fam, 2500L) {
    Ok(false) => ()
    _ => require(false, "revoke_family 不应创建同键 jti 墓碑")
  }
  let other = "\{prefix}-other"
  match revocations.revoke(other, 500L) {
    Ok(_) => ()
    Err(_) => require(false, "revoke other 应成功")
  }
  match revocations.family_revoked(other, 400L) {
    Ok(false) => ()
    _ => require(false, "revoke 不应创建同键族墓碑")
  }
}

///|
/// 存储协议 v1 问题收集(RevocationStore):返回全部违约项,不 abort;空数组即通过。
/// 调用方应保证 `prefix` 命名空间未被占用。
pub async fn revocation_store_v1_problems(
  revocations : &@moongard.RevocationStore,
  prefix : String,
) -> Array[String] noraise {
  let problems : Array[String] = []
  revocation_store_v1_collect(revocations, prefix, problems)
  problems
}

///|
/// 存储协议 v1 一致性检查(RevocationStore):验证 jti/族墓碑的 TTL 端点、
/// 幂等重写与键空间隔离;有违约即 abort。需要一次收集全部违约项改用
/// `revocation_store_v1_problems`。调用方应保证 `prefix` 命名空间未被占用。
pub async fn check_revocation_store_v1(
  revocations : &@moongard.RevocationStore,
  prefix : String,
) -> Unit noraise {
  abort_problems(revocation_store_v1_problems(revocations, prefix))
}
