// fail_store_test.mbt — 故障注入:存储返回 StoreError 时核心 fail-closed,
// 错误显式上抛且审计记 store_error。

///|
/// 永远失败的 refresh 存储(模拟后端不可用)。
struct FailingRefreshStore {}

///|
pub impl @moongard.RefreshStore for FailingRefreshStore with fn put(
  _self,
  _jti : String,
  _record : @moongard.RefreshRecord,
) -> Result[Unit, @moongard.StoreError] {
  Err(@moongard.StoreError::Backend("refresh store down"))
}

///|
pub impl @moongard.RefreshStore for FailingRefreshStore with fn get(
  _self,
  _jti : String,
) -> Result[@moongard.RefreshRecord?, @moongard.StoreError] {
  Err(@moongard.StoreError::Backend("refresh store down"))
}

///|
pub impl @moongard.RefreshStore for FailingRefreshStore with fn rotate(
  _self,
  _old_jti : String,
  _next_jti : String,
  _issued_at : Int64,
  _expires_at : Int64,
) -> Result[@moongard.RotateOutcome, @moongard.StoreError] {
  Err(@moongard.StoreError::Backend("refresh store down"))
}

///|
pub impl @moongard.RefreshStore for FailingRefreshStore with fn revoke_family(
  _self,
  _family_id : String,
) -> Result[Unit, @moongard.StoreError] {
  Err(@moongard.StoreError::Backend("refresh store down"))
}

///|
/// 永远失败的吊销存储(模拟后端不可用)。
struct FailingRevocationStore {}

///|
pub impl @moongard.RevocationStore for FailingRevocationStore with fn revoked(
  _self,
  _jti : String,
  _now : Int64,
) -> Result[Bool, @moongard.StoreError] {
  Err(@moongard.StoreError::Backend("revocation store down"))
}

///|
pub impl @moongard.RevocationStore for FailingRevocationStore with fn revoke(
  _self,
  _jti : String,
  _expires_at : Int64,
) -> Result[Unit, @moongard.StoreError] {
  Err(@moongard.StoreError::Backend("revocation store down"))
}

///|
pub impl @moongard.RevocationStore for FailingRevocationStore with fn family_revoked(
  _self,
  _family_id : String,
  _now : Int64,
) -> Result[Bool, @moongard.StoreError] {
  Err(@moongard.StoreError::Backend("revocation store down"))
}

///|
pub impl @moongard.RevocationStore for FailingRevocationStore with fn revoke_family(
  _self,
  _family_id : String,
  _expires_at : Int64,
) -> Result[Unit, @moongard.StoreError] {
  Err(@moongard.StoreError::Backend("revocation store down"))
}

///|
async test "fault: refresh 存储 rotate 故障 → RefreshErr::Store" {
  let store : &@moongard.RefreshStore = FailingRefreshStore::{ }
  let token = must_issue(
    g1_config(),
    g1_signer(),
    1000000L,
    "alice",
    @moongard.TokenType::Refresh,
    "jti-fail-1",
  )
  match
    @moongard.refresh(
      g1_config(),
      g1_signer(),
      g1_signer(),
      store,
      1000000L,
      token.token,
      "jti-fail-2",
    ) {
    Err(@moongard.RefreshErr::Store(@moongard.StoreError::Backend(_))) => ()
    _ => abort("存储故障应报 RefreshErr::Store")
  }
}

///|
async test "fault: Guard 吊销表故障 → GuardErr::Store 且审计 store_error" {
  g2_log.events.clear()
  let failing : &@moongard.RevocationStore = FailingRevocationStore::{ }
  let door = g2_guard(failing)
  let token = g2_login("jti-fail-3")
  let out = door.run(1000000L, token.token, "hi")
  assert_true(out is Err(@moongard.GuardErr::Store(_)))
  assert_eq(g2_log.events.length(), 2)
  assert_eq(g2_log.events[0].stage(), "verify")
  assert_true(g2_log.events[0].ok())
  assert_eq(g2_log.events[1].stage(), "revocation")
  assert_false(g2_log.events[1].ok())
  assert_eq(g2_log.events[1].detail(), "store_error")
}

///|
async test "fault: issue_session 存储失败返回 StoreError,不放行" {
  let store : &@moongard.RefreshStore = FailingRefreshStore::{ }
  match
    @moongard.issue_session(
      g1_config(),
      g1_signer(),
      store,
      1000000L,
      "alice",
      "fam-fail",
      "jti-fail-4",
      "jti-fail-5",
    ) {
    Err(@moongard.IssueSessionErr::Store(@moongard.StoreError::Backend(_))) =>
      ()
    _ => abort("issue_session 存储故障应返回 IssueSessionErr::Store")
  }
}

///|
async test "fault: revoke_session 吊销表故障显式上抛" {
  let mem = @memstore.MemRefreshStore::new()
  let store : &@moongard.RefreshStore = mem
  let failing : &@moongard.RevocationStore = FailingRevocationStore::{ }
  let issued = login(store, "fam-fail-2", "jti-fail-6")
  match
    @moongard.revoke_session(
      store, failing, "fam-fail-2", "jti-fail-6", 1700000L,
    ) {
    Err(@moongard.RevokeSessionErr::Failed(errs)) => {
      // refresh 撤族成功;吊销存储的按族与单票两次失败都聚合返回
      assert_eq(errs.length(), 2)
      assert_true(errs[0] is @moongard.StoreError::Backend(_))
      assert_true(errs[1] is @moongard.StoreError::Backend(_))
    }
    _ => abort("revoke_session 存储故障应显式 Err")
  }
  // 前序 refresh 撤族已生效(部分失败语义):旧票换发必 Revoked
  match
    @moongard.refresh(
      g1_config(),
      g1_signer(),
      g1_signer(),
      store,
      1000001L,
      issued.token,
      "jti-fail-7",
    ) {
    Err(@moongard.RefreshErr::Revoked(_)) => ()
    _ => abort("前序撤族应已生效")
  }
}

///|
/// 可选择性失败的吊销存储:验证 revoke_session 部分失败仍继续其余操作。
struct PartialRevocationStore {
  mut family_calls : Int32
  mut single_calls : Int32
  mut fail_family : Bool
  mut fail_single : Bool
  family_tomb : Map[String, Int64]
  single_tomb : Map[String, Int64]
}

///|
fn PartialRevocationStore::new(
  fail_family : Bool,
  fail_single : Bool,
) -> PartialRevocationStore {
  {
    family_calls: 0,
    single_calls: 0,
    fail_family,
    fail_single,
    family_tomb: Map([]),
    single_tomb: Map([]),
  }
}

///|
pub impl @moongard.RevocationStore for PartialRevocationStore with fn revoked(
  self,
  jti : String,
  now : Int64,
) -> Result[Bool, @moongard.StoreError] {
  Ok(
    match self.single_tomb.get(jti) {
      Some(exp) => now <= exp
      None => false
    },
  )
}

///|
pub impl @moongard.RevocationStore for PartialRevocationStore with fn revoke(
  self,
  jti : String,
  expires_at : Int64,
) -> Result[Unit, @moongard.StoreError] {
  self.single_calls += 1
  if self.fail_single {
    return Err(@moongard.StoreError::Backend("single revoke down"))
  }
  self.single_tomb[jti] = expires_at
  Ok(())
}

///|
pub impl @moongard.RevocationStore for PartialRevocationStore with fn family_revoked(
  self,
  family_id : String,
  now : Int64,
) -> Result[Bool, @moongard.StoreError] {
  Ok(
    match self.family_tomb.get(family_id) {
      Some(exp) => now <= exp
      None => false
    },
  )
}

///|
pub impl @moongard.RevocationStore for PartialRevocationStore with fn revoke_family(
  self,
  family_id : String,
  expires_at : Int64,
) -> Result[Unit, @moongard.StoreError] {
  self.family_calls += 1
  if self.fail_family {
    return Err(@moongard.StoreError::Backend("family revoke down"))
  }
  self.family_tomb[family_id] = expires_at
  Ok(())
}

///|
async test "fault: revoke_session 部分失败仍执行其余吊销并聚合" {
  let mem = @memstore.MemRefreshStore::new()
  let store : &@moongard.RefreshStore = mem
  let issued = login(store, "fam-part", "jti-part-r")
  let partial = PartialRevocationStore::new(true, false)
  let rev : &@moongard.RevocationStore = partial
  match
    @moongard.revoke_session(store, rev, "fam-part", "jti-part-a", 1700000L) {
    Err(@moongard.RevokeSessionErr::Failed(errs)) => {
      assert_eq(errs.length(), 1)
      assert_true(errs[0] is @moongard.StoreError::Backend(_))
    }
    Ok(_) => abort("部分失败应返回 Err")
    Err(_) => abort("部分失败应返回 RevokeFailed")
  }
  match rev.revoked("jti-part-a", 1000000L) {
    Ok(true) => ()
    _ => abort("access jti 墓碑应在族失败后仍已落")
  }
  assert_eq(partial.family_calls, 1)
  assert_eq(partial.single_calls, 1)
  match
    @moongard.refresh(
      g1_config(),
      g1_signer(),
      g1_signer(),
      store,
      1000001L,
      issued.token,
      "jti-part-r2",
    ) {
    Err(@moongard.RefreshErr::Revoked(_)) => ()
    _ => abort("refresh 撤族应已生效")
  }
}

///|
async test "fault: revoke_session 三项全失败聚合三错" {
  let refresh : &@moongard.RefreshStore = FailingRefreshStore::{ }
  let rev : &@moongard.RevocationStore = FailingRevocationStore::{ }
  match @moongard.revoke_session(refresh, rev, "fam-all", "jti-all", 1700000L) {
    Err(@moongard.RevokeSessionErr::Failed(errs)) => {
      assert_eq(errs.length(), 3)
      assert_true(errs[0] is @moongard.StoreError::Backend(_))
      assert_true(errs[1] is @moongard.StoreError::Backend(_))
      assert_true(errs[2] is @moongard.StoreError::Backend(_))
    }
    Ok(_) => abort("三项全失败应返回三错")
    Err(_) => abort("三项全失败应返回 RevokeFailed")
  }
}

///|
async test "fault: revoke_session 部分失败后可用同参数幂等重试" {
  let mem = @memstore.MemRefreshStore::new()
  let store : &@moongard.RefreshStore = mem
  let _ = login(store, "fam-retry", "jti-retry-r")
  let partial = PartialRevocationStore::new(true, true)
  let rev : &@moongard.RevocationStore = partial
  match
    @moongard.revoke_session(store, rev, "fam-retry", "jti-retry-a", 1700000L) {
    Err(@moongard.RevokeSessionErr::Failed(errs)) => {
      assert_eq(errs.length(), 2)
      assert_true(errs[0] is @moongard.StoreError::Backend(_))
      assert_true(errs[1] is @moongard.StoreError::Backend(_))
    }
    Ok(_) => abort("首轮应部分失败")
    Err(_) => abort("首轮应返回 RevokeFailed")
  }
  // 故障恢复后同参数重试:refresh 撤族保持幂等,吊销存储补齐余下两项
  partial.fail_family = false
  partial.fail_single = false
  match
    @moongard.revoke_session(store, rev, "fam-retry", "jti-retry-a", 1700000L) {
    Ok(_) => ()
    Err(_) => abort("故障恢复后同参数重试应成功")
  }
  match rev.family_revoked("fam-retry", 1000000L) {
    Ok(true) => ()
    _ => abort("重试后 family 墓碑应已落")
  }
  match rev.revoked("jti-retry-a", 1000000L) {
    Ok(true) => ()
    _ => abort("重试后 access jti 墓碑应已落")
  }
}

///|
/// revoked 正常但 family_revoked 故障:验证按 sid 查族失败同样 fail-closed。
struct FamilyCheckFailStore {}

///|
pub impl @moongard.RevocationStore for FamilyCheckFailStore with fn revoked(
  _self,
  _jti : String,
  _now : Int64,
) -> Result[Bool, @moongard.StoreError] {
  Ok(false)
}

///|
pub impl @moongard.RevocationStore for FamilyCheckFailStore with fn revoke(
  _self,
  _jti : String,
  _expires_at : Int64,
) -> Result[Unit, @moongard.StoreError] {
  Ok(())
}

///|
pub impl @moongard.RevocationStore for FamilyCheckFailStore with fn family_revoked(
  _self,
  _family_id : String,
  _now : Int64,
) -> Result[Bool, @moongard.StoreError] {
  Err(@moongard.StoreError::Backend("family check down"))
}

///|
pub impl @moongard.RevocationStore for FamilyCheckFailStore with fn revoke_family(
  _self,
  _family_id : String,
  _expires_at : Int64,
) -> Result[Unit, @moongard.StoreError] {
  Ok(())
}

///|
async test "fault: 按 sid 查族吊销故障 → GuardErr::Store 且审计 store_error" {
  g2_log.events.clear()
  let store : &@moongard.RevocationStore = FamilyCheckFailStore::{ }
  let door = g2_guard(store)
  let token = match
    @moongard.issue_with_sid(
      g1_config(),
      g1_signer(),
      1000000L,
      "alice",
      @moongard.TokenType::Access,
      "jti-fam-err",
      "fam-err",
    ) {
    Ok(t) => t
    Err(_) => abort("issue_with_sid 应成功")
  }
  let out = door.run(1000000L, token.token, "hi")
  assert_true(
    out is Err(@moongard.GuardErr::Store(@moongard.StoreError::Backend(_))),
  )
  assert_eq(g2_log.events.length(), 2)
  assert_eq(g2_log.events[0].stage(), "verify")
  assert_true(g2_log.events[0].ok())
  assert_eq(g2_log.events[1].stage(), "revocation")
  assert_false(g2_log.events[1].ok())
  assert_eq(g2_log.events[1].detail(), "store_error")
}

///|
/// rotate 委托 memstore(可触发 Replayed),但 revoke_family 失败:
/// 覆盖 refresh_session 撤族时 refresh 存储与吊销存储同时失败的聚合。
struct ReplayedButRevokeFailsStore {
  inner : @memstore.MemRefreshStore
}

///|
pub impl @moongard.RefreshStore for ReplayedButRevokeFailsStore with fn put(
  self,
  jti : String,
  record : @moongard.RefreshRecord,
) -> Result[Unit, @moongard.StoreError] {
  self.inner.put(jti, record)
}

///|
pub impl @moongard.RefreshStore for ReplayedButRevokeFailsStore with fn get(
  self,
  jti : String,
) -> Result[@moongard.RefreshRecord?, @moongard.StoreError] {
  self.inner.get(jti)
}

///|
pub impl @moongard.RefreshStore for ReplayedButRevokeFailsStore with fn rotate(
  self,
  old_jti : String,
  next_jti : String,
  issued_at : Int64,
  expires_at : Int64,
) -> Result[@moongard.RotateOutcome, @moongard.StoreError] {
  self.inner.rotate(old_jti, next_jti, issued_at, expires_at)
}

///|
pub impl @moongard.RefreshStore for ReplayedButRevokeFailsStore with fn revoke_family(
  _self,
  _family_id : String,
) -> Result[Unit, @moongard.StoreError] {
  Err(@moongard.StoreError::Backend("refresh revoke down"))
}

///|
async test "fault: refresh_session 重放撤族两项失败聚合 RevokeFailed" {
  let wrapper = ReplayedButRevokeFailsStore::{
    inner: @memstore.MemRefreshStore::new(),
  }
  let store : &@moongard.RefreshStore = wrapper
  let failing : &@moongard.RevocationStore = FailingRevocationStore::{ }
  let issued = login(store, "fam-rf2", "jti-rf2-1")
  let _ = match
    @moongard.refresh_session(
      g1_config(),
      g1_signer(),
      g1_signer(),
      store,
      failing,
      1000001L,
      issued.token,
      "jti-rf2-2",
    ) {
    Ok(r) => r
    Err(_) => abort("首次换发应成功")
  }
  match
    @moongard.refresh_session(
      g1_config(),
      g1_signer(),
      g1_signer(),
      store,
      failing,
      1000002L,
      issued.token,
      "jti-rf2-3",
    ) {
    Err(@moongard.RefreshErr::RevokeFailed(errs)) => {
      assert_eq(errs.length(), 2)
      assert_true(errs[0] is @moongard.StoreError::Backend(_))
      assert_true(errs[1] is @moongard.StoreError::Backend(_))
    }
    _ => abort("双重撤族失败应返回 RevokeFailed 聚齐两错")
  }
}

///|
async test "fault: revoke_session refresh 撤族失败仍完成吊销存储两项" {
  let wrapper = ReplayedButRevokeFailsStore::{
    inner: @memstore.MemRefreshStore::new(),
  }
  let store : &@moongard.RefreshStore = wrapper
  let _ = login(store, "fam-firstfail", "jti-firstfail-r")
  let revocations = @memstore.MemRevocationStore::new()
  let rev : &@moongard.RevocationStore = revocations
  match
    @moongard.revoke_session(
      store, rev, "fam-firstfail", "jti-firstfail-a", 1700000L,
    ) {
    Err(@moongard.RevokeSessionErr::Failed(errs)) => {
      assert_eq(errs.length(), 1)
      assert_true(errs[0] is @moongard.StoreError::Backend(_))
    }
    Ok(_) => abort("refresh 撤族失败应返回 Err")
    Err(_) => abort("refresh 撤族失败应返回 RevokeFailed")
  }
  match rev.family_revoked("fam-firstfail", 1000000L) {
    Ok(true) => ()
    _ => abort("access 族墓碑应在首项失败后仍已落")
  }
  match rev.revoked("jti-firstfail-a", 1000000L) {
    Ok(true) => ()
    _ => abort("access jti 墓碑应在首项失败后仍已落")
  }
}
