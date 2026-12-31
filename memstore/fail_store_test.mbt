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
  let token = @moongard.issue(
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
  assert_eq(g2_log.events[0].stage, "verify")
  assert_true(g2_log.events[0].ok)
  assert_eq(g2_log.events[1].stage, "revocation")
  assert_false(g2_log.events[1].ok)
  assert_eq(g2_log.events[1].detail, "store_error")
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
    Err(@moongard.StoreError::Backend(_)) => ()
    _ => abort("issue_session 存储故障应返回 StoreError")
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
    Err(@moongard.StoreError::Backend(_)) => ()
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
