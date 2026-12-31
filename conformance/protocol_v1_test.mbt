// protocol_v1_test.mbt — 存储协议 v1 跨实现一致性测试(对随仓参考实现执行)

///|
async test "存储协议 v1 一致性:MemRefreshStore" {
  let store : &@moongard.RefreshStore = @memstore.MemRefreshStore::new()
  @conformance.check_refresh_store_v1(store, "contract-mem-refresh")
}

///|
async test "存储协议 v1 一致性:MemRevocationStore" {
  let revocations : &@moongard.RevocationStore = @memstore.MemRevocationStore::new()
  @conformance.check_revocation_store_v1(revocations, "contract-mem-revocation")
}

///|
/// 违约刷新存储:所有操作都“假装成功”但不落账,用于验证问题列表收集不 abort。
struct BadRefreshStore {}

///|
impl @moongard.RefreshStore for BadRefreshStore with fn put(
  _self,
  _jti : String,
  _record : @moongard.RefreshRecord,
) -> Result[Unit, @moongard.StoreError] {
  Ok(())
}

///|
impl @moongard.RefreshStore for BadRefreshStore with fn get(
  _self,
  _jti : String,
) -> Result[@moongard.RefreshRecord?, @moongard.StoreError] {
  Ok(None)
}

///|
impl @moongard.RefreshStore for BadRefreshStore with fn rotate(
  _self,
  _old_jti : String,
  _next_jti : String,
  _issued_at : Int64,
  _expires_at : Int64,
) -> Result[@moongard.RotateOutcome, @moongard.StoreError] {
  Ok(@moongard.RotateOutcome::Missing)
}

///|
impl @moongard.RefreshStore for BadRefreshStore with fn revoke_family(
  _self,
  _family_id : String,
) -> Result[Unit, @moongard.StoreError] {
  Ok(())
}

///|
async test "存储协议 v1 问题列表:Mem 实现零问题" {
  let store : &@moongard.RefreshStore = @memstore.MemRefreshStore::new()
  let refresh_problems = @conformance.refresh_store_v1_problems(
    store, "problem-mem-refresh",
  )
  assert_eq(refresh_problems.length(), 0)
  let revocations : &@moongard.RevocationStore = @memstore.MemRevocationStore::new()
  let revocation_problems = @conformance.revocation_store_v1_problems(
    revocations, "problem-mem-revocation",
  )
  assert_eq(revocation_problems.length(), 0)
}

///|
async test "存储协议 v1 问题列表:违约存储收集问题而不 abort" {
  let bad : &@moongard.RefreshStore = BadRefreshStore::{ }
  let problems = @conformance.refresh_store_v1_problems(
    bad, "problem-bad-refresh",
  )
  assert_true(problems.length() > 0)
  assert_true(problems[0].contains("refresh store v1:"))
}
