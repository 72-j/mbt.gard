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
