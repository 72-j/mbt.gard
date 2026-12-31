// session_test.mbt — 会话层:issue_session 绑 sid、按族吊销、登出助手与
// 吊销表 TTL/sweep。

///|
async test "session: issue_session 绑 sid 且 Guard 可过" {
  let mem = @memstore.MemRefreshStore::new()
  let store : &@moongard.RefreshStore = mem
  let revocations = @memstore.MemRevocationStore::new()
  let rev : &@moongard.RevocationStore = revocations
  let issued = match
    @moongard.issue_session(
      g1_config(),
      g1_signer(),
      store,
      1000000L,
      "alice",
      "fam-s1",
      "jti-a1",
      "jti-r1",
    ) {
    Ok(s) => s
    Err(_) => abort("issue_session 应成功")
  }
  assert_eq(issued.access.claims.sid, "fam-s1")
  assert_eq(issued.refresh.claims.sid, "fam-s1")
  assert_eq(issued.refresh.claims.sub, "alice")
  match store.get("jti-r1") {
    Ok(Some(r)) => {
      assert_eq(r.family_id, "fam-s1")
      assert_eq(r.sub, "alice")
      assert_false(r.used)
      assert_false(r.revoked)
    }
    _ => abort("refresh 记录应已入账")
  }
  let door = g2_guard(rev)
  let out = door.run(1000000L, issued.access.token, "hi")
  match out {
    Ok(resp) => assert_eq(resp, "alice:hi")
    Err(_) => abort("sid 绑定票应过门")
  }
}

///|
async test "session: 按族吊销 access 票拒且审计 detail=family_revoked" {
  let mem = @memstore.MemRefreshStore::new()
  let store : &@moongard.RefreshStore = mem
  let revocations = @memstore.MemRevocationStore::new()
  let rev : &@moongard.RevocationStore = revocations
  let issued = match
    @moongard.issue_session(
      g1_config(),
      g1_signer(),
      store,
      1000000L,
      "alice",
      "fam-s2",
      "jti-a2",
      "jti-r2",
    ) {
    Ok(s) => s
    Err(_) => abort("issue_session 应成功")
  }
  match rev.revoke_family("fam-s2", 1100000L) {
    Ok(_) => ()
    Err(_) => abort("revoke_family 应成功")
  }
  g2_log.events.clear()
  let door = g2_guard(rev)
  let out = door.run(1000000L, issued.access.token, "hi")
  assert_true(out is Err(@moongard.GuardErr::Revoked))
  assert_eq(g2_log.events.length(), 2)
  assert_eq(g2_log.events[1].stage, "revocation")
  assert_false(g2_log.events[1].ok)
  assert_eq(g2_log.events[1].detail, "family_revoked")
}

///|
async test "session: revoke_session 同时撤 refresh 族与 access 族" {
  let mem = @memstore.MemRefreshStore::new()
  let store : &@moongard.RefreshStore = mem
  let revocations = @memstore.MemRevocationStore::new()
  let rev : &@moongard.RevocationStore = revocations
  let issued = match
    @moongard.issue_session(
      g1_config(),
      g1_signer(),
      store,
      1000000L,
      "alice",
      "fam-s3",
      "jti-a3",
      "jti-r3",
    ) {
    Ok(s) => s
    Err(_) => abort("issue_session 应成功")
  }
  match @moongard.revoke_session(store, rev, "fam-s3", "jti-a3", 1700000L) {
    Ok(_) => ()
    Err(_) => abort("revoke_session 应成功")
  }
  let door = g2_guard(rev)
  let out = door.run(1000000L, issued.access.token, "hi")
  assert_true(out is Err(@moongard.GuardErr::Revoked))
  match
    @moongard.refresh(
      g1_config(),
      g1_signer(),
      g1_signer(),
      store,
      1000000L,
      issued.refresh.token,
      "jti-r-next",
    ) {
    Err(@moongard.RefreshErr::Revoked(_)) => ()
    _ => abort("refresh 应 Revoked")
  }
}

///|
async test "memstore 吊销表:TTL 过期与 sweep" {
  let mem = @memstore.MemRevocationStore::new()
  let rev : &@moongard.RevocationStore = mem
  match rev.revoke("jti-x", 2000L) {
    Ok(_) => ()
    Err(_) => abort("revoke 应成功")
  }
  match rev.revoke_family("fam-x", 3000L) {
    Ok(_) => ()
    Err(_) => abort("revoke_family 应成功")
  }
  match rev.revoked("jti-x", 1999L) {
    Ok(b) => assert_true(b)
    Err(_) => abort("revoked 应成功")
  }
  match rev.revoked("jti-x", 2001L) {
    Ok(b) => assert_false(b)
    Err(_) => abort("revoked 应成功")
  }
  match rev.family_revoked("fam-x", 2999L) {
    Ok(b) => assert_true(b)
    Err(_) => abort("family_revoked 应成功")
  }
  assert_eq(mem.sweep(2001L), 1)
  assert_eq(mem.sweep(3001L), 1)
}

///|
async test "session: refresh 协议换挡可承载自定义信封 refresh 票" {
  let mem = @memstore.MemRefreshStore::new()
  let store : &@moongard.RefreshStore = mem
  let first = login(store, "fam-p", "jti-p1")
  match
    @moongard.refresh(
      g1_config(),
      g1_signer(),
      g1_signer(),
      store,
      1000001L,
      "v2|" + first.token,
      "jti-p2",
      protocol=PrefixProtocol::{ prefix: "v2|", },
    ) {
    Ok(r) => {
      assert_eq(r.family_id, "fam-p")
      assert_eq(r.refresh.claims.jti, "jti-p2")
      assert_eq(r.refresh.claims.sid, "fam-p")
    }
    Err(_) => abort("自定义信封 refresh 应成功")
  }
  let second = login(store, "fam-q", "jti-q1")
  match
    @moongard.refresh(
      g1_config(),
      g1_signer(),
      g1_signer(),
      store,
      1000002L,
      second.token,
      "jti-q2",
      protocol=PrefixProtocol::{ prefix: "v2|", },
    ) {
    Err(@moongard.RefreshErr::Verify(@moongard.VerifyErr::Malformed(_))) => ()
    _ => abort("缺信封前缀应 Verify(Malformed)")
  }
}
