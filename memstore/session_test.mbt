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
  assert_eq(issued.access.claims.sid(), "fam-s1")
  assert_eq(issued.refresh.claims.sid(), "fam-s1")
  assert_eq(issued.refresh.claims.sub(), "alice")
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
  assert_eq(g2_log.events[1].stage(), "revocation")
  assert_false(g2_log.events[1].ok())
  assert_eq(g2_log.events[1].detail(), "family_revoked")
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
  match rev.revoked("jti-x", 2000L) {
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
  match rev.family_revoked("fam-x", 3000L) {
    Ok(b) => assert_true(b)
    Err(_) => abort("family_revoked 应成功")
  }
  match rev.family_revoked("fam-x", 3001L) {
    Ok(b) => assert_false(b)
    Err(_) => abort("family_revoked 应成功")
  }
  assert_eq(mem.sweep(2000L), 0)
  assert_eq(mem.sweep(2001L), 1)
  assert_eq(mem.sweep(3000L), 0)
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
      assert_eq(r.refresh.claims.jti(), "jti-p2")
      assert_eq(r.refresh.claims.sid(), "fam-p")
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

///|
async test "session: issue_session 校验空 sub/family/jti 与同 jti" {
  let mem = @memstore.MemRefreshStore::new()
  let store : &@moongard.RefreshStore = mem
  assert_true(
    @moongard.issue_session(
      g1_config(),
      g1_signer(),
      store,
      1000000L,
      "",
      "fam-val",
      "jti-a",
      "jti-r",
    )
    is Err(
      @moongard.IssueSessionErr::Input(@moongard.SessionInputErr::EmptySub),
    ),
  )
  assert_true(
    @moongard.issue_session(
      g1_config(),
      g1_signer(),
      store,
      1000000L,
      "alice",
      "",
      "jti-a",
      "jti-r",
    )
    is Err(
      @moongard.IssueSessionErr::Input(@moongard.SessionInputErr::EmptyFamilyId),
    ),
  )
  assert_true(
    @moongard.issue_session(
      g1_config(),
      g1_signer(),
      store,
      1000000L,
      "alice",
      "fam-val",
      "",
      "jti-r",
    )
    is Err(
      @moongard.IssueSessionErr::Input(@moongard.SessionInputErr::EmptyJti),
    ),
  )
  assert_true(
    @moongard.issue_session(
      g1_config(),
      g1_signer(),
      store,
      1000000L,
      "alice",
      "fam-val",
      "jti-a",
      "",
    )
    is Err(
      @moongard.IssueSessionErr::Input(@moongard.SessionInputErr::EmptyJti),
    ),
  )
  assert_true(
    @moongard.issue_session(
      g1_config(),
      g1_signer(),
      store,
      1000000L,
      "alice",
      "fam-val",
      "jti-same",
      "jti-same",
    )
    is Err(@moongard.IssueSessionErr::Input(@moongard.SessionInputErr::SameJti)),
  )
  match store.get("jti-r") {
    Ok(None) => ()
    _ => abort("校验失败不应入账")
  }
}

///|
async test "session: put/issue_session 重复 jti 显式 Conflict 且不覆盖" {
  let mem = @memstore.MemRefreshStore::new()
  let store : &@moongard.RefreshStore = mem
  let _ = login(store, "fam-dup1", "jti-dup-r")
  let clash : @moongard.RefreshRecord = {
    family_id: "fam-dup2",
    sub: "mallory",
    issued_at: 1000000L,
    expires_at: 1600000L,
    used: false,
    revoked: false,
  }
  match store.put("jti-dup-r", clash) {
    Err(@moongard.StoreError::Conflict(_)) => ()
    _ => abort("重复 put 应返回 Conflict")
  }
  match store.get("jti-dup-r") {
    Ok(Some(r)) => {
      assert_eq(r.family_id, "fam-dup1")
      assert_eq(r.sub, "alice")
    }
    _ => abort("原记录应保持不变")
  }
  match
    @moongard.issue_session(
      g1_config(),
      g1_signer(),
      store,
      1000000L,
      "bob",
      "fam-dup3",
      "jti-a-new",
      "jti-dup-r",
    ) {
    Err(@moongard.IssueSessionErr::Store(@moongard.StoreError::Conflict(_))) =>
      ()
    _ => abort("issue_session 重复 refresh jti 应 Store(Conflict)")
  }
}

///|
async test "session: refresh_session 重放强制撤 access 族" {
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
      "fam-rs1",
      "jti-a-rs1",
      "jti-r-rs1",
    ) {
    Ok(s) => s
    Err(_) => abort("issue_session 应成功")
  }
  let rotated = match
    @moongard.refresh_session(
      g1_config(),
      g1_signer(),
      g1_signer(),
      store,
      rev,
      1000001L,
      issued.refresh.token,
      "jti-r-rs2",
    ) {
    Ok(r) => r
    Err(_) => abort("refresh_session 正常换发应成功")
  }
  assert_eq(rotated.family_id, "fam-rs1")
  let door = g2_guard(rev)
  assert_true(door.run(1000001L, issued.access.token, "hi") is Ok(_))
  match
    @moongard.refresh_session(
      g1_config(),
      g1_signer(),
      g1_signer(),
      store,
      rev,
      1000002L,
      issued.refresh.token,
      "jti-r-rs3",
    ) {
    Err(@moongard.RefreshErr::Replayed(family)) => assert_eq(family, "fam-rs1")
    _ => abort("重放应返回 Replayed")
  }
  match rev.family_revoked("fam-rs1", 1000002L) {
    Ok(b) => assert_true(b)
    Err(_) => abort("family_revoked 应成功")
  }
  let out = door.run(1000002L, issued.access.token, "hi")
  assert_true(out is Err(@moongard.GuardErr::Revoked))
}

///|
async test "session: refresh_session 重放撤族存储失败返回 RevokeFailed" {
  let mem = @memstore.MemRefreshStore::new()
  let store : &@moongard.RefreshStore = mem
  let failing : &@moongard.RevocationStore = FailingRevocationStore::{ }
  let issued = match
    @moongard.issue_session(
      g1_config(),
      g1_signer(),
      store,
      1000000L,
      "alice",
      "fam-rf",
      "jti-a-rf",
      "jti-r-rf",
    ) {
    Ok(s) => s
    Err(_) => abort("issue_session 应成功")
  }
  let _ = match
    @moongard.refresh_session(
      g1_config(),
      g1_signer(),
      g1_signer(),
      store,
      failing,
      1000001L,
      issued.refresh.token,
      "jti-r-rf2",
    ) {
    Ok(r) => r
    Err(_) => abort("首次换发应成功(未触吊销表)")
  }
  match
    @moongard.refresh_session(
      g1_config(),
      g1_signer(),
      g1_signer(),
      store,
      failing,
      1000002L,
      issued.refresh.token,
      "jti-r-rf3",
    ) {
    Err(@moongard.RefreshErr::RevokeFailed(errs)) => {
      assert_eq(errs.length(), 1)
      assert_true(errs[0] is @moongard.StoreError::Backend(_))
    }
    _ => abort("重放但撤族失败应返回 RevokeFailed")
  }
}

///|
async test "session: 低层 refresh 重放只撤 refresh 族,不触 access 族" {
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
      "fam-low1",
      "jti-a-low1",
      "jti-r-low1",
    ) {
    Ok(s) => s
    Err(_) => abort("issue_session 应成功")
  }
  let _ = match
    @moongard.refresh(
      g1_config(),
      g1_signer(),
      g1_signer(),
      store,
      1000001L,
      issued.refresh.token,
      "jti-r-low2",
    ) {
    Ok(r) => r
    Err(_) => abort("首次换发应成功")
  }
  match
    @moongard.refresh(
      g1_config(),
      g1_signer(),
      g1_signer(),
      store,
      1000002L,
      issued.refresh.token,
      "jti-r-low3",
    ) {
    Err(@moongard.RefreshErr::Replayed(family)) => assert_eq(family, "fam-low1")
    _ => abort("重放应返回 Replayed")
  }
  match rev.family_revoked("fam-low1", 1000002L) {
    Ok(false) => ()
    _ => abort("低层 refresh 不应写 access 族墓碑")
  }
  let door = g2_guard(rev)
  assert_true(door.run(1000002L, issued.access.token, "hi") is Ok(_))
}

///|
async test "session: refresh_session 透传自定义信封协议" {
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
      "fam-rs-p",
      "jti-a-rs-p",
      "jti-r-rs-p1",
    ) {
    Ok(s) => s
    Err(_) => abort("issue_session 应成功")
  }
  match
    @moongard.refresh_session(
      g1_config(),
      g1_signer(),
      g1_signer(),
      store,
      rev,
      1000001L,
      "v2|" + issued.refresh.token,
      "jti-r-rs-p2",
      protocol=PrefixProtocol::{ prefix: "v2|", },
    ) {
    Ok(r) => {
      assert_eq(r.family_id, "fam-rs-p")
      assert_eq(r.refresh.claims.jti(), "jti-r-rs-p2")
      assert_eq(r.refresh.claims.sid(), "fam-rs-p")
    }
    Err(_) => abort("自定义信封 refresh_session 应成功")
  }
  let second = match
    @moongard.issue_session(
      g1_config(),
      g1_signer(),
      store,
      1000000L,
      "bob",
      "fam-rs-q",
      "jti-a-rs-q",
      "jti-r-rs-q1",
    ) {
    Ok(s) => s
    Err(_) => abort("issue_session 应成功")
  }
  match
    @moongard.refresh_session(
      g1_config(),
      g1_signer(),
      g1_signer(),
      store,
      rev,
      1000002L,
      second.refresh.token,
      "jti-r-rs-q2",
      protocol=PrefixProtocol::{ prefix: "v2|", },
    ) {
    Err(@moongard.RefreshErr::Verify(@moongard.VerifyErr::Malformed(_))) => ()
    _ => abort("缺信封前缀应 Verify(Malformed)")
  }
}

///|
async test "session: revoke_session 拒绝空 family_id/access_jti" {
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
      "fam-input",
      "jti-a-input",
      "jti-r-input",
    ) {
    Ok(s) => s
    Err(_) => abort("issue_session 应成功")
  }
  match @moongard.revoke_session(store, rev, "", "jti-a-input", 1700000L) {
    Err(
      @moongard.RevokeSessionErr::Input(
        @moongard.SessionInputErr::EmptyFamilyId,
      ),
    ) => ()
    _ => abort("空 family_id 应 SessionInputErr::EmptyFamilyId")
  }
  match @moongard.revoke_session(store, rev, "fam-input", "", 1700000L) {
    Err(@moongard.RevokeSessionErr::Input(@moongard.SessionInputErr::EmptyJti)) =>
      ()
    _ => abort("空 access_jti 应 SessionInputErr::EmptyJti")
  }
  match rev.family_revoked("fam-input", 1000000L) {
    Ok(false) => ()
    _ => abort("空标识拒绝不应落族墓碑")
  }
  let door = g2_guard(rev)
  assert_true(door.run(1000000L, issued.access.token, "hi") is Ok(_))
}

///|
async test "session: refresh_session 空 next_jti 返回 RefreshErr::Input" {
  let counting = CountingStore::new()
  let store : &@moongard.RefreshStore = counting
  let rev : &@moongard.RevocationStore = @memstore.MemRevocationStore::new()
  match
    @moongard.refresh_session(
      g1_config(),
      g1_signer(),
      g1_signer(),
      store,
      rev,
      1000000L,
      "any-token",
      "",
    ) {
    Err(@moongard.RefreshErr::Input(@moongard.SessionInputErr::EmptyJti)) => ()
    _ => abort("空 next_jti 应 RefreshErr::Input(EmptyJti)")
  }
  assert_eq(counting.puts, 0)
  assert_eq(counting.gets, 0)
  assert_eq(counting.rotates, 0)
  assert_eq(counting.revokes, 0)
}

///|
async test "session: refresh_session 期限溢出透传 Issue(TimeOverflow)" {
  let config = match
    @moongard.GuardConfig::make(
      issuer="iss1",
      audience="aud1",
      access_ttl_ms=60000L,
      refresh_ttl_ms=9223372036854775807L,
    ) {
    Ok(config) => config
    Err(_) => abort("overflow 配置应合法")
  }
  let store : &@moongard.RefreshStore = @memstore.MemRefreshStore::new()
  let rev : &@moongard.RevocationStore = @memstore.MemRevocationStore::new()
  let token = must_issue(
    config,
    g1_signer(),
    0L,
    "alice",
    @moongard.TokenType::Refresh,
    "jti-rs-of",
  )
  match
    @moongard.refresh_session(
      config,
      g1_signer(),
      g1_signer(),
      store,
      rev,
      9223372036854775807L - 10L,
      token.token,
      "jti-rs-of2",
    ) {
    Err(@moongard.RefreshErr::Issue(@moongard.IssueErr::TimeOverflow)) => ()
    _ => abort("refresh_session 期限溢出应 Issue(TimeOverflow)")
  }
}

///|
async test "session: issue_session 期限溢出返回 TimeOverflow" {
  let store : &@moongard.RefreshStore = @memstore.MemRefreshStore::new()
  assert_true(
    @moongard.issue_session(
      g1_config(),
      g1_signer(),
      store,
      9223372036854775807L - 10L,
      "alice",
      "fam-of1",
      "jti-a-of1",
      "jti-r-of1",
    )
    is Err(@moongard.IssueSessionErr::TimeOverflow),
  )
  let refresh_overflow = match
    @moongard.GuardConfig::make(
      issuer="iss1",
      audience="aud1",
      access_ttl_ms=1L,
      refresh_ttl_ms=9223372036854775807L,
    ) {
    Ok(config) => config
    Err(_) => abort("overflow 配置应合法")
  }
  assert_true(
    @moongard.issue_session(
      refresh_overflow,
      g1_signer(),
      store,
      9223372036854775807L - 5L,
      "alice",
      "fam-of2",
      "jti-a-of2",
      "jti-r-of2",
    )
    is Err(@moongard.IssueSessionErr::TimeOverflow),
  )
  match store.get("jti-r-of1") {
    Ok(None) => ()
    _ => abort("溢出失败不应入账 of1")
  }
  match store.get("jti-r-of2") {
    Ok(None) => ()
    _ => abort("溢出失败不应入账 of2")
  }
}

///|
async test "memstore 吊销表:重写延长 TTL/幂等重入与同轮 sweep" {
  let mem = @memstore.MemRevocationStore::new()
  let rev : &@moongard.RevocationStore = mem
  match rev.revoke("jti-rw", 2000L) {
    Ok(_) => ()
    Err(_) => abort("首次 revoke 应成功")
  }
  match rev.revoke("jti-rw", 4000L) {
    Ok(_) => ()
    Err(_) => abort("重复 revoke 应幂等成功")
  }
  match rev.revoke_family("fam-rw", 3000L) {
    Ok(_) => ()
    Err(_) => abort("首次 revoke_family 应成功")
  }
  match rev.revoke_family("fam-rw", 5000L) {
    Ok(_) => ()
    Err(_) => abort("重复 revoke_family 应幂等成功")
  }
  match rev.revoked("jti-rw", 3500L) {
    Ok(true) => ()
    _ => abort("重写后的 jti TTL 应延长")
  }
  match rev.revoked("jti-rw", 4001L) {
    Ok(false) => ()
    _ => abort("jti 应在新 TTL 后过期")
  }
  match rev.family_revoked("fam-rw", 4500L) {
    Ok(true) => ()
    _ => abort("重写后的 family TTL 应延长")
  }
  match rev.family_revoked("fam-rw", 5001L) {
    Ok(false) => ()
    _ => abort("family 应在新 TTL 后过期")
  }
  assert_eq(mem.sweep(4001L), 1)
  match rev.revoke("jti-rw", 6000L) {
    Ok(_) => ()
    Err(_) => abort("清扫后重入 revoke 应成功")
  }
  match rev.revoked("jti-rw", 5000L) {
    Ok(true) => ()
    _ => abort("重入后的 jti 应生效")
  }
  assert_eq(mem.sweep(5001L), 1)
  assert_eq(mem.sweep(6001L), 1)
}

///|
async test "session: revoke_session_family 只撤 refresh/access 族" {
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
      "fam-only",
      "jti-a-only",
      "jti-r-only",
    ) {
    Ok(s) => s
    Err(_) => abort("issue_session 应成功")
  }
  match @moongard.revoke_session_family(store, rev, "fam-only", 1700000L) {
    Ok(_) => ()
    Err(_) => abort("family-only 吊销应成功")
  }
  match rev.family_revoked("fam-only", 1000000L) {
    Ok(true) => ()
    _ => abort("access 族墓碑应已落")
  }
  let door = g2_guard(rev)
  assert_true(
    door.run(1000000L, issued.access.token, "hi")
    is Err(@moongard.GuardErr::Revoked),
  )
  match
    @moongard.refresh(
      g1_config(),
      g1_signer(),
      g1_signer(),
      store,
      1000000L,
      issued.refresh.token,
      "jti-r-only-next",
    ) {
    Err(@moongard.RefreshErr::Revoked(_)) => ()
    _ => abort("refresh 族应已撤")
  }
  match @moongard.revoke_session_family(store, rev, "", 1700000L) {
    Err(
      @moongard.RevokeSessionErr::Input(
        @moongard.SessionInputErr::EmptyFamilyId,
      ),
    ) => ()
    _ => abort("空 family_id 应 RevokeSessionErr::Input")
  }
}

///|
async test "session: revoke_session_family 聚合存储失败" {
  let mem = @memstore.MemRefreshStore::new()
  let store : &@moongard.RefreshStore = mem
  let issued = login(store, "fam-only-fail", "jti-only-fail-r")
  let partial = PartialRevocationStore::new(true, false)
  let rev : &@moongard.RevocationStore = partial
  match @moongard.revoke_session_family(store, rev, "fam-only-fail", 1700000L) {
    Err(@moongard.RevokeSessionErr::Failed(errs)) => {
      assert_eq(errs.length(), 1)
      assert_true(errs[0] is @moongard.StoreError::Backend(_))
    }
    _ => abort("按族吊销部分失败应 Failed")
  }
  match
    @moongard.refresh(
      g1_config(),
      g1_signer(),
      g1_signer(),
      store,
      1000001L,
      issued.token,
      "jti-only-fail-r2",
    ) {
    Err(@moongard.RefreshErr::Revoked(_)) => ()
    _ => abort("refresh 撤族应已生效")
  }
}
