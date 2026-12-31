// refresh_test.mbt — G1 罐(黑盒:核+账本合演;罐单:换新/重放报
// Replayed/族谱尽戮/过期回握/伪造/无记录/显式吊销/账本基操)
// 语义基准:refresh 只管 refresh 串;过期 Verify(Expired) = 回握手信号。

///|
/// 玩具签名者(与 G0 同款 deterministic 滚动,只验逻辑不验强度)。
struct ToySigner {
  salt : Int32
}

///|
fn toy_digest(salt : Int32, payload : Bytes) -> Bytes {
  let mut acc = 5381 + salt
  let n = payload.length()
  let mut i = 0
  while i < n {
    acc = (acc * 33 + payload[i].to_int()) & 0x7FFFFFFF
    i += 1
  }
  @utf8.encode("toy:\{acc}")
}

///|
impl @moongard.Signer for ToySigner with fn sign(self, payload) -> Bytes {
  toy_digest(self.salt, payload)
}

///|
impl @moongard.Signer for ToySigner with fn verify(self, payload, mac) -> Bool {
  toy_digest(self.salt, payload) == mac
}

///|
fn g1_config() -> @moongard.GuardConfig {
  @moongard.GuardConfig::make(
    issuer="iss1",
    audience="aud1",
    access_ttl_ms=60000L,
    refresh_ttl_ms=600000L,
  )
}

///|
fn g1_signer() -> &@moongard.Signer {
  let toy : ToySigner = { salt: 11, }
  toy
}

///|
/// 旋转核观察口:只计四个端口调用,不改 MemRefreshStore 语义。
struct CountingStore {
  inner : @memstore.MemRefreshStore
  mut gets : Int32
  mut rotates : Int32
  mut puts : Int32
  mut revokes : Int32
}

///|
fn CountingStore::new() -> CountingStore {
  {
    inner: @memstore.MemRefreshStore::new(),
    gets: 0,
    rotates: 0,
    puts: 0,
    revokes: 0,
  }
}

///|
pub impl @moongard.RefreshStore for CountingStore with fn put(
  self,
  jti : String,
  record : @moongard.RefreshRecord,
) -> Unit {
  self.puts += 1
  self.inner.put(jti, record)
}

///|
pub impl @moongard.RefreshStore for CountingStore with fn get(
  self,
  jti : String,
) -> @moongard.RefreshRecord? {
  self.gets += 1
  self.inner.get(jti)
}

///|
pub impl @moongard.RefreshStore for CountingStore with fn rotate(
  self,
  old_jti : String,
  next_jti : String,
  issued_at : Int64,
  expires_at : Int64,
) -> @moongard.RotateOutcome {
  self.rotates += 1
  self.inner.rotate(old_jti, next_jti, issued_at, expires_at)
}

///|
pub impl @moongard.RefreshStore for CountingStore with fn revoke_family(
  self,
  family_id : String,
) -> Unit {
  self.revokes += 1
  self.inner.revoke_family(family_id)
}

///|
/// 登录造族:发 refresh 票并入账(family/jti 由测方注入)。
fn login(
  store : &@moongard.RefreshStore,
  family : String,
  jti : String,
) -> @moongard.Issued {
  let issued = @moongard.issue(
    g1_config(),
    g1_signer(),
    1000000L,
    "alice",
    @moongard.TokenType::Refresh,
    jti,
  )
  let record : @moongard.RefreshRecord = {
    family_id: family,
    sub: "alice",
    issued_at: 1000000L,
    expires_at: 1600000L,
    used: false,
    revoked: false,
  }
  store.put(jti, record)
  issued
}

///|
test "G1 旋转换新:旧票作废,新票同族有效" {
  let store : &@moongard.RefreshStore = @memstore.MemRefreshStore::new()
  let first = login(store, "fam1", "jti-1")
  let rotated = match
    @moongard.refresh(
      g1_config(),
      g1_signer(),
      store,
      1000001L,
      first.token,
      "jti-2",
    ) {
    Ok(r) => r
    Err(_) => abort("换新应成")
  }
  // 旧票已 used
  let old = match store.get("jti-1") {
    Some(r) => r
    None => abort("旧票不应消失")
  }
  assert_true(old.used)
  assert_false(old.revoked)
  // 新票同族、未用、可再验
  assert_eq(rotated.family_id, "fam1")
  assert_eq(rotated.refresh.claims.jti, "jti-2")
  assert_eq(rotated.refresh.claims.sub, "alice")
  let again = @moongard.verify_for(
    g1_config(),
    g1_signer(),
    1000001L,
    rotated.refresh.token,
    @moongard.TokenType::Refresh,
  )
  assert_true(again is Ok(_))
  let new_record = match store.get("jti-2") {
    Some(r) => r
    None => abort("新票应已入账")
  }
  assert_false(new_record.used)
  assert_eq(new_record.family_id, "fam1")
}

///|
test "G1 重放检测:已用票再现报 Replayed 并撤全族" {
  let store : &@moongard.RefreshStore = @memstore.MemRefreshStore::new()
  let first = login(store, "fam1", "jti-1")
  let _ = @moongard.refresh(
    g1_config(),
    g1_signer(),
    store,
    1000001L,
    first.token,
    "jti-2",
  )
  // 已用旧票再现 = 重放
  match
    @moongard.refresh(
      g1_config(),
      g1_signer(),
      store,
      1000002L,
      first.token,
      "jti-3",
    ) {
    Err(@moongard.RefreshErr::Replayed(family)) => assert_eq(family, "fam1")
    _ => abort("应报 Replayed")
  }
  // 撤族生效:账面 revoked 位翻真
  let old = match store.get("jti-1") {
    Some(r) => r
    None => abort("旧票不应消失")
  }
  assert_true(old.revoked)
}

///|
test "G1 族谱尽戮:撤族后连新票也拒" {
  let store : &@moongard.RefreshStore = @memstore.MemRefreshStore::new()
  let first = login(store, "fam1", "jti-1")
  let rotated = match
    @moongard.refresh(
      g1_config(),
      g1_signer(),
      store,
      1000001L,
      first.token,
      "jti-2",
    ) {
    Ok(r) => r
    Err(_) => abort("换新应成")
  }
  let _ = @moongard.refresh(
    g1_config(),
    g1_signer(),
    store,
    1000002L,
    first.token,
    "jti-3",
  )
  // 新票(未用过)也因族被撤而拒,错误携带 claims 供审计
  match
    @moongard.refresh(
      g1_config(),
      g1_signer(),
      store,
      1000003L,
      rotated.refresh.token,
      "jti-4",
    ) {
    Err(@moongard.RefreshErr::Revoked(c)) => assert_eq(c.jti, "jti-2")
    _ => abort("新票应因族被撤而拒")
  }
}

///|
test "G1 过期 refresh:Verify(Expired) 即回握手信号" {
  let store : &@moongard.RefreshStore = @memstore.MemRefreshStore::new()
  let first = login(store, "fam1", "jti-1")
  // token exp = 1000000 + refresh_ttl 600000 = 1600000;+drift 5000 → 界内 1605000 收
  assert_true(
    @moongard.verify(g1_config(), g1_signer(), 1605000L, first.token) is Ok(_),
  )
  // 1605001 起拒:Verify(Expired) 即回握手信号
  match
    @moongard.refresh(
      g1_config(),
      g1_signer(),
      store,
      1605001L,
      first.token,
      "jti-2",
    ) {
    Err(@moongard.RefreshErr::Verify(@moongard.VerifyErr::Expired(_))) => ()
    _ => abort("应报 Verify(Expired)")
  }
}

///|
test "G1 伪造票:线形坏 → Verify 包裹上抛" {
  let store : &@moongard.RefreshStore = @memstore.MemRefreshStore::new()
  match
    @moongard.refresh(
      g1_config(),
      g1_signer(),
      store,
      1000000L,
      "nodot",
      "jti-1",
    ) {
    Err(@moongard.RefreshErr::Verify(@moongard.VerifyErr::Malformed(_))) => ()
    _ => abort("应报 Verify(Malformed)")
  }
}

///|
test "G1 账本无记录:mac 过也拒 UnknownToken" {
  let store : &@moongard.RefreshStore = @memstore.MemRefreshStore::new()
  // 签发但故意不入账(模拟别处签发/账本丢)
  let ghost = @moongard.issue(
    g1_config(),
    g1_signer(),
    1000000L,
    "alice",
    @moongard.TokenType::Refresh,
    "ghost-1",
  )
  match
    @moongard.refresh(
      g1_config(),
      g1_signer(),
      store,
      1000000L,
      ghost.token,
      "jti-1",
    ) {
    Err(@moongard.RefreshErr::UnknownToken) => ()
    _ => abort("应报 UnknownToken")
  }
}

///|
test "G1 显式吊销:revoked 位直拒" {
  let store : &@moongard.RefreshStore = @memstore.MemRefreshStore::new()
  let issued = @moongard.issue(
    g1_config(),
    g1_signer(),
    1000000L,
    "alice",
    @moongard.TokenType::Refresh,
    "jti-1",
  )
  let record : @moongard.RefreshRecord = {
    family_id: "fam1",
    sub: "alice",
    issued_at: 1000000L,
    expires_at: 1060000L,
    used: false,
    revoked: true,
  }
  store.put("jti-1", record)
  match
    @moongard.refresh(
      g1_config(),
      g1_signer(),
      store,
      1000000L,
      issued.token,
      "jti-2",
    ) {
    Err(@moongard.RefreshErr::Revoked(c)) => assert_eq(c.jti, "jti-1")
    _ => abort("应报 Revoked")
  }
}

///|
test "G1 账本基操:原子 rotate/revoke_family/sweep" {
  let mem = @memstore.MemRefreshStore::new()
  let store : &@moongard.RefreshStore = mem
  let _ = login(store, "fam1", "jti-1")
  let _ = login(store, "fam1", "jti-2")
  let _ = login(store, "fam2", "jti-3")
  // 原子 rotate 消费旧票并添后继,不伤同族其他记录
  let old_before = match store.get("jti-1") {
    Some(r) => r
    None => abort("jti-1 应已入账")
  }
  match store.rotate("jti-1", "jti-1-next", 1000001L, 1600000L) {
    Rotated(successor) => {
      // Rotated 载荷 = 实际写入 next_jti 的后继记录,与账本逐字段一致
      assert_eq(store.get("jti-1-next"), Some(successor))
      assert_eq(successor.family_id, old_before.family_id)
      assert_eq(successor.sub, old_before.sub)
      assert_eq(successor.issued_at, 1000001L)
      assert_eq(successor.expires_at, 1600000L)
      assert_false(successor.used)
      assert_false(successor.revoked)
    }
    _ => abort("rotate 应返回 Rotated")
  }
  let r1 = match store.get("jti-1") {
    Some(r) => r
    None => abort("jti-1 应在")
  }
  assert_true(r1.used)
  assert_false(r1.revoked)
  assert_true(store.get("jti-1-next") is Some(_))
  let r2 = match store.get("jti-2") {
    Some(r) => r
    None => abort("jti-2 应在")
  }
  assert_false(r2.used)
  // revoke_family 只翻本族
  store.revoke_family("fam1")
  let r1b = match store.get("jti-1") {
    Some(r) => r
    None => abort("jti-1 应在")
  }
  assert_true(r1b.revoked)
  let r3 = match store.get("jti-3") {
    Some(r) => r
    None => abort("jti-3 应在")
  }
  assert_false(r3.revoked)
  // sweep 清过期:三张初始票与一张后继票都到界
  assert_eq(mem.sweep(1600000L), 0)
  assert_eq(mem.sweep(1600001L), 4)
  assert_true(store.get("jti-1") is None)
}

///|
test "G1 后继 jti 碰撞:零消费、零覆盖" {
  let store : &@moongard.RefreshStore = @memstore.MemRefreshStore::new()
  let first = login(store, "fam1", "jti-1")
  let _ = login(store, "fam2", "jti-taken")
  match
    @moongard.refresh(
      g1_config(),
      g1_signer(),
      store,
      1000001L,
      first.token,
      "jti-taken",
    ) {
    Err(@moongard.RefreshErr::NextCollision) => ()
    _ => abort("应报 NextCollision")
  }
  let old = match store.get("jti-1") {
    Some(r) => r
    None => abort("jti-1 应在")
  }
  assert_false(old.used)
  assert_false(old.revoked)
  let taken = match store.get("jti-taken") {
    Some(r) => r
    None => abort("既有后继名记录应在")
  }
  assert_eq(taken.family_id, "fam2")
  assert_false(taken.used)
}

///|
test "G1 旋转核只走一次原子端口" {
  let spy = CountingStore::new()
  let store : &@moongard.RefreshStore = spy
  let first = login(store, "fam1", "jti-port")
  spy.puts = 0
  let rotated = @moongard.refresh(
    g1_config(),
    g1_signer(),
    store,
    1000001L,
    first.token,
    "jti-port-next",
  )
  assert_true(rotated is Ok(_))
  assert_eq(spy.rotates, 1)
  assert_eq(spy.gets, 0)
  assert_eq(spy.puts, 0)
  assert_eq(spy.revokes, 0)
}

///|
test "G1 rotate 拒绝分支契约:Missing/Revoked 返回观察记录且不写后继" {
  let mem = @memstore.MemRefreshStore::new()
  let store : &@moongard.RefreshStore = mem
  match store.rotate("no-such", "next", 1000L, 2000L) {
    Missing => ()
    _ => abort("无记录应 Missing")
  }
  let issued = @moongard.issue(
    g1_config(),
    g1_signer(),
    1000000L,
    "alice",
    @moongard.TokenType::Refresh,
    "jti-rev-1",
  )
  let record : @moongard.RefreshRecord = {
    family_id: "fam-r",
    sub: "alice",
    issued_at: 1000000L,
    expires_at: 1600000L,
    used: false,
    revoked: true,
  }
  store.put("jti-rev-1", record)
  let _ = issued
  match store.rotate("jti-rev-1", "jti-rev-2", 1000001L, 1600001L) {
    Revoked(observed) => {
      assert_eq(observed, record)
      assert_eq(store.get("jti-rev-1"), Some(record))
      assert_true(store.get("jti-rev-2") is None)
    }
    _ => abort("应返回 Revoked 且携带观察到的旧记录")
  }
}

///|
test "G1 换发门拒 access 票:Verify(WrongType)" {
  let store : &@moongard.RefreshStore = @memstore.MemRefreshStore::new()
  let access = @moongard.issue(
    g1_config(),
    g1_signer(),
    1000000L,
    "alice",
    @moongard.TokenType::Access,
    "jti-access-gate",
  )
  match
    @moongard.refresh(
      g1_config(),
      g1_signer(),
      store,
      1000000L,
      access.token,
      "jti-next-gate",
    ) {
    Err(@moongard.RefreshErr::Verify(@moongard.VerifyErr::WrongType(_))) => ()
    _ => abort("access 票不应通过 refresh 门")
  }
  assert_true(store.get("jti-next-gate") is None)
}
