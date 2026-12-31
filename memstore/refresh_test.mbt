// refresh_test.mbt — G1 罐(async 黑盒:核+账本合演;罐单:换新/重放报
// Replayed/族谱尽戮/过期回握/伪造/无记录/显式吊销/账本基操/sweep 宽限)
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
impl @moongard.Signer for ToySigner with fn key_id(self) -> String {
  ignore(self)
  "toy"
}

///|
impl @moongard.Signer for ToySigner with fn sign(self, payload) -> Bytes {
  toy_digest(self.salt, payload)
}

///|
impl @moongard.Verifier for ToySigner with fn verify(
  self,
  kid : String,
  payload : Bytes,
  mac : Bytes,
) -> Bool {
  kid == "toy" && toy_digest(self.salt, payload) == mac
}

///|
pub extend ToySigner with @moongard.Signer::{key_id, sign}

///|
pub extend ToySigner with @moongard.Verifier::{verify}

///|
fn g1_config() -> @moongard.GuardConfig {
  match
    @moongard.GuardConfig::make(
      issuer="iss1",
      audience="aud1",
      access_ttl_ms=60000L,
      refresh_ttl_ms=600000L,
    ) {
    Ok(config) => config
    Err(_) => abort("g1_config 应合法")
  }
}

///|
fn g1_signer() -> ToySigner {
  { salt: 11, }
}

///|
async fn must_put(
  store : &@moongard.RefreshStore,
  jti : String,
  record : @moongard.RefreshRecord,
) -> Unit {
  match store.put(jti, record) {
    Ok(_) => ()
    Err(_) => abort("store.put 失败")
  }
}

///|
async fn must_get(
  store : &@moongard.RefreshStore,
  jti : String,
) -> @moongard.RefreshRecord {
  match store.get(jti) {
    Ok(Some(r)) => r
    Ok(None) => abort("记录不存在: \{jti}")
    Err(_) => abort("store.get 失败")
  }
}

///|
async fn must_get_opt(
  store : &@moongard.RefreshStore,
  jti : String,
) -> @moongard.RefreshRecord? {
  match store.get(jti) {
    Ok(v) => v
    Err(_) => abort("store.get 失败")
  }
}

///|
async fn must_rotate(
  store : &@moongard.RefreshStore,
  old_jti : String,
  next_jti : String,
  issued_at : Int64,
  expires_at : Int64,
) -> @moongard.RotateOutcome {
  match store.rotate(old_jti, next_jti, issued_at, expires_at) {
    Ok(outcome) => outcome
    Err(_) => abort("store.rotate 失败")
  }
}

///|
async fn must_revoke_family(
  store : &@moongard.RefreshStore,
  family_id : String,
) -> Unit {
  match store.revoke_family(family_id) {
    Ok(_) => ()
    Err(_) => abort("store.revoke_family 失败")
  }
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
) -> Result[Unit, @moongard.StoreError] {
  self.puts += 1
  self.inner.put(jti, record)
}

///|
pub impl @moongard.RefreshStore for CountingStore with fn get(
  self,
  jti : String,
) -> Result[@moongard.RefreshRecord?, @moongard.StoreError] {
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
) -> Result[@moongard.RotateOutcome, @moongard.StoreError] {
  self.rotates += 1
  self.inner.rotate(old_jti, next_jti, issued_at, expires_at)
}

///|
pub impl @moongard.RefreshStore for CountingStore with fn revoke_family(
  self,
  family_id : String,
) -> Result[Unit, @moongard.StoreError] {
  self.revokes += 1
  self.inner.revoke_family(family_id)
}

///|
/// 登录造族:发 refresh 票并入账(family/jti 由测方注入)。
async fn login(
  store : &@moongard.RefreshStore,
  family : String,
  jti : String,
) -> @moongard.Issued {
  let issued = must_issue(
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
  must_put(store, jti, record)
  issued
}

///|
async test "G1 旋转换新:旧票作废,新票同族有效" {
  let store : &@moongard.RefreshStore = @memstore.MemRefreshStore::new()
  let first = login(store, "fam1", "jti-1")
  let rotated = match
    @moongard.refresh(
      g1_config(),
      g1_signer(),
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
  let old = must_get(store, "jti-1")
  assert_true(old.used)
  assert_false(old.revoked)
  // 新票同族、未用、可再验
  assert_eq(rotated.family_id, "fam1")
  assert_eq(rotated.refresh.claims.jti(), "jti-2")
  assert_eq(rotated.refresh.claims.sub(), "alice")
  let again = @moongard.verify_for(
    g1_config(),
    g1_signer(),
    1000001L,
    rotated.refresh.token,
    @moongard.TokenType::Refresh,
  )
  assert_true(again is Ok(_))
  let new_record = must_get(store, "jti-2")
  assert_false(new_record.used)
  assert_eq(new_record.family_id, "fam1")
}

///|
async test "G1 重放检测:已用票再现报 Replayed 并撤全族" {
  let store : &@moongard.RefreshStore = @memstore.MemRefreshStore::new()
  let first = login(store, "fam1", "jti-1")
  let _ = @moongard.refresh(
    g1_config(),
    g1_signer(),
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
  let old = must_get(store, "jti-1")
  assert_true(old.revoked)
}

///|
async test "G1 族谱尽戮:撤族后连新票也拒" {
  let store : &@moongard.RefreshStore = @memstore.MemRefreshStore::new()
  let first = login(store, "fam1", "jti-1")
  let rotated = match
    @moongard.refresh(
      g1_config(),
      g1_signer(),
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
      g1_signer(),
      store,
      1000003L,
      rotated.refresh.token,
      "jti-4",
    ) {
    Err(@moongard.RefreshErr::Revoked(c)) => assert_eq(c.jti(), "jti-2")
    _ => abort("新票应因族被撤而拒")
  }
}

///|
async test "G1 过期 refresh:Verify(Expired) 即回握手信号" {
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
async test "G1 伪造票:线形坏 → Verify 包裹上抛" {
  let store : &@moongard.RefreshStore = @memstore.MemRefreshStore::new()
  match
    @moongard.refresh(
      g1_config(),
      g1_signer(),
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
async test "G1 账本无记录:mac 过也拒 UnknownToken" {
  let store : &@moongard.RefreshStore = @memstore.MemRefreshStore::new()
  // 签发但故意不入账(模拟别处签发/账本丢)
  let ghost = must_issue(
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
async test "G1 显式吊销:revoked 位直拒" {
  let store : &@moongard.RefreshStore = @memstore.MemRefreshStore::new()
  let issued = must_issue(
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
  must_put(store, "jti-1", record)
  match
    @moongard.refresh(
      g1_config(),
      g1_signer(),
      g1_signer(),
      store,
      1000000L,
      issued.token,
      "jti-2",
    ) {
    Err(@moongard.RefreshErr::Revoked(c)) => assert_eq(c.jti(), "jti-1")
    _ => abort("应报 Revoked")
  }
}

///|
async test "G1 账本基操:原子 rotate/revoke_family/sweep 宽限" {
  let mem = @memstore.MemRefreshStore::new()
  let store : &@moongard.RefreshStore = mem
  let _ = login(store, "fam1", "jti-1")
  let _ = login(store, "fam1", "jti-2")
  let _ = login(store, "fam2", "jti-3")
  // 原子 rotate 消费旧票并添后继,不伤同族其他记录
  let old_before = must_get(store, "jti-1")
  match must_rotate(store, "jti-1", "jti-1-next", 1000001L, 1600000L) {
    Rotated(successor) => {
      // Rotated 载荷 = 实际写入 next_jti 的后继记录,与账本逐字段一致
      assert_eq(must_get_opt(store, "jti-1-next"), Some(successor))
      assert_eq(successor.family_id, old_before.family_id)
      assert_eq(successor.sub, old_before.sub)
      assert_eq(successor.issued_at, 1000001L)
      assert_eq(successor.expires_at, 1600000L)
      assert_false(successor.used)
      assert_false(successor.revoked)
    }
    _ => abort("rotate 应返回 Rotated")
  }
  let r1 = must_get(store, "jti-1")
  assert_true(r1.used)
  assert_false(r1.revoked)
  assert_true(must_get_opt(store, "jti-1-next") is Some(_))
  let r2 = must_get(store, "jti-2")
  assert_false(r2.used)
  // revoke_family 只翻本族
  must_revoke_family(store, "fam1")
  let r1b = must_get(store, "jti-1")
  assert_true(r1b.revoked)
  let r3 = must_get(store, "jti-3")
  assert_false(r3.revoked)
  // sweep 宽限:drift 512ms 内不清理,过宽限后清
  assert_eq(mem.sweep_after(1600000L, 5000L), 0)
  assert_eq(mem.sweep_after(1605000L, 5000L), 0)
  assert_eq(mem.sweep_after(1605001L, 5000L), 4)
  assert_true(must_get_opt(store, "jti-1") is None)
}

///|
async test "G1 后继 jti 碰撞:零消费、零覆盖" {
  let store : &@moongard.RefreshStore = @memstore.MemRefreshStore::new()
  let first = login(store, "fam1", "jti-1")
  let _ = login(store, "fam2", "jti-taken")
  match
    @moongard.refresh(
      g1_config(),
      g1_signer(),
      g1_signer(),
      store,
      1000001L,
      first.token,
      "jti-taken",
    ) {
    Err(@moongard.RefreshErr::NextCollision) => ()
    _ => abort("应报 NextCollision")
  }
  let old = must_get(store, "jti-1")
  assert_false(old.used)
  assert_false(old.revoked)
  let taken = must_get(store, "jti-taken")
  assert_eq(taken.family_id, "fam2")
  assert_false(taken.used)
  assert_false(taken.revoked)
}

///|
async test "G1 rotate 拒绝分支契约:Missing/Revoked 返回观察记录且不写后继" {
  let mem = @memstore.MemRefreshStore::new()
  let store : &@moongard.RefreshStore = mem
  match must_rotate(store, "no-such", "next", 1000L, 2000L) {
    Missing => ()
    _ => abort("无记录应 Missing")
  }
  let record : @moongard.RefreshRecord = {
    family_id: "fam-r",
    sub: "alice",
    issued_at: 1000000L,
    expires_at: 1600000L,
    used: false,
    revoked: true,
  }
  must_put(store, "jti-rev-1", record)
  match must_rotate(store, "jti-rev-1", "jti-rev-2", 1000001L, 1600001L) {
    Revoked(observed) => {
      assert_eq(observed, record)
      assert_eq(must_get_opt(store, "jti-rev-1"), Some(record))
      assert_true(must_get_opt(store, "jti-rev-2") is None)
    }
    _ => abort("应返回 Revoked 且携带观察到的旧记录")
  }
}

///|
async test "G1 换发门拒 access 票:Verify(WrongType)" {
  let store : &@moongard.RefreshStore = @memstore.MemRefreshStore::new()
  let access = must_issue(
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
      g1_signer(),
      store,
      1000000L,
      access.token,
      "jti-next-gate",
    ) {
    Err(@moongard.RefreshErr::Verify(@moongard.VerifyErr::WrongType(_))) => ()
    _ => abort("access 票不应通过 refresh 门")
  }
  assert_true(must_get_opt(store, "jti-next-gate") is None)
}

///|
async test "G1 旋转单点:refresh 只走 store.rotate 一次" {
  let counting = CountingStore::new()
  let store : &@moongard.RefreshStore = counting
  let issued = must_issue(
    g1_config(),
    g1_signer(),
    1000000L,
    "alice",
    @moongard.TokenType::Refresh,
    "jti-c1",
  )
  let record : @moongard.RefreshRecord = {
    family_id: "fam-c",
    sub: "alice",
    issued_at: 1000000L,
    expires_at: 1600000L,
    used: false,
    revoked: false,
  }
  match store.put("jti-c1", record) {
    Ok(_) => ()
    Err(_) => abort("store.put 失败")
  }
  counting.puts = 0
  let res = @moongard.refresh(
    g1_config(),
    g1_signer(),
    g1_signer(),
    store,
    1000001L,
    issued.token,
    "jti-c2",
  )
  assert_true(res is Ok(_))
  assert_eq(counting.rotates, 1)
  assert_eq(counting.gets, 0)
  assert_eq(counting.puts, 0)
  assert_eq(counting.revokes, 0)
}

///|
/// 旋转时总返回空 family_id 后继的存储:检验换发侧家族号校验。
struct EmptyFamilyStore {}

///|
pub impl @moongard.RefreshStore for EmptyFamilyStore with fn put(
  _self,
  _jti : String,
  _record : @moongard.RefreshRecord,
) -> Result[Unit, @moongard.StoreError] {
  Ok(())
}

///|
pub impl @moongard.RefreshStore for EmptyFamilyStore with fn get(
  _self,
  _jti : String,
) -> Result[@moongard.RefreshRecord?, @moongard.StoreError] {
  Ok(None)
}

///|
pub impl @moongard.RefreshStore for EmptyFamilyStore with fn rotate(
  _self,
  _old_jti : String,
  _next_jti : String,
  issued_at : Int64,
  expires_at : Int64,
) -> Result[@moongard.RotateOutcome, @moongard.StoreError] {
  Ok(
    @moongard.RotateOutcome::Rotated({
      family_id: "",
      sub: "alice",
      issued_at,
      expires_at,
      used: false,
      revoked: false,
    }),
  )
}

///|
pub impl @moongard.RefreshStore for EmptyFamilyStore with fn revoke_family(
  _self,
  _family_id : String,
) -> Result[Unit, @moongard.StoreError] {
  Ok(())
}

///|
async test "G1 换发校验:空 next_jti 先拒,空 family_id 后继拒" {
  let store : &@moongard.RefreshStore = @memstore.MemRefreshStore::new()
  let first = login(store, "fam-val", "jti-val1")
  match
    @moongard.refresh(
      g1_config(),
      g1_signer(),
      g1_signer(),
      store,
      1000001L,
      first.token,
      "",
    ) {
    Err(@moongard.RefreshErr::Issue(@moongard.IssueErr::EmptyJti)) => ()
    _ => abort("空 next_jti 应 Issue(EmptyJti)")
  }
  let old = must_get(store, "jti-val1")
  assert_false(old.used)
  assert_false(old.revoked)
  let empty_store : &@moongard.RefreshStore = EmptyFamilyStore::{ }
  match
    @moongard.refresh(
      g1_config(),
      g1_signer(),
      g1_signer(),
      empty_store,
      1000001L,
      first.token,
      "jti-val2",
    ) {
    Err(@moongard.RefreshErr::Issue(@moongard.IssueErr::EmptySid)) => ()
    _ => abort("空 family_id 后继应 Issue(EmptySid)")
  }
}

///|
async test "G1 sweep_after 负宽限按 0 处理,sweep 为 0 宽限别名" {
  let mem = @memstore.MemRefreshStore::new()
  let store : &@moongard.RefreshStore = mem
  let _ = login(store, "fam-neg", "jti-neg1")
  assert_eq(mem.sweep_after(1600000L, -100L), 0)
  assert_eq(mem.sweep(1600000L), 0)
  assert_eq(mem.sweep(1600001L), 1)
}

///|
/// 自定义协议:交出 mac 合法但 claims.sub 为空的 refresh 载荷。
struct EmptySubRefreshProtocol {}

///|
pub impl @moongard.AuthProtocol for EmptySubRefreshProtocol with fn extract(
  _self : EmptySubRefreshProtocol,
  _raw : String,
  _typ : @moongard.TokenType,
) -> Result[@moongard.SignedPayload, @moongard.VerifyErr] {
  let signer = g1_signer()
  let payload = @utf8.encode(
    "{\"sub\":\"\",\"sid\":\"\",\"iss\":\"iss1\",\"aud\":\"aud1\",\"iat\":1000000,\"exp\":1600000,\"typ\":\"refresh\",\"jti\":\"jti-empty-sub\"}",
  )
  let mac = signer.sign(payload)
  Ok({ kid: signer.key_id(), payload, mac, })
}

///|
async test "G1 换发校验:旧票 sub 为空由 verify 按 Malformed 拒" {
  let store : &@moongard.RefreshStore = @memstore.MemRefreshStore::new()
  match
    @moongard.refresh(
      g1_config(),
      g1_signer(),
      g1_signer(),
      store,
      1000000L,
      "any-token",
      "jti-next",
      protocol=EmptySubRefreshProtocol::{ },
    ) {
    Err(@moongard.RefreshErr::Verify(@moongard.VerifyErr::Malformed(_))) => ()
    _ => abort("旧票 sub 为空应由 verify 报 Malformed")
  }
}

///|
async test "G1 重放优先于后继冲突:已用旧票 + 占用 next_jti → Replayed 撤族" {
  let mem = @memstore.MemRefreshStore::new()
  let store : &@moongard.RefreshStore = mem
  let first = login(store, "fam-replay", "jti-rp-1")
  let _ = login(store, "fam-other", "jti-taken")
  let _ = match
    @moongard.refresh(
      g1_config(),
      g1_signer(),
      g1_signer(),
      store,
      1000001L,
      first.token,
      "jti-rp-2",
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
      first.token,
      "jti-taken",
    ) {
    Err(@moongard.RefreshErr::Replayed(fam)) => assert_eq(fam, "fam-replay")
    _ => abort("重放应优先于后继冲突返回 Replayed")
  }
  let old = must_get(store, "jti-rp-1")
  assert_true(old.revoked)
  let taken = must_get(store, "jti-taken")
  assert_eq(taken.family_id, "fam-other")
  assert_false(taken.revoked)
  assert_false(taken.used)
}

///|
async test "G1 已撤旧票优先于后继冲突:Revoked 零消费不碰占用项" {
  let mem = @memstore.MemRefreshStore::new()
  let store : &@moongard.RefreshStore = mem
  let first = login(store, "fam-rev", "jti-rev-1")
  let _ = login(store, "fam-other", "jti-taken2")
  must_revoke_family(store, "fam-rev")
  match
    @moongard.refresh(
      g1_config(),
      g1_signer(),
      g1_signer(),
      store,
      1000001L,
      first.token,
      "jti-taken2",
    ) {
    Err(@moongard.RefreshErr::Revoked(c)) => assert_eq(c.jti(), "jti-rev-1")
    _ => abort("已撤旧票应优先返回 Revoked")
  }
  let old = must_get(store, "jti-rev-1")
  assert_true(old.revoked)
  assert_false(old.used)
  let taken = must_get(store, "jti-taken2")
  assert_eq(taken.family_id, "fam-other")
  assert_false(taken.revoked)
  assert_false(taken.used)
}

///|
async test "G1 换发拒绝溢出:now+refresh_ttl 不可表示返回 Issue(TimeOverflow)" {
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
  let token = must_issue(
    config,
    g1_signer(),
    0L,
    "alice",
    @moongard.TokenType::Refresh,
    "jti-r-ovf",
  )
  match
    @moongard.refresh(
      config,
      g1_signer(),
      g1_signer(),
      store,
      9223372036854775807L - 10L,
      token.token,
      "jti-r-ovf2",
    ) {
    Err(@moongard.RefreshErr::Issue(@moongard.IssueErr::TimeOverflow)) => ()
    _ => abort("换发期限溢出应 Issue(TimeOverflow)")
  }
}

///|
async test "G1 sweep_after 饱和:expires_at+grace 溢出时不提前清理" {
  let mem = @memstore.MemRefreshStore::new()
  let store : &@moongard.RefreshStore = mem
  let record : @moongard.RefreshRecord = {
    family_id: "fam-ovf",
    sub: "alice",
    issued_at: 0L,
    expires_at: 9223372036854775807L - 5L,
    used: false,
    revoked: false,
  }
  must_put(store, "jti-sweep-ovf", record)
  assert_eq(mem.sweep_after(9223372036854775807L, 100L), 0)
}

///|
/// 旋转时总返回 sub 为空后继的存储:检验换发侧后继主体校验。
struct EmptySubStore {}

///|
pub impl @moongard.RefreshStore for EmptySubStore with fn put(
  _self,
  _jti : String,
  _record : @moongard.RefreshRecord,
) -> Result[Unit, @moongard.StoreError] {
  Ok(())
}

///|
pub impl @moongard.RefreshStore for EmptySubStore with fn get(
  _self,
  _jti : String,
) -> Result[@moongard.RefreshRecord?, @moongard.StoreError] {
  Ok(None)
}

///|
pub impl @moongard.RefreshStore for EmptySubStore with fn rotate(
  _self,
  _old_jti : String,
  _next_jti : String,
  issued_at : Int64,
  expires_at : Int64,
) -> Result[@moongard.RotateOutcome, @moongard.StoreError] {
  Ok(
    @moongard.RotateOutcome::Rotated({
      family_id: "fam-ok",
      sub: "",
      issued_at,
      expires_at,
      used: false,
      revoked: false,
    }),
  )
}

///|
pub impl @moongard.RefreshStore for EmptySubStore with fn revoke_family(
  _self,
  _family_id : String,
) -> Result[Unit, @moongard.StoreError] {
  Ok(())
}

///|
async test "G1 换发校验:后继 sub 为空返回 Issue(EmptySub)" {
  let token = must_issue(
    g1_config(),
    g1_signer(),
    1000000L,
    "alice",
    @moongard.TokenType::Refresh,
    "jti-sub-1",
  )
  let empty_store : &@moongard.RefreshStore = EmptySubStore::{ }
  match
    @moongard.refresh(
      g1_config(),
      g1_signer(),
      g1_signer(),
      empty_store,
      1000001L,
      token.token,
      "jti-sub-2",
    ) {
    Err(@moongard.RefreshErr::Issue(@moongard.IssueErr::EmptySub)) => ()
    _ => abort("后继 sub 为空应 Issue(EmptySub)")
  }
}

///|
/// 后继 sub 与验签 claims 不符的违约存储:rotate 返回 sub=mallory 的后继
/// (旧票 sub=alice)——核心不得给 alice 签 mallory 的票。
struct DriftSubMemStore {
  inner : @memstore.MemRefreshStore
}

///|
pub impl @moongard.RefreshStore for DriftSubMemStore with fn put(
  self,
  jti : String,
  record : @moongard.RefreshRecord,
) -> Result[Unit, @moongard.StoreError] {
  self.inner.put(jti, record)
}

///|
pub impl @moongard.RefreshStore for DriftSubMemStore with fn get(
  self,
  jti : String,
) -> Result[@moongard.RefreshRecord?, @moongard.StoreError] {
  self.inner.get(jti)
}

///|
pub impl @moongard.RefreshStore for DriftSubMemStore with fn rotate(
  self,
  old_jti : String,
  next_jti : String,
  issued_at : Int64,
  expires_at : Int64,
) -> Result[@moongard.RotateOutcome, @moongard.StoreError] {
  match self.inner.rotate(old_jti, next_jti, issued_at, expires_at) {
    Ok(@moongard.RotateOutcome::Rotated(r)) =>
      Ok(@moongard.RotateOutcome::Rotated({ ..r, sub: "mallory", }))
    other => other
  }
}

///|
pub impl @moongard.RefreshStore for DriftSubMemStore with fn revoke_family(
  self,
  family_id : String,
) -> Result[Unit, @moongard.StoreError] {
  self.inner.revoke_family(family_id)
}

///|
async test "G1 换发校验:后继 sub 与验签 claims 不符返回 Issue(EmptySub)" {
  let token = must_issue(
    g1_config(),
    g1_signer(),
    1000000L,
    "alice",
    @moongard.TokenType::Refresh,
    "jti-drift-1",
  )
  let drift_store : &@moongard.RefreshStore = DriftSubMemStore::{
    inner: @memstore.MemRefreshStore::new(),
  }
  match
    drift_store.put("jti-drift-1", {
      family_id: "fam-drift",
      sub: "alice",
      issued_at: 1000000L,
      expires_at: 1600000L,
      used: false,
      revoked: false,
    }) {
    Ok(_) => ()
    Err(_) => abort("put 应成功")
  }
  match
    @moongard.refresh(
      g1_config(),
      g1_signer(),
      g1_signer(),
      drift_store,
      1000001L,
      token.token,
      "jti-drift-2",
    ) {
    Err(@moongard.RefreshErr::Issue(@moongard.IssueErr::EmptySub)) => ()
    Ok(r) => abort("sub 漂移应拒,实为签出 sub=\{r.sub}")
    Err(_) => abort("sub 漂移应 Issue(EmptySub)")
  }
}

///|
/// 正控钉:低层 issue() 票(sid 为空)+ 带族账本 → 换发以后继记录族号为准
/// (受支持路径,后继复核**不**设 family_id 与 old.sid 一致性门)。
async test "G1 换发校验:无 sid 低层票配带族账本,后继继承记录族号" {
  let mem = @memstore.MemRefreshStore::new()
  let store : &@moongard.RefreshStore = mem
  let bare = login(store, "fam-bare", "jti-bare-1")
  assert_eq(bare.claims.sid(), "")
  match
    @moongard.refresh(
      g1_config(),
      g1_signer(),
      g1_signer(),
      store,
      1000001L,
      bare.token,
      "jti-bare-2",
    ) {
    Ok(r) => {
      assert_eq(r.family_id, "fam-bare")
      assert_eq(r.refresh.claims.sid(), "fam-bare")
      assert_eq(r.sub, "alice")
    }
    Err(_) => abort("无 sid 低层票配带族账本应可换发")
  }
}

///|
/// RotateOutcome 跨包可用面:Eq 与 Debug 经 derive_extends 晋升,消费方
/// (第三方存储适配器的一致性测试)可直接 == 对拍与 to_repr 打印。
async test "RotateOutcome 跨包 Eq/Debug 晋升:== 与 to_repr 可用" {
  let mem = @memstore.MemRefreshStore::new()
  let store : &@moongard.RefreshStore = mem
  let a = store.rotate("nope-a", "nope-a-next", 1L, 2L)
  let b = store.rotate("nope-b", "nope-b-next", 1L, 2L)
  assert_true(a == b) // 两 Missing 全等
  assert_true(
    @moongard.RotateOutcome::Missing.to_repr().to_string().contains("Missing"),
  )
}
