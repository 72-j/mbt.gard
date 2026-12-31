// token_wbtest.mbt — G0 罐(白盒:构造器/私件直用;黑盒冒烟面由 .mbti 审代偿)
// 罐单(茗篇 §五 G0):签发回环/过期漂移界/iat 未来/篡改拒/iss·aud 错拒/typ 错拒/畸形拒

///|
/// 玩具签名者:deterministic 滚动多项式——测试专用,只验核心逻辑,
/// 不验密码强度(真面 G3 落 mooncry)。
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
impl Signer for ToySigner with fn key_id(self) -> String {
  ignore(self)
  "toy"
}

///|
impl Signer for ToySigner with fn sign(self, payload) -> Bytes {
  toy_digest(self.salt, payload)
}

///|
impl Verifier for ToySigner with fn verify(
  self,
  kid : String,
  payload : Bytes,
  mac : Bytes,
) -> Bool {
  kid == "toy" && toy_digest(self.salt, payload) == mac
}

///|
extend ToySigner with Signer::{key_id, sign}

///|
fn g0_config() -> GuardConfig {
  match
    GuardConfig::make(
      issuer="iss1",
      audience="aud1",
      access_ttl_ms=60000L,
      refresh_ttl_ms=600000L,
    ) {
    Ok(config) => config
    Err(_) => abort("g0_config 应合法")
  }
}

///|
fn g0_signer() -> ToySigner {
  { salt: 7, }
}

///|
test "G0 签发回环:线形 v1 四段,claims 逐字段对上" {
  let config = g0_config()
  let signer = g0_signer()
  let issued = must_issue(
    config,
    signer,
    1000000L,
    "alice",
    TokenType::Access,
    "jti-1",
  )
  assert_eq(issued.claims.sub(), "alice")
  assert_eq(issued.claims.iss(), "iss1")
  assert_eq(issued.claims.aud(), "aud1")
  assert_eq(issued.claims.iat(), 1000000L)
  assert_eq(issued.claims.exp(), 1060000L)
  assert_eq(issued.claims.typ(), TokenType::Access)
  assert_eq(issued.claims.jti(), "jti-1")
  assert_true(issued.token.contains("."))
  match verify(config, signer, 1000000L, issued.token) {
    Ok(c) => assert_eq(c, issued.claims)
    Err(_) => abort("回环失败")
  }
}

///|
test "G0 过期与漂移界:exp+drift 收,再一毫秒拒且带 claims" {
  let config = g0_config()
  let signer = g0_signer()
  let issued = must_issue(
    config,
    signer,
    1000000L,
    "alice",
    TokenType::Access,
    "jti-2",
  )
  // exp = 1060000,drift 5000 → 界内 1065000 收
  assert_true(verify(config, signer, 1065000L, issued.token) is Ok(_))
  // 1065001 拒,错误携带 claims(审计定罪面)
  match verify(config, signer, 1065001L, issued.token) {
    Err(Expired(c)) => assert_eq(c.sub, "alice")
    _ => abort("应过期,实得非 Expired")
  }
}

///|
test "G0 iat 未来:漂移界内收,界外 NotYetValid" {
  let config = g0_config()
  let signer = g0_signer()
  let issued = must_issue(
    config,
    signer,
    1000000L,
    "alice",
    TokenType::Access,
    "jti-3",
  )
  // now = 995000 → iat(1000000) ≤ now+5000 收
  assert_true(verify(config, signer, 995000L, issued.token) is Ok(_))
  // now = 994999 → iat > now+5000 拒
  assert_true(
    verify(config, signer, 994999L, issued.token) is Err(NotYetValid(_)),
  )
}

///|
/// 载荷段首码元 'e'↔'f'(JSON "{" 的 b64 首码元必为 'e',翻转运参与
/// 首字节,不触尾部对齐,保 decode 仍过、只破 mac)。
fn flip_payload_head(token : String) -> String {
  let parts = token.split(".").collect()
  if parts.length() != 4 {
    return token
  }
  let payload = parts[2].to_owned()
  let head = payload[0:1].to_owned()
  let flipped = match head {
    "e" => "f"
    "f" => "e"
    _ => head
  }
  let new_payload = flipped + payload[1:payload.length()].to_owned()
  parts[0].to_owned() +
  "." +
  parts[1].to_owned() +
  "." +
  new_payload +
  "." +
  parts[3].to_owned()
}

///|
test "G0 篡改拒:载荷首字符翻转 mac 即破" {
  let config = g0_config()
  let signer = g0_signer()
  let issued = must_issue(
    config,
    signer,
    1000000L,
    "alice",
    TokenType::Access,
    "jti-4",
  )
  let tampered = flip_payload_head(issued.token)
  match verify(config, signer, 1000000L, tampered) {
    Err(BadMac) => ()
    _ => abort("应 BadMac,实得非 BadMac")
  }
}

///|
test "G0 iss/aud 错拒" {
  let signer = g0_signer()
  let issued = must_issue(
    g0_config(),
    signer,
    1000000L,
    "alice",
    TokenType::Access,
    "jti-5",
  )
  let wrong_iss = match
    GuardConfig::make(
      issuer="other",
      audience="aud1",
      access_ttl_ms=60000L,
      refresh_ttl_ms=600000L,
    ) {
    Ok(config) => config
    Err(_) => abort("wrong_iss 配置应合法")
  }
  assert_true(
    verify(wrong_iss, signer, 1000000L, issued.token) is Err(WrongIssuer(_)),
  )
  let wrong_aud = match
    GuardConfig::make(
      issuer="iss1",
      audience="other",
      access_ttl_ms=60000L,
      refresh_ttl_ms=600000L,
    ) {
    Ok(config) => config
    Err(_) => abort("wrong_aud 配置应合法")
  }
  assert_true(
    verify(wrong_aud, signer, 1000000L, issued.token) is Err(WrongAudience(_)),
  )
}

///|
test "G0 typ 错拒:access 门不收 refresh,refresh 门收" {
  let config = g0_config()
  let signer = g0_signer()
  let issued = must_issue(
    config,
    signer,
    1000000L,
    "alice",
    TokenType::Refresh,
    "jti-6",
  )
  assert_true(
    verify_for(config, signer, 1000000L, issued.token, TokenType::Access)
    is Err(WrongType(_)),
  )
  assert_true(
    verify_for(config, signer, 1000000L, issued.token, TokenType::Refresh)
    is Ok(_),
  )
}

///|
test "G0 畸形拒:无点/坏字母表/坏载荷形" {
  let config = g0_config()
  let signer = g0_signer()
  assert_true(verify(config, signer, 1000000L, "nodot") is Err(Malformed(_)))
  assert_true(verify(config, signer, 1000000L, "a.b") is Err(Malformed(_)))
  assert_true(verify(config, signer, 1000000L, "eyJ.A@") is Err(Malformed(_)))
}

///|
test "G0 b64url 边界:空串往返/垫符拒/尾残拒" {
  let empty = b""
  assert_eq(b64url_decode(b64url_encode(empty)), Some(empty))
  // 垫符 '=' 不收(无垫线形纪律)
  assert_true(b64url_decode("QUJD=") is None)
  // 合法三字组
  assert_true(b64url_decode("QUJD") is Some(_))
  // 尾残留非零拒("AZ" 两码元 12 位,尾 4 位 1001 ≠ 0)
  assert_true(b64url_decode("AZ") is None)
}

///|
test "G0 claims 反解:多余字段无视/缺字段拒/typ 未知拒" {
  let config = g0_config()
  let signer = g0_signer()
  let issued = must_issue(
    config,
    signer,
    1000000L,
    "alice",
    TokenType::Access,
    "jti-x1",
  )
  let _ = issued
  // 多余字段无视(前向兼容)
  let superset = @utf8.encode(
    "{\"sub\":\"alice\",\"sid\":\"\",\"iss\":\"iss1\",\"aud\":\"aud1\",\"iat\":1000000,\"exp\":1060000,\"typ\":\"access\",\"jti\":\"j1\",\"extra\":1}",
  )
  match claims_of_wire(superset) {
    Some(c) => assert_eq(c.sub, "alice")
    None => abort("超集载荷应可解")
  }
  // 缺字段拒
  assert_true(claims_of_wire(@utf8.encode("{\"sub\":\"alice\"}")) is None)
  // typ 未知拒
  let bad_typ = @utf8.encode(
    "{\"sub\":\"a\",\"sid\":\"\",\"iss\":\"i\",\"aud\":\"u\",\"iat\":1,\"exp\":2,\"typ\":\"sha3\",\"jti\":\"j\"}",
  )
  assert_true(claims_of_wire(bad_typ) is None)
}

///|
test "G0 TokenType 线形反解:未知值 None" {
  assert_true(TokenType::of_wire("access") is Some(_))
  assert_true(TokenType::of_wire("refresh") is Some(_))
  assert_true(TokenType::of_wire("sha3") is None)
}

///|
test "G0 claims 转义:引号/反斜杠/控制字符往返" {
  let config = g0_config()
  let signer = g0_signer()
  let sub = "a\"b\\c\nd\te\u{0001}f"
  let jti = "jti-\"\\\u{001F}"
  let issued = must_issue(config, signer, 1000000L, sub, TokenType::Access, jti)
  match verify(config, signer, 1000000L, issued.token) {
    Ok(c) => {
      assert_eq(c.sub, sub)
      assert_eq(c.jti, jti)
    }
    Err(_) => abort("转义往返应成功")
  }
}

///|
test "G0 claims 转义:非 BMP 成对码元往返" {
  let config = g0_config()
  let signer = g0_signer()
  let sub = "alice😀bob"
  let issued = must_issue(
    config,
    signer,
    1000000L,
    sub,
    TokenType::Access,
    "jti-emoji",
  )
  match verify(config, signer, 1000000L, issued.token) {
    Ok(c) => assert_eq(c.sub, sub)
    Err(_) => abort("非 BMP 往返应成功")
  }
}

///|
test "G0 claims 转义:孤立代理项替损为 U+FFFD" {
  let config = g0_config()
  let signer = g0_signer()
  let sub = String::from_array([
    Int32::unsafe_to_char(0xD800),
    Int32::unsafe_to_char(0xE000),
    Int32::unsafe_to_char(0xDC00),
  ])
  let expected = String::from_array([
    Int32::unsafe_to_char(0xFFFD),
    Int32::unsafe_to_char(0xE000),
    Int32::unsafe_to_char(0xFFFD),
  ])
  let issued = must_issue(
    config,
    signer,
    1000000L,
    sub,
    TokenType::Access,
    "jti-lone",
  )
  match verify(config, signer, 1000000L, issued.token) {
    Ok(c) => assert_eq(c.sub, expected)
    Err(_) => abort("孤立代理项应替损而非崩")
  }
}

///|
test "G0 claims 整数解析:严格整数/精度保持/小数与溢出拒" {
  let prefix = "{\"sub\":\"a\",\"sid\":\"\",\"iss\":\"i\",\"aud\":\"u\",\"iat\":1000000,\"exp\":"
  let suffix = ",\"typ\":\"access\",\"jti\":\"j\"}"
  // 超过 2^53 的整数须按字面精确解析,不得经 Double 丢精度
  match claims_of_wire(@utf8.encode("\{prefix}9007199254740993\{suffix}")) {
    Some(c) => assert_eq(c.exp, 9007199254740993L)
    None => abort("大整数应精确解析")
  }
  // 小数/指数/溢出/非数字一律拒
  assert_true(
    claims_of_wire(@utf8.encode("\{prefix}1060000.5\{suffix}")) is None,
  )
  assert_true(claims_of_wire(@utf8.encode("\{prefix}1e6\{suffix}")) is None)
  assert_true(
    claims_of_wire(@utf8.encode("\{prefix}99999999999999999999\{suffix}"))
    is None,
  )
  assert_true(parse_json_i64("-") is None)
  assert_true(parse_json_i64("+1") is None)
  assert_true(parse_json_i64("") is None)
}

///|
test "G0 claims 反解:重复键拒" {
  let dup = @utf8.encode(
    "{\"sub\":\"a\",\"sid\":\"\",\"sub\":\"b\",\"iss\":\"i\",\"aud\":\"u\",\"iat\":1,\"exp\":2,\"typ\":\"access\",\"jti\":\"j\"}",
  )
  assert_true(claims_of_wire(dup) is None)
}

///|
test "G0 线形长度上限:超长票在 base64 解码前拒" {
  let config = g0_config()
  let signer = g0_signer()
  let long = String::make(MAX_WIRE_TOKEN_LEN + 1, 'a')
  assert_true(verify(config, signer, 1000000L, long) is Err(Malformed(_)))
  assert_true(
    verify_for(config, signer, 1000000L, long, TokenType::Access)
    is Err(Malformed(_)),
  )
}

///|
test "G0 claims 整数解析:Int64 边界与溢出/下溢拒" {
  let prefix = "{\"sub\":\"a\",\"sid\":\"\",\"iss\":\"i\",\"aud\":\"u\",\"iat\":-9223372036854775808,\"exp\":"
  let suffix = ",\"typ\":\"access\",\"jti\":\"j\"}"
  let min_i64 = -9223372036854775807L - 1L
  match claims_of_wire(@utf8.encode("\{prefix}9223372036854775807\{suffix}")) {
    Some(c) => {
      assert_eq(c.iat, min_i64)
      assert_eq(c.exp, 9223372036854775807L)
    }
    None => abort("Int64 边界值应可解析")
  }
  assert_true(
    claims_of_wire(@utf8.encode("\{prefix}9223372036854775808\{suffix}"))
    is None,
  )
  let under = "{\"sub\":\"a\",\"sid\":\"\",\"iss\":\"i\",\"aud\":\"u\",\"iat\":-9223372036854775809,\"exp\":2,\"typ\":\"access\",\"jti\":\"j\"}"
  assert_true(claims_of_wire(@utf8.encode(under)) is None)
  // 非整数语法直接拒(小数/指数/尾数)
  assert_true(parse_json_i64("1060000.0") is None)
  assert_true(parse_json_i64("1E6") is None)
}

///|
/// 手工签发任意 claims(绕过 issue 的 TTL 归一)以供畸形时间窗测试。
fn sign_claims_for_test(claims : Claims) -> String {
  let signer = g0_signer()
  let payload = claims_wire(claims)
  "v1." +
  b64url_encode(@utf8.encode(signer.key_id())) +
  "." +
  b64url_encode(payload) +
  "." +
  b64url_encode(signer.sign(payload))
}

///|
test "G0 校验拒绝 exp <= iat 的畸形时间窗" {
  let config = g0_config()
  let signer = g0_signer()
  let equal : Claims = {
    sub: "alice",
    sid: "",
    iss: "iss1",
    aud: "aud1",
    iat: 1000000L,
    exp: 1000000L,
    typ: TokenType::Access,
    jti: "jti-eq",
  }
  match verify(config, signer, 1000000L, sign_claims_for_test(equal)) {
    Err(Expired(c)) => assert_eq(c.jti, "jti-eq")
    _ => abort("exp == iat 应报 Expired")
  }
  let reversed : Claims = {
    sub: "alice",
    sid: "",
    iss: "iss1",
    aud: "aud1",
    iat: 1000000L,
    exp: 999999L,
    typ: TokenType::Access,
    jti: "jti-rev",
  }
  match verify(config, signer, 999990L, sign_claims_for_test(reversed)) {
    Err(Expired(c)) => assert_eq(c.jti, "jti-rev")
    _ => abort("exp < iat 应报 Expired")
  }
}

///|
test "G0 GuardConfig::make 校验:空标识/非正 TTL/负 drift 拒绝" {
  assert_true(
    GuardConfig::make(
      issuer="",
      audience="aud1",
      access_ttl_ms=60000L,
      refresh_ttl_ms=600000L,
    )
    is Err(ConfigError::EmptyIssuer),
  )
  assert_true(
    GuardConfig::make(
      issuer="iss1",
      audience="",
      access_ttl_ms=60000L,
      refresh_ttl_ms=600000L,
    )
    is Err(ConfigError::EmptyAudience),
  )
  assert_true(
    GuardConfig::make(
      issuer="iss1",
      audience="aud1",
      access_ttl_ms=0L,
      refresh_ttl_ms=600000L,
    )
    is Err(ConfigError::NonPositiveAccessTtl),
  )
  assert_true(
    GuardConfig::make(
      issuer="iss1",
      audience="aud1",
      access_ttl_ms=-1L,
      refresh_ttl_ms=600000L,
    )
    is Err(ConfigError::NonPositiveAccessTtl),
  )
  assert_true(
    GuardConfig::make(
      issuer="iss1",
      audience="aud1",
      access_ttl_ms=60000L,
      refresh_ttl_ms=0L,
    )
    is Err(ConfigError::NonPositiveRefreshTtl),
  )
  assert_true(
    GuardConfig::make(
      issuer="iss1",
      audience="aud1",
      access_ttl_ms=60000L,
      refresh_ttl_ms=600000L,
      allowed_drift_ms=-1L,
    )
    is Err(ConfigError::NegativeAllowedDrift),
  )
  assert_true(
    GuardConfig::make(
      issuer="iss1",
      audience="aud1",
      access_ttl_ms=60000L,
      refresh_ttl_ms=600000L,
      allowed_drift_ms=0L,
    )
    is Ok(_),
  )
}

///|
test "G0 b64url 往返:0..64 字节各长度" {
  for len in 0..<=64 {
    let bytes = Bytes::makei(len, fn(i) { ((i * 37 + 11) % 256).to_byte() })
    assert_eq(b64url_decode(b64url_encode(bytes)), Some(bytes))
  }
}

///|
test "G0 线形边界:多点/垫符/空串/异钥全拒" {
  let config = g0_config()
  let signer = g0_signer()
  let issued = must_issue(
    config,
    signer,
    1000000L,
    "alice",
    TokenType::Access,
    "jti-line",
  )
  assert_true(
    verify(config, signer, 1000000L, issued.token + ".x") is Err(Malformed(_)),
  )
  assert_true(
    verify(config, signer, 1000000L, issued.token + "=") is Err(Malformed(_)),
  )
  assert_true(verify(config, signer, 1000000L, "") is Err(Malformed(_)))
  // 段数不足一律 Malformed
  assert_true(verify(config, signer, 1000000L, ".") is Err(Malformed(_)))
  let other : ToySigner = { salt: 8, }
  assert_true(verify(config, other, 1000000L, issued.token) is Err(BadMac))
}

///|
/// 确定性伪随机文本(字符含引号/反斜杠/控制字符,专门喂 jstr)。
fn random_text(seed : Int32, max_len : Int32) -> (String, Int32) {
  let alphabet = "abZ0\"\\\n\t -_"
  let n = alphabet.length()
  let mut s = seed
  let len = s % max_len + 1
  let sb = StringBuilder()
  let mut i = 0
  while i < len {
    s = (s * 37 + 11) & 0x7FFF
    let idx = s % n
    sb.write(alphabet[idx:idx + 1])
    i += 1
  }
  (sb.to_string(), s)
}

///|
test "G0 随机性质:随机 claims 往返与首码元变异拒" {
  let config = g0_config()
  let signer = g0_signer()
  let mut seed = 4321
  let mut round = 0
  while round < 100 {
    let (sub, s1) = random_text(seed, 24)
    let (jti, s2) = random_text(s1, 24)
    seed = s2
    let typ = if seed % 2 == 0 { TokenType::Access } else { TokenType::Refresh }
    let now = 1000000L + seed.to_int64() % 1000L
    let issued = must_issue(config, signer, now, sub, typ, jti)
    match verify(config, signer, now, issued.token) {
      Ok(c) => assert_eq(c, issued.claims)
      Err(_) => abort("随机 claims 往返应成功")
    }
    // 翻转 kid 段首字符 → kid 不符必 BadMac
    let n = issued.token.length()
    let kid_head = if issued.token[3:4] == "a" { "b" } else { "a" }
    let tampered = issued.token[0:3].to_owned() +
      kid_head +
      issued.token[4:n].to_owned()
    assert_true(verify(config, signer, now, tampered) is Err(BadMac))
    round += 1
  }
}

///|
/// 确定性伪随机线形噪声:混入版本前缀、分隔点、base64url 字母、垫符、
/// 空白及非法符号,覆盖解析器的段数/字母表/长度/编码拒绝路径。
fn random_token_noise(seed : Int32, max_len : Int32) -> (String, Int32) {
  let alphabet = "v1=._-+/AZaz09 \n\t\r"
  let n = alphabet.length()
  let mut s = seed
  let len = s % (max_len + 1)
  let sb = StringBuilder()
  let mut i = 0
  while i < len {
    s = (s * 37 + 11) & 0x7FFF
    let idx = s % n
    sb.write(alphabet[idx:idx + 1])
    i += 1
  }
  (sb.to_string(), s)
}

///|
test "G0 随机畸形性质:确定性噪声永不被接受" {
  let config = g0_config()
  let signer = g0_signer()
  let mut seed = 24680
  let mut round = 0
  while round < 256 {
    let (noise, next) = random_token_noise(seed, 96)
    seed = next
    let candidate = if round % 2 == 0 { noise } else { "v1." + noise }
    match verify(config, signer, 1000000L, candidate) {
      Err(_) => ()
      Ok(_) => abort("随机噪声不应构造出可接受 token")
    }
    round += 1
  }
}

///|
test "G0 版本/kid 边界:未知版本与空 kid 拒" {
  let config = g0_config()
  let signer = g0_signer()
  let issued = must_issue(
    config,
    signer,
    1000000L,
    "alice",
    TokenType::Access,
    "jti-ver",
  )
  let parts = issued.token.split(".").collect()
  let bad_ver = "v2." +
    parts[1].to_owned() +
    "." +
    parts[2].to_owned() +
    "." +
    parts[3].to_owned()
  assert_true(verify(config, signer, 1000000L, bad_ver) is Err(Malformed(_)))
  let empty_kid = "v1.." + parts[2].to_owned() + "." + parts[3].to_owned()
  assert_true(verify(config, signer, 1000000L, empty_kid) is Err(Malformed(_)))
}

///|
/// 测试助手:成功路径签发(校验失败即测试失败)。
fn must_issue(
  config : GuardConfig,
  signer : &Signer,
  now : Int64,
  sub : String,
  typ : TokenType,
  jti : String,
) -> Issued {
  match issue(config, signer, now, sub, typ, jti) {
    Ok(issued) => issued
    Err(e) => abort("must_issue 失败: \{e.to_repr()}")
  }
}

///|
test "G0 签发入参校验:空 sub/jti/sid 返回 IssueErr" {
  let config = g0_config()
  let signer = g0_signer()
  assert_true(
    issue(config, signer, 1000000L, "", TokenType::Access, "jti-v")
    is Err(IssueErr::EmptySub),
  )
  assert_true(
    issue(config, signer, 1000000L, "alice", TokenType::Access, "")
    is Err(IssueErr::EmptyJti),
  )
  assert_true(
    issue_with_sid(
      config,
      signer,
      1000000L,
      "",
      TokenType::Access,
      "jti-v",
      "sid-v",
    )
    is Err(IssueErr::EmptySub),
  )
  assert_true(
    issue_with_sid(
      config,
      signer,
      1000000L,
      "alice",
      TokenType::Access,
      "",
      "sid-v",
    )
    is Err(IssueErr::EmptyJti),
  )
  assert_true(
    issue_with_sid(
      config,
      signer,
      1000000L,
      "alice",
      TokenType::Access,
      "jti-v",
      "",
    )
    is Err(IssueErr::EmptySid),
  )
  match
    issue_with_sid(
      config,
      signer,
      1000000L,
      "alice",
      TokenType::Access,
      "jti-v",
      "sid-v",
    ) {
    Ok(issued) => assert_eq(issued.claims.sid(), "sid-v")
    Err(_) => abort("合法参数应签发成功")
  }
}

///|
test "G0 签发拒绝溢出:now+ttl 不可表示返回 IssueErr::TimeOverflow" {
  let config = g0_config()
  let signer = g0_signer()
  let near_max = 9223372036854775807L - 10L
  assert_true(
    issue(config, signer, near_max, "alice", TokenType::Access, "jti-ovf")
    is Err(IssueErr::TimeOverflow),
  )
  assert_true(
    issue_with_sid(
      config,
      signer,
      near_max,
      "alice",
      TokenType::Access,
      "jti-ovf",
      "sid-ovf",
    )
    is Err(IssueErr::TimeOverflow),
  )
}

///|
test "G0 verify 时间比较饱和:exp+drift 溢出按 MAX 不误拒" {
  let config = g0_config()
  let signer = g0_signer()
  let far : Claims = {
    sub: "alice",
    sid: "",
    iss: "iss1",
    aud: "aud1",
    iat: 0L,
    exp: 9223372036854775807L,
    typ: TokenType::Access,
    jti: "jti-sat",
  }
  let token = sign_claims_for_test(far)
  assert_true(verify(config, signer, 9223372036854775807L, token) is Ok(_))
}

///|
test "G0 校验拒绝空标识:空 sub/jti 统一按 Malformed 拒" {
  let config = g0_config()
  let signer = g0_signer()
  let empty_sub : Claims = {
    sub: "",
    sid: "",
    iss: "iss1",
    aud: "aud1",
    iat: 1000000L,
    exp: 1060000L,
    typ: TokenType::Access,
    jti: "jti-es",
  }
  let tok_sub = sign_claims_for_test(empty_sub)
  assert_true(verify(config, signer, 1000000L, tok_sub) is Err(Malformed(_)))
  assert_true(
    verify_for(config, signer, 1000000L, tok_sub, TokenType::Access)
    is Err(Malformed(_)),
  )
  let empty_jti : Claims = {
    sub: "alice",
    sid: "",
    iss: "iss1",
    aud: "aud1",
    iat: 1000000L,
    exp: 1060000L,
    typ: TokenType::Access,
    jti: "",
  }
  let tok_jti = sign_claims_for_test(empty_jti)
  assert_true(verify(config, signer, 1000000L, tok_jti) is Err(Malformed(_)))
  assert_true(
    verify_for(config, signer, 1000000L, tok_jti, TokenType::Access)
    is Err(Malformed(_)),
  )
}

///|
test "G0 GuardConfig 访问器读回校验值" {
  let config = g0_config()
  assert_eq(config.issuer(), "iss1")
  assert_eq(config.audience(), "aud1")
  assert_eq(config.allowed_drift_ms(), 5000L)
  assert_eq(config.access_ttl_ms(), 60000L)
  assert_eq(config.refresh_ttl_ms(), 600000L)
}

///|
test "G0 access_family_deadline 饱和到 Int64::MAX" {
  let config = match
    GuardConfig::make(
      issuer="iss1",
      audience="aud1",
      access_ttl_ms=9223372036854775807L,
      refresh_ttl_ms=1L,
    ) {
    Ok(config) => config
    Err(_) => abort("饱和测试配置应合法")
  }
  assert_eq(
    access_family_deadline(config, 9223372036854775807L - 5L),
    9223372036854775807L,
  )
}

///|
test "G0 GuardConfig 自定义 drift 与 0 边界访问器" {
  let custom = match
    GuardConfig::make(
      issuer="iss1",
      audience="aud1",
      access_ttl_ms=60000L,
      refresh_ttl_ms=600000L,
      allowed_drift_ms=60000L,
    ) {
    Ok(config) => config
    Err(_) => abort("custom 配置应合法")
  }
  assert_eq(custom.allowed_drift_ms(), 60000L)
  assert_eq(custom.access_ttl_ms(), 60000L)
  let zero = match
    GuardConfig::make(
      issuer="iss1",
      audience="aud1",
      access_ttl_ms=60000L,
      refresh_ttl_ms=600000L,
      allowed_drift_ms=0L,
    ) {
    Ok(config) => config
    Err(_) => abort("zero drift 配置应合法")
  }
  assert_eq(zero.allowed_drift_ms(), 0L)
}
