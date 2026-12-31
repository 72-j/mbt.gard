// token.mbt — token 核:签发/校验(定序 JSON 载荷 + base64url 两段 + mac)

///|
/// 线形 token 最大长度(UTF-16 码元):在 base64 解码与 JSON 解析前拦住
/// 超长输入,避免未认证字节放大内存/CPU。
const MAX_WIRE_TOKEN_LEN : Int32 = 16384

///|
/// 签发产物:线形 token(payload.mac 两段)+ 定型 claims。
#derive(Eq, Debug)
pub(all) struct Issued {
  token : String
  claims : Claims
}

///|
/// 已解包但尚未验签的凭据。协议实现只能产出该值，不能直接声明认证后的
/// Claims；核心固定执行 Verifier.verify、claims 解析、时间窗与 typ 校验。
/// `kid` 是签发密钥标识,验签方按它选钥。
pub(all) struct SignedPayload {
  kid : String
  payload : Bytes
  mac : Bytes
}

///|
/// 校验错误:mac 之后的错携带 claims(签名已过,载荷可信,供审计定罪);
/// mac 之前的错不携带(不可信物不外传)。
#derive(Eq, Debug)
pub(all) enum VerifyErr {
  Malformed(String)
  BadMac
  Expired(Claims)
  NotYetValid(Claims)
  WrongIssuer(Claims)
  WrongAudience(Claims)
  WrongType(Claims)
}

///|
/// 签发错误:空 sub/jti/sid 校验失败,或 session 流转中的存储错误。
#derive(Eq, Debug)
pub(all) enum IssueErr {
  /// 主体 sub 为空。
  EmptySub
  /// 令牌 jti 为空。
  EmptyJti
  /// 会话族号 sid/family_id 为空。
  EmptySid
  /// 签发期限 now+ttl 超出 Int64 可表示范围(拒绝溢出)。
  TimeOverflow
  /// 入账/存储失败(含 `StoreError::Conflict`)。
  Store(StoreError)
}

///|
/// 签发:claims 定型 → 定序载荷 JSON → mac → v1.<kid>.<payload>.<mac>。
/// 纯函数:时间(now)与熵(jti)全由参数注入,核心零时钟零随机(D-G2);
/// 空 sub/jti 校验失败返回 IssueErr(sid 为空 = 非会话票)。
pub fn issue(
  config : GuardConfig,
  signer : &Signer,
  now : Int64,
  sub : String,
  typ : TokenType,
  jti : String,
) -> Result[Issued, IssueErr] {
  if sub.is_empty() {
    return Err(IssueErr::EmptySub)
  }
  if jti.is_empty() {
    return Err(IssueErr::EmptyJti)
  }
  issue_impl(config, signer, now, sub, typ, jti, "")
}

///|
/// 带会话族号签发:claims.sid = sid(登录会话请用 `issue_session` 或本函数;
/// sub/jti/sid 任一为空校验失败)。
pub fn issue_with_sid(
  config : GuardConfig,
  signer : &Signer,
  now : Int64,
  sub : String,
  typ : TokenType,
  jti : String,
  sid : String,
) -> Result[Issued, IssueErr] {
  if sub.is_empty() {
    return Err(IssueErr::EmptySub)
  }
  if jti.is_empty() {
    return Err(IssueErr::EmptyJti)
  }
  if sid.is_empty() {
    return Err(IssueErr::EmptySid)
  }
  issue_impl(config, signer, now, sub, typ, jti, sid)
}

///|
fn issue_impl(
  config : GuardConfig,
  signer : &Signer,
  now : Int64,
  sub : String,
  typ : TokenType,
  jti : String,
  sid : String,
) -> Result[Issued, IssueErr] {
  let ttl = match typ {
    TokenType::Access => config.access_ttl_ms
    TokenType::Refresh => config.refresh_ttl_ms
  }
  let exp = match checked_add_i64(now, ttl) {
    Some(value) => value
    None => return Err(IssueErr::TimeOverflow)
  }
  let claims : Claims = {
    sub,
    sid,
    iss: config.issuer,
    aud: config.audience,
    iat: now,
    exp,
    typ,
    jti,
  }
  let payload = claims_wire(claims)
  let mac = signer.sign(payload)
  let kid = signer.key_id()
  let wire = "v1." +
    b64url_encode(@utf8.encode(kid)) +
    "." +
    b64url_encode(payload) +
    "." +
    b64url_encode(mac)
  Ok({ token: wire, claims, })
}

///|
/// 校验默认 v1.<kid>.<payload>.<mac> 线形并完成核心固定验证链。
pub fn verify(
  config : GuardConfig,
  verifier : &Verifier,
  now : Int64,
  token : String,
) -> Result[Claims, VerifyErr] {
  let signed = match decode_signed_payload(token) {
    Ok(value) => value
    Err(e) => return Err(e)
  }
  verify_signed(config, verifier, now, signed)
}

///|
/// 默认 bearer 信封解包:校验版本前缀、四段分段、base64url 解码与 kid 非空。
/// 只解包,不认证。
fn decode_signed_payload(token : String) -> Result[SignedPayload, VerifyErr] {
  if token.length() > MAX_WIRE_TOKEN_LEN {
    return Err(VerifyErr::Malformed("token 超出最大长度"))
  }
  let parts = token.split(".").collect()
  if parts.length() != 4 {
    return Err(VerifyErr::Malformed("需 v1.<kid>.<payload>.<mac> 四段"))
  }
  if !parts[0].equal_to_string("v1") {
    return Err(VerifyErr::Malformed("不支持的 token 版本"))
  }
  let kid = match b64url_decode(parts[1]) {
    Some(b) => @utf8.decode_lossy(b)
    None => return Err(VerifyErr::Malformed("kid 段非 base64url"))
  }
  if kid.is_empty() {
    return Err(VerifyErr::Malformed("kid 为空"))
  }
  let payload = match b64url_decode(parts[2]) {
    Some(b) => b
    None => return Err(VerifyErr::Malformed("载荷段非 base64url"))
  }
  let mac = match b64url_decode(parts[3]) {
    Some(b) => b
    None => return Err(VerifyErr::Malformed("mac 段非 base64url"))
  }
  Ok({ kid, payload, mac, })
}

///|
/// 核心固定验证链:mac 核先于 claims 解析,随后 iss/aud 与时间窗。
fn verify_signed(
  config : GuardConfig,
  verifier : &Verifier,
  now : Int64,
  signed : SignedPayload,
) -> Result[Claims, VerifyErr] {
  if verifier.verify(signed.kid, signed.payload, signed.mac) == false {
    return Err(VerifyErr::BadMac)
  }
  let claims = match claims_of_wire(signed.payload) {
    Some(c) => c
    None => return Err(VerifyErr::Malformed("载荷非定型 claims"))
  }
  if claims.sub.is_empty() || claims.jti.is_empty() {
    return Err(VerifyErr::Malformed("claims 标识为空"))
  }
  if claims.iss != config.issuer {
    return Err(VerifyErr::WrongIssuer(claims))
  }
  if claims.aud != config.audience {
    return Err(VerifyErr::WrongAudience(claims))
  }
  // 畸形时间窗(exp <= iat):无论 now 与 drift 如何一律按过期拒,
  // 防负 TTL/零 TTL 票借漂移窗被接受。
  if claims.exp <= claims.iat {
    return Err(VerifyErr::Expired(claims))
  }
  let drift = config.allowed_drift_ms
  if now > saturating_add_i64(claims.exp, drift) {
    return Err(VerifyErr::Expired(claims))
  }
  if claims.iat > saturating_add_i64(now, drift) {
    return Err(VerifyErr::NotYetValid(claims))
  }
  Ok(claims)
}

///|
/// 核心固定验证链 + typ 门。门面与 AuthProtocol 接入均不得绕过。
fn verify_signed_for(
  config : GuardConfig,
  verifier : &Verifier,
  now : Int64,
  signed : SignedPayload,
  typ : TokenType,
) -> Result[Claims, VerifyErr] {
  let claims = match verify_signed(config, verifier, now, signed) {
    Ok(c) => c
    Err(e) => return Err(e)
  }
  if claims.typ != typ {
    return Err(VerifyErr::WrongType(claims))
  }
  Ok(claims)
}

///|
/// 带门校验:typ 不对即 WrongType(门面用——access 门不收 refresh)。
pub fn verify_for(
  config : GuardConfig,
  verifier : &Verifier,
  now : Int64,
  token : String,
  typ : TokenType,
) -> Result[Claims, VerifyErr] {
  let signed = match decode_signed_payload(token) {
    Ok(value) => value
    Err(e) => return Err(e)
  }
  verify_signed_for(config, verifier, now, signed, typ)
}
