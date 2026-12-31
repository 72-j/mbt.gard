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

///|
/// 载荷定序 JSON(手写:字段序稳定,线形可读可核)。
fn claims_wire(c : Claims) -> Bytes {
  let sb = StringBuilder()
  sb.write("{\"sub\":")
  sb.write(jstr(c.sub))
  sb.write(",\"sid\":")
  sb.write(jstr(c.sid))
  sb.write(",\"iss\":")
  sb.write(jstr(c.iss))
  sb.write(",\"aud\":")
  sb.write(jstr(c.aud))
  sb.write(",\"iat\":")
  sb.write("\{c.iat}")
  sb.write(",\"exp\":")
  sb.write("\{c.exp}")
  sb.write(",\"typ\":\"")
  sb.write(c.typ.wire())
  sb.write("\",\"jti\":")
  sb.write(jstr(c.jti))
  sb.write("}")
  @utf8.encode(sb.to_string())
}

///|
/// JSON 字符串值转义:引号/反斜杠/控制字符(\uXXXX);非 BMP 成对码元
/// (高代理 0xD800–0xDBFF + 低代理 0xDC00–0xDFFF)直通,孤立代理项
/// 替损为 U+FFFD,不生成非法配对也不致崩。
fn jstr(s : String) -> String {
  let sb = StringBuilder()
  sb.write("\"")
  let n = s.length()
  let mut i = 0
  while i < n {
    let code = s[i].to_int()
    if code == 34 {
      sb.write("\\\"")
      i += 1
    } else if code == 92 {
      sb.write("\\\\")
      i += 1
    } else if code < 32 {
      sb.write("\\u")
      sb.write(hex4(code))
      i += 1
    } else if code >= 0xD800 &&
      code < 0xDC00 &&
      i + 1 < n &&
      s[i + 1].to_int() >= 0xDC00 &&
      s[i + 1].to_int() < 0xE000 {
      sb.write(s[i:i + 2])
      i += 2
    } else if code >= 0xD800 && code < 0xE000 {
      // 孤立代理项替损为 U+FFFD,不把非法码元写进 JSON
      sb.write("\u{FFFD}")
      i += 1
    } else {
      // 合并连续普通码元为一次视图写入,减少热路径逐字符调用
      let start = i
      i += 1
      while i < n {
        let c = s[i].to_int()
        if c == 34 || c == 92 || c < 32 || (c >= 0xD800 && c < 0xE000) {
          break
        }
        i += 1
      }
      sb.write(s[start:i])
    }
  }
  sb.write("\"")
  sb.to_string()
}

///|
let hex_digits : Array[String] = [
  "0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "a", "b", "c", "d", "e", "f",
]

///|
fn hex4(v : Int32) -> String {
  let sb = StringBuilder()
  sb.write(hex_digits[(v >> 12) & 15])
  sb.write(hex_digits[(v >> 8) & 15])
  sb.write(hex_digits[(v >> 4) & 15])
  sb.write(hex_digits[v & 15])
  sb.to_string()
}

///|
/// 定型反解:七字段全齐才认;多余字段无视(前向兼容)。
fn claims_of_wire(payload : Bytes) -> Claims? {
  let parsed = @json.parse(
    @utf8.decode_lossy(payload),
    reject_duplicate_keys=true,
    preserve_number_repr=true,
  ) catch {
    _ => return None
  }
  let map = match parsed {
    Object(m) => m
    _ => return None
  }
  let sub = match jstr_field(map, "sub") {
    Some(v) => v
    None => return None
  }
  let sid = match jstr_field(map, "sid") {
    Some(v) => v
    None => return None
  }
  let iss = match jstr_field(map, "iss") {
    Some(v) => v
    None => return None
  }
  let aud = match jstr_field(map, "aud") {
    Some(v) => v
    None => return None
  }
  let iat = match ji64_field(map, "iat") {
    Some(v) => v
    None => return None
  }
  let exp = match ji64_field(map, "exp") {
    Some(v) => v
    None => return None
  }
  let typ = match jstr_field(map, "typ") {
    Some(w) =>
      match TokenType::of_wire(w) {
        Some(t) => t
        None => return None
      }
    None => return None
  }
  let jti = match jstr_field(map, "jti") {
    Some(v) => v
    None => return None
  }
  Some({ sub, sid, iss, aud, iat, exp, typ, jti, })
}

///|
fn jstr_field(map : Map[String, Json], key : String) -> String? {
  match map.get(key) {
    Some(Json::String(s)) => Some(s)
    _ => None
  }
}

///|
fn ji64_field(map : Map[String, Json], key : String) -> Int64? {
  match map.get(key) {
    Some(Json::Number(_, repr~)) =>
      match repr {
        Some(text) => parse_json_i64(text)
        None => None
      }
    _ => None
  }
}

///|
/// JSON 数字字面量的严格 Int64 解析:优先走数字 repr 字面量,只收可选
/// 负号 + 十进制数字串(拒绝小数/指数/尾数非零等非整数语法);
/// 十进制值范围由 Int64 解析器校验,溢出/下溢返回 None。
fn parse_json_i64(text : String) -> Int64? {
  let n = text.length()
  if n == 0 {
    return None
  }
  let mut i = if text[0].to_int() == 45 { 1 } else { 0 }
  if i >= n {
    return None
  }
  while i < n {
    let code = text[i].to_int()
    if code < 48 || code > 57 {
      return None
    }
    i += 1
  }
  let value : Int64 = @string.from_str(text) catch { _ => return None }
  Some(value)
}

///|
/// base64url 无垫编码(JWT 式;'-'/'_' 直落,不出 '=')。
fn b64url_encode(bytes : Bytes) -> String {
  let alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
  let sb = StringBuilder()
  let n = bytes.length()
  let mut i = 0
  while i < n {
    let b0 = bytes[i].to_int()
    if i + 1 >= n {
      sb.write(slice1(alphabet, (b0 >> 2) & 63))
      sb.write(slice1(alphabet, (b0 << 4) & 63))
    } else if i + 2 >= n {
      let b1 = bytes[i + 1].to_int()
      sb.write(slice1(alphabet, (b0 >> 2) & 63))
      sb.write(slice1(alphabet, ((b0 << 4) & 63) | (b1 >> 4)))
      sb.write(slice1(alphabet, (b1 << 2) & 63))
    } else {
      let b1 = bytes[i + 1].to_int()
      let b2 = bytes[i + 2].to_int()
      sb.write(slice1(alphabet, (b0 >> 2) & 63))
      sb.write(slice1(alphabet, ((b0 << 4) & 63) | (b1 >> 4)))
      sb.write(slice1(alphabet, ((b1 << 2) & 63) | (b2 >> 6)))
      sb.write(slice1(alphabet, b2 & 63))
    }
    i += 3
  }
  sb.to_string()
}

///|
/// base64url 无垫解码(严格:字母表外拒;尾残留非零拒;'=' 不收)。
fn b64url_decode(s : StringView) -> Bytes? {
  let n = s.length()
  if n % 4 == 1 {
    return None
  }
  let out_len = n * 6 / 8
  if out_len == 0 {
    return Some(@utf8.encode(""))
  }
  let out : Array[Byte] = Array::make(out_len, b'\x00')
  let mut acc = 0
  let mut bits = 0
  let mut written = 0
  let mut i = 0
  while i < n {
    let v = match b64url_value(s[i].to_int()) {
      Some(v) => v
      None => return None
    }
    acc = ((acc << 6) | v) & 0xFFFF
    bits += 6
    if bits >= 8 {
      bits -= 8
      out[written] = ((acc >> bits) & 255).to_byte()
      written += 1
    }
    i += 1
  }
  if bits > 0 && (acc & ((1 << bits) - 1)) != 0 {
    return None
  }
  Some(Bytes::from_array(out))
}

///|
/// ASCII 串单码元切片(调用点保证界内;返回视图,免逐字符分配)。
fn slice1(s : String, i : Int32) -> StringView {
  s[i:i + 1]
}

///|
fn b64url_value(code : Int32) -> Int32? {
  if code >= 65 && code <= 90 {
    Some(code - 65)
  } else if code >= 97 && code <= 122 {
    Some(code - 97 + 26)
  } else if code >= 48 && code <= 57 {
    Some(code - 48 + 52)
  } else if code == 45 {
    Some(62)
  } else if code == 95 {
    Some(63)
  } else {
    None
  }
}
