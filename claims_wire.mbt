// claims_wire.mbt — claims 线形编解码(定序 JSON 载荷 + 定型反解)。
// 自 token.mbt 分家(2026-12-31 文件架构评审:三变因同居→各居其件):JSON 转义
// 规则(孤立代理项替损)与签发/验签核各自演进;同包私有 fn,零 API 漂移。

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
