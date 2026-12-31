// b64url.mbt — base64url 无垫编解码(JWT 式;-/_ 直落,不出 =;解码严格:
// 字母表外拒、尾残留非零拒)。自 token.mbt 分家(2026-12-31 文件架构评审):
// 纯工具件,零依赖零状态;同包私有 fn,零 API 漂移。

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
