// claims.mbt — token 型与声明集(定型载荷)

///|
/// token 型:access(业务门)/ refresh(换发门)。
#derive(Eq, Debug)
pub(all) enum TokenType {
  Access
  Refresh
}

///|
/// 线形名(JSON typ 字段取值)。
pub fn TokenType::wire(self : TokenType) -> String {
  match self {
    TokenType::Access => "access"
    TokenType::Refresh => "refresh"
  }
}

///|
/// 线形名反解(未知值 None)。
pub fn TokenType::of_wire(w : String) -> TokenType? {
  if w == "access" {
    Some(TokenType::Access)
  } else if w == "refresh" {
    Some(TokenType::Refresh)
  } else {
    None
  }
}

///|
/// 声明集:token 载荷定型字段。iat/exp 单位毫秒;时间全参数注入,
/// 核心零时钟读(D-G2)。sid = 会话族号(与 refresh family_id 对齐;
/// 空串表示非会话绑定票,不参与按族吊销)。只读不透明值,经稳定访问器读取。
#derive(Eq, Debug)
struct Claims {
  sub : String
  sid : String
  iss : String
  aud : String
  iat : Int64
  exp : Int64
  typ : TokenType
  jti : String
}

///|
pub fn Claims::sub(self : Claims) -> String {
  self.sub
}

///|
pub fn Claims::sid(self : Claims) -> String {
  self.sid
}

///|
pub fn Claims::iss(self : Claims) -> String {
  self.iss
}

///|
pub fn Claims::aud(self : Claims) -> String {
  self.aud
}

///|
pub fn Claims::iat(self : Claims) -> Int64 {
  self.iat
}

///|
pub fn Claims::exp(self : Claims) -> Int64 {
  self.exp
}

///|
pub fn Claims::typ(self : Claims) -> TokenType {
  self.typ
}

///|
pub fn Claims::jti(self : Claims) -> String {
  self.jti
}
