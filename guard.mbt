// guard.mbt — G2 管线:四段 runner(verify→revocation→resolve→dispatch)
// D-G4/D-G13:段间纯值,Guard 单构造点收拢;hooks 全 async 型、核心零依赖
// (D-G12 案A);audit 不可失败(D-G11);业务错归 TResp,本面只管认证拒。

///|
/// 守护拒错(认证面)。
#derive(Eq, Debug)
pub(all) enum GuardErr {
  Verify(VerifyErr)
  Revoked
  Unresolved(String)
  Store(StoreError)
}

///|
/// 审计事件:每段落一行;mac 前拒绝 sub/jti 为空串,签名通过后的拒绝
/// 携带 claims,故填 sub/jti(detail 带拒因)。
#derive(Eq, Debug)
pub(all) struct AuditEvent {
  stage : String
  sub : String
  jti : String
  ok : Bool
  detail : String
}

///|
/// 会话认证协议位(D-G19:开放集,trait 非 enum)只负责把外部凭据按
/// TokenType 解包为待验 SignedPayload。Verifier.verify、claims 解析、
/// iss/aud、时间窗与 typ 校验由核心固定执行,协议不能直接认领 Claims。
pub(open) trait AuthProtocol {
  async fn extract(self : Self, raw : String, typ : TokenType) -> Result[
    SignedPayload,
    VerifyErr,
  ]
}

///|
/// bearer token 信封(缺省实现):校验 v1 四段并做 base64url 解码,不认证。
pub struct TokenProtocol {}

///|
pub fn TokenProtocol::new() -> TokenProtocol {
  TokenProtocol::{ }
}

///|
pub impl AuthProtocol for TokenProtocol with fn extract(
  self : TokenProtocol,
  raw : String,
  typ : TokenType,
) -> Result[SignedPayload, VerifyErr] {
  let _ = (self, typ)
  decode_signed_payload(raw)
}

///|
/// 单构造点(D-G13):三钩子由消费方注入;主体型 TSubj 泛型——框架
/// 不假设任何用户库(Resolver 消费方实现,茗篇 §2.6)。
pub(all) struct Guard[TSubj, TReq, TResp] {
  config : GuardConfig
  verifier : &Verifier
  revocations : &RevocationStore
  protocol : &AuthProtocol
  resolve : async (String) -> TSubj?
  dispatch : async (TSubj, TReq) -> TResp
  /// 审计沉没槽:None = 吞流(D-G11 合法沉没)——缺席表示,不造空 async
  /// 函数(空体字面量吃 [0067],deny-warn 门下即红)。
  audit : (async (AuditEvent) -> Unit)?
}

///|
/// 初级方言(D-G17):全标签实参 + audit 可省——省略即吞流形 no-op
/// (D-G11 的合法沉没),初级三钩起步,进阶再挂 audit=。
/// protocol 可省——省略即缺省 bearer token(D-G19)。
pub fn[TSubj, TReq, TResp] Guard::new(
  config~ : GuardConfig,
  verifier~ : &Verifier,
  revocations~ : &RevocationStore,
  resolve~ : async (String) -> TSubj?,
  dispatch~ : async (TSubj, TReq) -> TResp,
  audit? : async (AuditEvent) -> Unit,
  protocol? : &AuthProtocol,
) -> Guard[TSubj, TReq, TResp] {
  let protocol : &AuthProtocol = match protocol {
    Some(p) => p
    None => TokenProtocol::new()
  }
  { config, verifier, revocations, protocol, resolve, dispatch, audit, }
}

///|
/// 审计发射单点:None = 吞流(D-G11 合法沉没),Some 直发。体内有 async
/// 调用,自身不触 [0067];管线发射不再构造空 async 函数。
async fn[TSubj, TReq, TResp] Guard::audit_emit(
  self : Guard[TSubj, TReq, TResp],
  event : AuditEvent,
) -> Unit {
  match self.audit {
    Some(emit) => emit(event)
    None => ()
  }
}

///|
/// 校验错误的审计短码(不携带载荷,防敏感物进审计)。
fn verify_detail(e : VerifyErr) -> String {
  match e {
    VerifyErr::Malformed(_) => "malformed"
    VerifyErr::BadMac => "bad_mac"
    VerifyErr::Expired(_) => "expired"
    VerifyErr::NotYetValid(_) => "not_yet_valid"
    VerifyErr::WrongIssuer(_) => "wrong_issuer"
    VerifyErr::WrongAudience(_) => "wrong_audience"
    VerifyErr::WrongType(_) => "wrong_type"
  }
}

///|
/// 签名通过后的 VerifyErr 才携带可信 claims;mac 前的错不返回载荷。
fn verify_claims(e : VerifyErr) -> Claims? {
  match e {
    VerifyErr::Expired(c) => Some(c)
    VerifyErr::NotYetValid(c) => Some(c)
    VerifyErr::WrongIssuer(c) => Some(c)
    VerifyErr::WrongAudience(c) => Some(c)
    VerifyErr::WrongType(c) => Some(c)
    VerifyErr::Malformed(_) => None
    VerifyErr::BadMac => None
  }
}

///|
/// access 门 runner:verify → 吊销核 → resolve → dispatch,段段审计
/// (fail 即短路,拒因落审计;成功路四行全 ok)。
pub async fn[TSubj, TReq, TResp] Guard::run(
  self : Guard[TSubj, TReq, TResp],
  now : Int64,
  token : String,
  req : TReq,
) -> Result[TResp, GuardErr] {
  let verified = match self.protocol.extract(token, TokenType::Access) {
    Ok(signed) =>
      verify_signed_for(
        self.config,
        self.verifier,
        now,
        signed,
        TokenType::Access,
      )
    Err(e) => Err(e)
  }
  let claims = match verified {
    Ok(c) => c
    Err(e) => {
      let (sub, jti) = match verify_claims(e) {
        Some(c) => (c.sub, c.jti)
        None => ("", "")
      }
      let _ = self.audit_emit({
        stage: "verify",
        sub,
        jti,
        ok: false,
        detail: verify_detail(e),
      })
      return Err(GuardErr::Verify(e))
    }
  }
  self.audit_emit({
    stage: "verify",
    sub: claims.sub,
    jti: claims.jti,
    ok: true,
    detail: "",
  })
  let revoked = match self.revocations.revoked(claims.jti, now) {
    Ok(b) => b
    Err(e) => {
      self.audit_emit({
        stage: "revocation",
        sub: claims.sub,
        jti: claims.jti,
        ok: false,
        detail: "store_error",
      })
      return Err(GuardErr::Store(e))
    }
  }
  if revoked {
    self.audit_emit({
      stage: "revocation",
      sub: claims.sub,
      jti: claims.jti,
      ok: false,
      detail: "revoked",
    })
    return Err(GuardErr::Revoked)
  }
  let family_revoked = if claims.sid == "" {
    false
  } else {
    match self.revocations.family_revoked(claims.sid, now) {
      Ok(b) => b
      Err(e) => {
        self.audit_emit({
          stage: "revocation",
          sub: claims.sub,
          jti: claims.jti,
          ok: false,
          detail: "store_error",
        })
        return Err(GuardErr::Store(e))
      }
    }
  }
  if family_revoked {
    self.audit_emit({
      stage: "revocation",
      sub: claims.sub,
      jti: claims.jti,
      ok: false,
      detail: "family_revoked",
    })
    return Err(GuardErr::Revoked)
  }
  self.audit_emit({
    stage: "revocation",
    sub: claims.sub,
    jti: claims.jti,
    ok: true,
    detail: "",
  })
  let subject = match (self.resolve)(claims.sub) {
    Some(s) => s
    None => {
      self.audit_emit({
        stage: "resolve",
        sub: claims.sub,
        jti: claims.jti,
        ok: false,
        detail: "unresolved",
      })
      return Err(GuardErr::Unresolved(claims.sub))
    }
  }
  self.audit_emit({
    stage: "resolve",
    sub: claims.sub,
    jti: claims.jti,
    ok: true,
    detail: "",
  })
  let resp = (self.dispatch)(subject, req)
  self.audit_emit({
    stage: "dispatch",
    sub: claims.sub,
    jti: claims.jti,
    ok: true,
    detail: "",
  })
  Ok(resp)
}

///|
/// trait 方法显式晋升([0079] 标准动作)。
pub extend TokenProtocol with AuthProtocol::{extract}
