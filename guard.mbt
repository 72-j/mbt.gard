// guard.mbt — G2 管线:四段 runner(verify→revocation→resolve→dispatch)
// D-G4/D-G13:段间纯值,Guard 单构造点收拢;hooks 全 async 型、核心零依赖
// (D-G12 案A);hooks 错误显式 Result,统一 fail-closed;业务错归 TResp。

///|
/// 钩子错误:消费方 resolve/dispatch/audit 钩子失败时显式返回,管线
/// fail-closed(拒绝并落审计,不吞不静默放行)。
#derive(Eq, Debug)
pub(all) enum HookError {
  Failed(String)
}

///|
/// Guard 双失败:原始段错误(primary)与审计失败(audit)同时发生。
#derive(Eq, Debug)
pub(all) struct GuardDualErr {
  primary : GuardErr
  audit : HookError
}

///|
/// 守护拒错(认证/管线面)。Audit 仅表示审计失败本身;错误分支中审计也
/// 失败时返回 AuditFailed(结构化双错误,fail-closed 且保留排障主因)。
#derive(Eq, Debug)
pub(all) enum GuardErr {
  Verify(VerifyErr)
  Revoked
  Unresolved(String)
  Store(StoreError)
  Resolve(HookError)
  Dispatch(HookError)
  Audit(HookError)
  AuditFailed(GuardDualErr)
}

///|
/// 审计事件:每段落一行;mac 前拒绝 sub/jti 为空串,签名通过后的拒绝
/// 携带 claims,故填 sub/jti(detail 带拒因)。只读不透明值,经稳定访问器读取。
#derive(Eq, Debug)
struct AuditEvent {
  stage : String
  sub : String
  jti : String
  ok : Bool
  detail : String
}

///|
pub fn AuditEvent::stage(self : AuditEvent) -> String {
  self.stage
}

///|
pub fn AuditEvent::sub(self : AuditEvent) -> String {
  self.sub
}

///|
pub fn AuditEvent::jti(self : AuditEvent) -> String {
  self.jti
}

///|
pub fn AuditEvent::ok(self : AuditEvent) -> Bool {
  self.ok
}

///|
pub fn AuditEvent::detail(self : AuditEvent) -> String {
  self.detail
}

///|
/// 会话认证协议位(D-G19:开放集,trait 非 enum)只负责把外部凭据按
/// TokenType 解包为待验 SignedPayload。Verifier.verify、claims 解析、
/// iss/aud、时间窗与 typ 校验由核心固定执行,协议不能直接认领 Claims。
/// `extract` 为 `noraise`:预期失败返回 `Result[_, VerifyErr]`。
pub(open) trait AuthProtocol {
  async fn extract(self : Self, raw : String, typ : TokenType) -> Result[
    SignedPayload,
    VerifyErr,
  ] noraise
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
/// 不假设任何用户库。字段私有(不透明),外部只能经 `Guard::new` 构造。
pub struct Guard[TSubj, TReq, TResp] {
  config : GuardConfig
  verifier : &Verifier
  revocations : &RevocationStore
  protocol : &AuthProtocol
  resolve : async (String) -> Result[TSubj?, HookError] noraise
  dispatch : async (TSubj, TReq) -> Result[TResp, HookError] noraise
  /// 审计沉没槽:None = 吞流(D-G11 合法沉没);Some 失败时 fail-closed。
  audit : (async (AuditEvent) -> Result[Unit, HookError] noraise)?
}

///|
/// 初级方言(D-G17):全标签实参 + audit 可省——省略即吞流形 no-op;
/// protocol 可省——省略即缺省 bearer token(D-G19)。
pub fn[TSubj, TReq, TResp] Guard::new(
  config~ : GuardConfig,
  verifier~ : &Verifier,
  revocations~ : &RevocationStore,
  resolve~ : async (String) -> Result[TSubj?, HookError] noraise,
  dispatch~ : async (TSubj, TReq) -> Result[TResp, HookError] noraise,
  audit? : async (AuditEvent) -> Result[Unit, HookError] noraise,
  protocol? : &AuthProtocol,
) -> Guard[TSubj, TReq, TResp] {
  let protocol : &AuthProtocol = match protocol {
    Some(p) => p
    None => TokenProtocol::new()
  }
  { config, verifier, revocations, protocol, resolve, dispatch, audit, }
}

///|
/// 审计发射单点:None = 吞流(Ok),Some 直发且错误显式返回。
async fn[TSubj, TReq, TResp] Guard::audit_emit(
  self : Guard[TSubj, TReq, TResp],
  event : AuditEvent,
) -> Result[Unit, HookError] noraise {
  match self.audit {
    Some(emit) => emit(event)
    None => Ok(())
  }
}

///|
/// 发射并转成 GuardErr:审计失败即 fail-closed。
async fn[TSubj, TReq, TResp] Guard::emit_checked(
  self : Guard[TSubj, TReq, TResp],
  event : AuditEvent,
) -> Result[Unit, GuardErr] noraise {
  match self.audit_emit(event) {
    Ok(_) => Ok(())
    Err(e) => Err(GuardErr::Audit(e))
  }
}

///|
fn audit_dual(primary : GuardErr, audit_err : GuardErr) -> GuardErr {
  match audit_err {
    GuardErr::Audit(audit) => GuardErr::AuditFailed({ primary, audit, })
    other => other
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
/// (fail 即短路,拒因落审计;任何钩子/审计失败均 fail-closed)。
pub async fn[TSubj, TReq, TResp] Guard::run(
  self : Guard[TSubj, TReq, TResp],
  now : Int64,
  token : String,
  req : TReq,
) -> Result[TResp, GuardErr] noraise {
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
      match
        self.emit_checked({
          stage: "verify",
          sub,
          jti,
          ok: false,
          detail: verify_detail(e),
        }) {
        Ok(_) => ()
        Err(audit_err) => return Err(audit_dual(GuardErr::Verify(e), audit_err))
      }
      return Err(GuardErr::Verify(e))
    }
  }
  match
    self.emit_checked({
      stage: "verify",
      sub: claims.sub,
      jti: claims.jti,
      ok: true,
      detail: "",
    }) {
    Ok(_) => ()
    Err(audit_err) => return Err(audit_err)
  }
  let revoked = match self.revocations.revoked(claims.jti, now) {
    Ok(b) => b
    Err(e) => {
      match
        self.emit_checked({
          stage: "revocation",
          sub: claims.sub,
          jti: claims.jti,
          ok: false,
          detail: "store_error",
        }) {
        Ok(_) => ()
        Err(audit_err) => return Err(audit_dual(GuardErr::Store(e), audit_err))
      }
      return Err(GuardErr::Store(e))
    }
  }
  if revoked {
    match
      self.emit_checked({
        stage: "revocation",
        sub: claims.sub,
        jti: claims.jti,
        ok: false,
        detail: "revoked",
      }) {
      Ok(_) => ()
      Err(audit_err) => return Err(audit_dual(GuardErr::Revoked, audit_err))
    }
    return Err(GuardErr::Revoked)
  }
  let family_revoked = if claims.sid == "" {
    false
  } else {
    match self.revocations.family_revoked(claims.sid, now) {
      Ok(b) => b
      Err(e) => {
        match
          self.emit_checked({
            stage: "revocation",
            sub: claims.sub,
            jti: claims.jti,
            ok: false,
            detail: "store_error",
          }) {
          Ok(_) => ()
          Err(audit_err) =>
            return Err(audit_dual(GuardErr::Store(e), audit_err))
        }
        return Err(GuardErr::Store(e))
      }
    }
  }
  if family_revoked {
    match
      self.emit_checked({
        stage: "revocation",
        sub: claims.sub,
        jti: claims.jti,
        ok: false,
        detail: "family_revoked",
      }) {
      Ok(_) => ()
      Err(audit_err) => return Err(audit_dual(GuardErr::Revoked, audit_err))
    }
    return Err(GuardErr::Revoked)
  }
  match
    self.emit_checked({
      stage: "revocation",
      sub: claims.sub,
      jti: claims.jti,
      ok: true,
      detail: "",
    }) {
    Ok(_) => ()
    Err(audit_err) => return Err(audit_err)
  }
  let subject = match (self.resolve)(claims.sub) {
    Ok(Some(s)) => s
    Ok(None) => {
      match
        self.emit_checked({
          stage: "resolve",
          sub: claims.sub,
          jti: claims.jti,
          ok: false,
          detail: "unresolved",
        }) {
        Ok(_) => ()
        Err(audit_err) =>
          return Err(audit_dual(GuardErr::Unresolved(claims.sub), audit_err))
      }
      return Err(GuardErr::Unresolved(claims.sub))
    }
    Err(hook_err) => {
      match
        self.emit_checked({
          stage: "resolve",
          sub: claims.sub,
          jti: claims.jti,
          ok: false,
          detail: "hook_error",
        }) {
        Ok(_) => ()
        Err(audit_err) =>
          return Err(audit_dual(GuardErr::Resolve(hook_err), audit_err))
      }
      return Err(GuardErr::Resolve(hook_err))
    }
  }
  match
    self.emit_checked({
      stage: "resolve",
      sub: claims.sub,
      jti: claims.jti,
      ok: true,
      detail: "",
    }) {
    Ok(_) => ()
    Err(audit_err) => return Err(audit_err)
  }
  let resp = match (self.dispatch)(subject, req) {
    Ok(resp) => resp
    Err(hook_err) => {
      match
        self.emit_checked({
          stage: "dispatch",
          sub: claims.sub,
          jti: claims.jti,
          ok: false,
          detail: "hook_error",
        }) {
        Ok(_) => ()
        Err(audit_err) =>
          return Err(audit_dual(GuardErr::Dispatch(hook_err), audit_err))
      }
      return Err(GuardErr::Dispatch(hook_err))
    }
  }
  match
    self.emit_checked({
      stage: "dispatch",
      sub: claims.sub,
      jti: claims.jti,
      ok: true,
      detail: "",
    }) {
    Ok(_) => ()
    Err(audit_err) => return Err(audit_err)
  }
  Ok(resp)
}

///|
/// trait 方法显式晋升([0079] 标准动作)。
pub extend TokenProtocol with AuthProtocol::{extract}
