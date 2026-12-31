// refresh.mbt — G1 旋转核:refresh 换发 + 重放检测撤全族(D-G3)
//
// 账本语义:store.rotate 是唯一原子消费点;无记录 = mac 合法但不出自
// 本账本,used 再现 = 重放并撤全族,revoked = 族已死,冲突后继不得覆盖。
// 换发只管 refresh 串;access 续发是纯函数 issue(),消费方随手调。

///|
/// 换发错误。Verify(Expired) 即"回握手"信号(A0 语义,由消费方解释)。
#derive(Eq, Debug)
pub(all) enum RefreshErr {
  Verify(VerifyErr)
  UnknownToken
  Replayed(String)
  Revoked(Claims)
  NextCollision
  Store(StoreError)
  Issue(IssueErr)
  RevokeFailed(Array[StoreError])
}

///|
/// 换发产物:新 refresh 票 + 族号 + 主体。
#derive(Eq, Debug)
pub(all) struct Refreshed {
  refresh : Issued
  family_id : String
  sub : String
}

///|
/// 换发:verify_for(refresh) → 存储层单次原子 rotate → 签发后继。
/// 时间与熵(next_jti)全由消费方注入(D-G2);并发正确性由 rotate 契约承载。
/// 核心零时钟零随机。
pub async fn refresh(
  config : GuardConfig,
  signer : &Signer,
  verifier : &Verifier,
  store : &RefreshStore,
  now : Int64,
  token : String,
  next_jti : String,
  protocol? : &AuthProtocol,
) -> Result[Refreshed, RefreshErr] noraise {
  let protocol : &AuthProtocol = match protocol {
    Some(p) => p
    None => TokenProtocol::new()
  }
  let signed = match protocol.extract(token, TokenType::Refresh) {
    Ok(s) => s
    Err(e) => return Err(RefreshErr::Verify(e))
  }
  let old = match
    verify_signed_for(config, verifier, now, signed, TokenType::Refresh) {
    Ok(c) => c
    Err(e) => return Err(RefreshErr::Verify(e))
  }
  if old.sub.is_empty() {
    return Err(RefreshErr::Issue(IssueErr::EmptySub))
  }
  if next_jti.is_empty() {
    return Err(RefreshErr::Issue(IssueErr::EmptyJti))
  }
  let outcome = match
    store.rotate(
      old.jti,
      next_jti,
      now,
      now + normalize_ttl(config.refresh_ttl_ms),
    ) {
    Ok(outcome) => outcome
    Err(e) => return Err(RefreshErr::Store(e))
  }
  let successor = match outcome {
    Rotated(successor) => successor
    Replayed(family) => return Err(RefreshErr::Replayed(family))
    Revoked(_) => return Err(RefreshErr::Revoked(old))
    Missing => return Err(RefreshErr::UnknownToken)
    NextCollision => return Err(RefreshErr::NextCollision)
  }
  if successor.family_id.is_empty() {
    return Err(RefreshErr::Issue(IssueErr::EmptySid))
  }
  let issued = match
    issue_with_sid(
      config,
      signer,
      now,
      successor.sub,
      TokenType::Refresh,
      next_jti,
      successor.family_id,
    ) {
    Ok(issued) => issued
    Err(e) => return Err(RefreshErr::Issue(e))
  }
  Ok({ refresh: issued, family_id: successor.family_id, sub: successor.sub, })
}
