// refresh.mbt — G1 旋转核:refresh 换发 + 重放检测撤全族(D-G3)
//
// 账本语义:store.rotate 是唯一原子消费点;无记录 = mac 合法但不出自
// 本账本,used 再现 = 重放并撤全族,revoked = 族已死,冲突后继不得覆盖。
// 换发只管 refresh 串;access 续发是纯函数 issue(),消费方随手调。

///|
/// 换发错误。Verify(Expired) 即"回握手"信号(A0 语义,由消费方解释)。
#derive(Eq, Debug)
pub(all) enum RefreshErr {
  /// 校验失败;`Verify(Expired)` 即回握手信号。
  Verify(VerifyErr)
  /// mac 合法但账本无记录(不出自本账本)。
  UnknownToken
  /// 已用票再现:重放,参数为被撤 refresh 族号。
  Replayed(String)
  /// 族已撤,携带观察到的旧票 claims。
  Revoked(Claims)
  /// 后继 jti 已存在:零消费冲突。
  NextCollision
  /// 存储后端故障。
  Store(StoreError)
  /// 签发入参或后继 family_id/sub 非法。
  Issue(IssueErr)
  /// 会话入口输入非法(`refresh_session` 空 next_jti 等)。
  Input(SessionInputErr)
  /// `refresh_session` 重放时撤 access 族失败;含聚合的存储错误。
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
  let expires_at = match checked_add_i64(now, config.refresh_ttl_ms) {
    Some(value) => value
    None => return Err(RefreshErr::Issue(IssueErr::TimeOverflow))
  }
  let outcome = match store.rotate(old.jti, next_jti, now, expires_at) {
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
  // 后继复核(存储违约防线):spec 钉后继 family_id/sub 继承旧记录。空值
  // 复核之外增 sub 一致性——核心只信已验签的 old.sub:存储返回的 sub 与
  // 之不符(账面漂移、存储违约),按同一出口拒,不给主体 A 签主体 B 的票。
  // family_id 不设一致性门:低层 issue() 票 sid 为空 + 带族账本是受支持
  // 路径(login 夹具形,后继以记录族号为准),只复核非空。此时 rotate 已
  // 执行、旧票已消费(fail-closed,与空值复核同出口)。
  if successor.family_id.is_empty() {
    return Err(RefreshErr::Issue(IssueErr::EmptySid))
  }
  if successor.sub.is_empty() || successor.sub != old.sub {
    return Err(RefreshErr::Issue(IssueErr::EmptySub))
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
