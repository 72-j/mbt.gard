// session.mbt — 会话层:登录签发、登出按族吊销、重放强制撤 access 族。

///|
/// 登录产物:双票 + 会话族号。
#derive(Eq, Debug)
pub(all) struct SessionIssued {
  access : Issued
  refresh : Issued
  family_id : String
}

///|
/// 签发完整会话:access/refresh 均带 `sid = family_id`,refresh 记录入账。
/// 校验空 `sub`/`family_id`/`access_jti`/`refresh_jti`;存储故障走
/// `IssueErr::Store`。
pub async fn issue_session(
  config : GuardConfig,
  signer : &Signer,
  store : &RefreshStore,
  now : Int64,
  sub : String,
  family_id : String,
  access_jti : String,
  refresh_jti : String,
) -> Result[SessionIssued, IssueErr] noraise {
  let access = match
    issue_with_sid(
      config,
      signer,
      now,
      sub,
      TokenType::Access,
      access_jti,
      family_id,
    ) {
    Ok(t) => t
    Err(e) => return Err(e)
  }
  let refresh = match
    issue_with_sid(
      config,
      signer,
      now,
      sub,
      TokenType::Refresh,
      refresh_jti,
      family_id,
    ) {
    Ok(t) => t
    Err(e) => return Err(e)
  }
  let record : RefreshRecord = {
    family_id,
    sub,
    issued_at: now,
    expires_at: refresh.claims.exp,
    used: false,
    revoked: false,
  }
  match store.put(refresh_jti, record) {
    Ok(_) => Ok({ access, refresh, family_id, })
    Err(e) => Err(IssueErr::Store(e))
  }
}

///|
/// 登出/会话吊销助手(best-effort):撤 refresh 族 + 吊销会话族 access
/// (按 sid)+ 吊销指定 access jti。三项都会尝试执行,错误聚合返回;已成功
/// 的部分保持生效,调用方可用同一参数安全重试(各存储操作幂等)。
/// `expires_at` 应覆盖 refresh/access 的最晚过期时刻;access_jti 为空串
/// 时跳过单票吊销(只按族吊销)。
pub async fn revoke_session(
  store : &RefreshStore,
  revocations : &RevocationStore,
  family_id : String,
  access_jti : String,
  expires_at : Int64,
) -> Result[Unit, Array[StoreError]] noraise {
  let errors : Array[StoreError] = []
  match store.revoke_family(family_id) {
    Ok(_) => ()
    Err(e) => errors.push(e)
  }
  match revocations.revoke_family(family_id, expires_at) {
    Ok(_) => ()
    Err(e) => errors.push(e)
  }
  if access_jti != "" {
    match revocations.revoke(access_jti, expires_at) {
      Ok(_) => ()
      Err(e) => errors.push(e)
    }
  }
  if errors.is_empty() {
    Ok(())
  } else {
    Err(errors)
  }
}

///|
fn access_family_deadline(config : GuardConfig, now : Int64) -> Int64 {
  let with_ttl = saturating_add_i64(now, config.access_ttl_ms)
  let with_drift1 = saturating_add_i64(with_ttl, config.allowed_drift_ms)
  saturating_add_i64(with_drift1, config.allowed_drift_ms)
}

///|
/// 高层会话换发:委托低层 `refresh`(不绑定第二个 Store);探测到
/// `Replayed(family)` 时强制调用 `revoke_session` 撤销该族 access 墓碑,
/// 再返回 `Replayed(family)`。若撤族存储失败返回 `RevokeFailed(errors)`。
pub async fn refresh_session(
  config : GuardConfig,
  signer : &Signer,
  verifier : &Verifier,
  store : &RefreshStore,
  revocations : &RevocationStore,
  now : Int64,
  token : String,
  next_jti : String,
  protocol? : &AuthProtocol,
) -> Result[Refreshed, RefreshErr] noraise {
  match
    refresh(config, signer, verifier, store, now, token, next_jti, protocol?) {
    Ok(r) => Ok(r)
    Err(RefreshErr::Replayed(family)) => {
      let expires_at = access_family_deadline(config, now)
      match revoke_session(store, revocations, family, "", expires_at) {
        Ok(_) => Err(RefreshErr::Replayed(family))
        Err(errors) => Err(RefreshErr::RevokeFailed(errors))
      }
    }
    Err(e) => Err(e)
  }
}
