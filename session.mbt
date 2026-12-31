// session.mbt — 会话层助手:登录签发 access+refresh(绑 sid)与登出按族吊销。

///|
/// 登录产物:双票 + 会话族号。
#derive(Eq, Debug)
pub(all) struct SessionIssued {
  access : Issued
  refresh : Issued
  family_id : String
}

///|
/// 签发完整会话:access/refresh 均带 `sid = family_id`,refresh 记录入账
/// (`family_id/sub/issued_at/expires_at/used/revoked`)。熵(jti/family_id)
/// 由调用方注入;存储故障显式返回 `StoreError`。
pub async fn issue_session(
  config : GuardConfig,
  signer : &Signer,
  store : &RefreshStore,
  now : Int64,
  sub : String,
  family_id : String,
  access_jti : String,
  refresh_jti : String,
) -> Result[SessionIssued, StoreError] {
  let access = issue_with_sid(
    config,
    signer,
    now,
    sub,
    TokenType::Access,
    access_jti,
    family_id,
  )
  let refresh = issue_with_sid(
    config,
    signer,
    now,
    sub,
    TokenType::Refresh,
    refresh_jti,
    family_id,
  )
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
    Err(e) => Err(e)
  }
}

///|
/// 登出/会话吊销助手:撤 refresh 族 + 吊销会话族 access(按 sid)并吊销
/// 指定 access jti。`expires_at` 应覆盖 refresh/access 的最晚过期时刻
/// (通常取 max(exp) + allowed_drift_ms),由调用方按时钟计算。
pub async fn revoke_session(
  store : &RefreshStore,
  revocations : &RevocationStore,
  family_id : String,
  access_jti : String,
  expires_at : Int64,
) -> Result[Unit, StoreError] {
  match store.revoke_family(family_id) {
    Ok(_) => ()
    Err(e) => return Err(e)
  }
  match revocations.revoke_family(family_id, expires_at) {
    Ok(_) => ()
    Err(e) => return Err(e)
  }
  if access_jti != "" {
    match revocations.revoke(access_jti, expires_at) {
      Ok(_) => ()
      Err(e) => return Err(e)
    }
  }
  Ok(())
}
