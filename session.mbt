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
/// 会话入口输入错误(调用方传参非法,不是存储故障)。
#derive(Eq, Debug)
pub(all) enum SessionInputErr {
  EmptySub
  EmptyJti
  EmptyFamilyId
  SameJti
}

///|
/// 会话入口错误:独立输入错误、期限溢出或存储/聚合失败。
#derive(Eq, Debug)
pub(all) enum SessionErr {
  Input(SessionInputErr)
  TimeOverflow
  Store(StoreError)
  RevokeFailed(Array[StoreError])
}

///|
fn session_err_of_issue(e : IssueErr) -> SessionErr {
  match e {
    IssueErr::EmptySub => SessionErr::Input(SessionInputErr::EmptySub)
    IssueErr::EmptyJti => SessionErr::Input(SessionInputErr::EmptyJti)
    IssueErr::EmptySid => SessionErr::Input(SessionInputErr::EmptyFamilyId)
    IssueErr::TimeOverflow => SessionErr::TimeOverflow
    IssueErr::Store(store_err) => SessionErr::Store(store_err)
  }
}

///|
/// 签发完整会话:access/refresh 均带 `sid = family_id`,refresh 记录入账。
/// 统一拒绝空 sub/jti/family_id 与 access_jti == refresh_jti(独立
/// `SessionInputErr`);期限溢出 `SessionErr::TimeOverflow`;存储故障走
/// `SessionErr::Store`。
pub async fn issue_session(
  config : GuardConfig,
  signer : &Signer,
  store : &RefreshStore,
  now : Int64,
  sub : String,
  family_id : String,
  access_jti : String,
  refresh_jti : String,
) -> Result[SessionIssued, SessionErr] noraise {
  if sub.is_empty() {
    return Err(SessionErr::Input(SessionInputErr::EmptySub))
  }
  if family_id.is_empty() {
    return Err(SessionErr::Input(SessionInputErr::EmptyFamilyId))
  }
  if access_jti.is_empty() || refresh_jti.is_empty() {
    return Err(SessionErr::Input(SessionInputErr::EmptyJti))
  }
  if access_jti == refresh_jti {
    return Err(SessionErr::Input(SessionInputErr::SameJti))
  }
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
    Err(e) => return Err(session_err_of_issue(e))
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
    Err(e) => return Err(session_err_of_issue(e))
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
    Err(e) => Err(SessionErr::Store(e))
  }
}

///|
async fn revoke_family_tombstones(
  store : &RefreshStore,
  revocations : &RevocationStore,
  family_id : String,
  expires_at : Int64,
) -> Array[StoreError] noraise {
  let errors : Array[StoreError] = []
  match store.revoke_family(family_id) {
    Ok(_) => ()
    Err(e) => errors.push(e)
  }
  match revocations.revoke_family(family_id, expires_at) {
    Ok(_) => ()
    Err(e) => errors.push(e)
  }
  errors
}

///|
/// 登出/会话吊销助手(best-effort):撤 refresh 族 + 吊销会话族 access
/// (按 sid)+ 吊销指定 access jti。统一拒绝空 family_id/access_jti(独立
/// `SessionInputErr`);三项都会尝试执行,存储错误聚合成 `RevokeFailed`;
/// 已成功的部分保持生效,调用方可用同一参数安全重试(各存储操作幂等)。
/// `expires_at` 应覆盖 refresh/access 的最晚过期时刻。
pub async fn revoke_session(
  store : &RefreshStore,
  revocations : &RevocationStore,
  family_id : String,
  access_jti : String,
  expires_at : Int64,
) -> Result[Unit, SessionErr] noraise {
  if family_id.is_empty() {
    return Err(SessionErr::Input(SessionInputErr::EmptyFamilyId))
  }
  if access_jti.is_empty() {
    return Err(SessionErr::Input(SessionInputErr::EmptyJti))
  }
  let errors = revoke_family_tombstones(
    store, revocations, family_id, expires_at,
  )
  match revocations.revoke(access_jti, expires_at) {
    Ok(_) => ()
    Err(e) => errors.push(e)
  }
  if errors.is_empty() {
    Ok(())
  } else {
    Err(SessionErr::RevokeFailed(errors))
  }
}

///|
fn access_family_deadline(config : GuardConfig, now : Int64) -> Int64 {
  let with_ttl = saturating_add_i64(now, config.access_ttl_ms)
  let with_drift1 = saturating_add_i64(with_ttl, config.allowed_drift_ms)
  saturating_add_i64(with_drift1, config.allowed_drift_ms)
}

///|
/// 高层会话换发:委托低层 `refresh`(不绑定第二个 Store);空 next_jti 返回
/// `RefreshErr::Input`;探测到 `Replayed(family)` 时强制撤销该族 refresh 与
/// access 墓碑,再返回 `Replayed(family)`。若撤族存储失败返回
/// `RevokeFailed(errors)`。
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
  if next_jti.is_empty() {
    return Err(RefreshErr::Input(SessionInputErr::EmptyJti))
  }
  match
    refresh(config, signer, verifier, store, now, token, next_jti, protocol?) {
    Ok(r) => Ok(r)
    Err(RefreshErr::Replayed(family)) => {
      if family.is_empty() {
        return Err(RefreshErr::Issue(IssueErr::EmptySid))
      }
      let expires_at = access_family_deadline(config, now)
      let errors = revoke_family_tombstones(
        store, revocations, family, expires_at,
      )
      if errors.is_empty() {
        Err(RefreshErr::Replayed(family))
      } else {
        Err(RefreshErr::RevokeFailed(errors))
      }
    }
    Err(e) => Err(e)
  }
}
