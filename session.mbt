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
/// `issue_session` 专属错误入口:调用方输入错误、期限溢出或入账失败
/// (只暴露本入口确实可能产生的分支)。
#derive(Eq, Debug)
pub(all) enum IssueSessionErr {
  Input(SessionInputErr)
  TimeOverflow
  Store(StoreError)
}

///|
/// `revoke_session` / `revoke_session_family` 专属错误入口:输入错误或
/// 聚合的存储失败。
#derive(Eq, Debug)
pub(all) enum RevokeSessionErr {
  Input(SessionInputErr)
  Failed(Array[StoreError])
}

///|
fn issue_session_err_of(e : IssueErr) -> IssueSessionErr {
  match e {
    IssueErr::EmptySub => IssueSessionErr::Input(SessionInputErr::EmptySub)
    IssueErr::EmptyJti => IssueSessionErr::Input(SessionInputErr::EmptyJti)
    IssueErr::EmptySid => IssueSessionErr::Input(SessionInputErr::EmptyFamilyId)
    IssueErr::TimeOverflow => IssueSessionErr::TimeOverflow
    IssueErr::Store(store_err) => IssueSessionErr::Store(store_err)
  }
}

///|
/// 签发完整会话:access/refresh 均带 `sid = family_id`,refresh 记录入账。
/// 统一拒绝空 sub/jti/family_id 与 access_jti == refresh_jti(独立
/// `SessionInputErr`);期限溢出 `IssueSessionErr::TimeOverflow`;存储故障走
/// `IssueSessionErr::Store`。
pub async fn issue_session(
  config : GuardConfig,
  signer : &Signer,
  store : &RefreshStore,
  now : Int64,
  sub : String,
  family_id : String,
  access_jti : String,
  refresh_jti : String,
) -> Result[SessionIssued, IssueSessionErr] noraise {
  if sub.is_empty() {
    return Err(IssueSessionErr::Input(SessionInputErr::EmptySub))
  }
  if family_id.is_empty() {
    return Err(IssueSessionErr::Input(SessionInputErr::EmptyFamilyId))
  }
  if access_jti.is_empty() || refresh_jti.is_empty() {
    return Err(IssueSessionErr::Input(SessionInputErr::EmptyJti))
  }
  if access_jti == refresh_jti {
    return Err(IssueSessionErr::Input(SessionInputErr::SameJti))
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
    Err(e) => return Err(issue_session_err_of(e))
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
    Err(e) => return Err(issue_session_err_of(e))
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
    Err(e) => Err(IssueSessionErr::Store(e))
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
/// 公开的会话族登出:只撤 refresh 族与对应 access 族墓碑(按 `sid`),不涉及
/// 具体 access jti;空 family_id 返回 `RevokeSessionErr::Input`。两项都会
/// 尝试执行,失败聚合为 `RevokeSessionErr::Failed`,已成功部分保持生效,
/// 可用同一参数幂等重试。
pub async fn revoke_session_family(
  refresh_store : &RefreshStore,
  revocations : &RevocationStore,
  family_id : String,
  expires_at : Int64,
) -> Result[Unit, RevokeSessionErr] noraise {
  if family_id.is_empty() {
    return Err(RevokeSessionErr::Input(SessionInputErr::EmptyFamilyId))
  }
  let errors = revoke_family_tombstones(
    refresh_store, revocations, family_id, expires_at,
  )
  if errors.is_empty() {
    Ok(())
  } else {
    Err(RevokeSessionErr::Failed(errors))
  }
}

///|
/// 登出/会话吊销助手(best-effort):撤 refresh 族 + 吊销会话族 access
/// (按 sid)+ 吊销指定 access jti。统一拒绝空 family_id/access_jti(独立
/// `SessionInputErr`);三项都会尝试执行,存储错误聚合成
/// `RevokeSessionErr::Failed`;已成功的部分保持生效,调用方可用同一参数安全
/// 重试(各存储操作幂等)。`expires_at` 应覆盖 refresh/access 的最晚过期时刻。
pub async fn revoke_session(
  store : &RefreshStore,
  revocations : &RevocationStore,
  family_id : String,
  access_jti : String,
  expires_at : Int64,
) -> Result[Unit, RevokeSessionErr] noraise {
  if family_id.is_empty() {
    return Err(RevokeSessionErr::Input(SessionInputErr::EmptyFamilyId))
  }
  if access_jti.is_empty() {
    return Err(RevokeSessionErr::Input(SessionInputErr::EmptyJti))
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
    Err(RevokeSessionErr::Failed(errors))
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
