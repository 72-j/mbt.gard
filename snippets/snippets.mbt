// snippets.mbt — 文档代码片段的编译门:README/guides 的核心用法以本包
// 可编译代码为准(moon check --deny-warn 随全仓检查)。

///|
fn demo_config() -> @moongard.GuardConfig {
  match
    @moongard.GuardConfig::make(
      issuer="demo-iss",
      audience="demo-app",
      access_ttl_ms=60000L,
      refresh_ttl_ms=600000L,
    ) {
    Ok(config) => config
    Err(_) => abort("demo_config 应合法")
  }
}

///|
pub fn snippet_issue_verify(
  now : Int64,
  key : Bytes,
  jti_a : String,
  jti_r : String,
) -> Result[@moongard.Claims, String] {
  let config = demo_config()
  let signer = @mooncry.HmacSha256Signer::new(key)
  let access = match
    @moongard.issue(
      config,
      signer,
      now,
      "alice",
      @moongard.TokenType::Access,
      jti_a,
    ) {
    Ok(issued) => issued
    Err(e) => return Err("签发失败: \{e.to_repr()}")
  }
  // 仅演示 token 核:Refresh 票无 sid 且不入账,不能调 refresh;会话见 issue_session
  let _refresh = match
    @moongard.issue(
      config,
      signer,
      now,
      "alice",
      @moongard.TokenType::Refresh,
      jti_r,
    ) {
    Ok(issued) => issued
    Err(e) => return Err("签发失败: \{e.to_repr()}")
  }
  match
    @moongard.verify_for(
      config,
      signer,
      now,
      access.token,
      @moongard.TokenType::Access,
    ) {
    Ok(claims) => Ok(claims)
    Err(e) => Err("校验失败: \{e.to_repr()}")
  }
}

///|
pub async fn snippet_session_flow(
  now : Int64,
  key : Bytes,
  store : &@moongard.RefreshStore,
  revocations : &@moongard.RevocationStore,
) -> Result[Unit, String] noraise {
  let config = demo_config()
  let signer = @mooncry.HmacSha256Signer::new(key)
  let session = match
    @moongard.issue_session(
      config, signer, store, now, "alice", "fam-1", "jti-a1", "jti-r1",
    ) {
    Ok(s) => s
    Err(e) => return Err("issue_session: \{e.to_repr()}")
  }
  let _ = session.access
  match
    @moongard.revoke_session(
      store,
      revocations,
      "fam-1",
      "jti-a1",
      now + 700000L,
    ) {
    Ok(_) => Ok(())
    Err(e) => Err("revoke_session: \{e.to_repr()}")
  }
}

///|
pub fn snippet_key_ring(
  old_key : Bytes,
  new_key : Bytes,
) -> @moongard.KeyRingVerifier {
  let keys : Array[(String, &@moongard.Verifier)] = [
    ("k-old", @mooncry.HmacSha256Signer::with_kid(old_key, "k-old")),
    ("k-new", @mooncry.HmacSha256Signer::with_kid(new_key, "k-new")),
  ]
  @moongard.KeyRingVerifier::new(keys)
}

///|
pub fn snippet_ed25519_verify(
  now : Int64,
  seed : Bytes,
) -> Result[@moongard.Claims, String] {
  let config = demo_config()
  let signer = @mooncry.Ed25519Signer::new(seed)
  let verifier = @mooncry.Ed25519Verifier::new(signer.public_key())
  let issued = match
    @moongard.issue(
      config,
      signer,
      now,
      "alice",
      @moongard.TokenType::Access,
      "jti-ed",
    ) {
    Ok(issued) => issued
    Err(e) => return Err("签发失败: \{e.to_repr()}")
  }
  match
    @moongard.verify_for(
      config,
      verifier,
      now,
      issued.token,
      @moongard.TokenType::Access,
    ) {
    Ok(claims) => Ok(claims)
    Err(e) => Err("校验失败: \{e.to_repr()}")
  }
}

///|
pub async fn snippet_guard_hooks(
  config : @moongard.GuardConfig,
  verifier : &@moongard.Verifier,
  revocations : &@moongard.RevocationStore,
  now : Int64,
  token : String,
) -> Result[String, @moongard.GuardErr] noraise {
  let door = @moongard.Guard::new(
    config~,
    verifier~,
    revocations~,
    resolve=fn(sub : String) -> Result[String?, @moongard.HookError] {
      Ok(Some(sub))
    },
    dispatch=fn(
      u : String,
      req : String,
    ) -> Result[String, @moongard.HookError] {
      Ok("\{u}:\{req}")
    },
    audit=fn(_e : @moongard.AuditEvent) -> Result[Unit, @moongard.HookError] {
      Ok(())
    },
  )
  door.run(now, token, "hi")
}

///|
pub fn snippet_handler_mount(
  config : @moongard.GuardConfig,
  verifier : &@moongard.Verifier,
  revocations : &@moongard.RevocationStore,
  lines : Array[String],
) -> @moongard.Guard[String, @json.Json, @json.Json] {
  let handler = @handler.FlexDoor::demo(allow=["alice"], prefix="[admin] ")
  handler.swap_admit(admit=@handler.admit_none())
  handler.swap_admit(admit=@handler.admit_allowlist(allow=["alice", "carol"]))
  handler.swap_audit(audit=@handler.audit_collector(log=lines))
  handler.swap_dispatch(dispatch=@handler.dispatch_echo(prefix="[p] "))
  @handler.mount(config~, verifier~, revocations~, handler~)
}

///|
pub async fn snippet_refresh_session(
  config : @moongard.GuardConfig,
  signer : &@moongard.Signer,
  verifier : &@moongard.Verifier,
  store : &@moongard.RefreshStore,
  revocations : &@moongard.RevocationStore,
  now : Int64,
  token : String,
  next_jti : String,
) -> Result[@moongard.Refreshed, @moongard.RefreshErr] noraise {
  @moongard.refresh_session(
    config, signer, verifier, store, revocations, now, token, next_jti,
  )
}

///|
/// 完整 GuardErr 分支处理示例:把各段拒因收敛为调用方字符串。
pub async fn snippet_guard_error(
  door : @moongard.Guard[String, String, String],
  now : Int64,
  token : String,
  req : String,
) -> Result[String, String] noraise {
  match door.run(now, token, req) {
    Ok(resp) => Ok(resp)
    Err(@moongard.GuardErr::Verify(e)) => Err("verify: \{e.to_repr()}")
    Err(@moongard.GuardErr::Revoked) => Err("revoked")
    Err(@moongard.GuardErr::Unresolved(sub)) => Err("unresolved: \{sub}")
    Err(@moongard.GuardErr::Store(e)) => Err("store: \{e.to_repr()}")
    Err(@moongard.GuardErr::Resolve(e)) => Err("resolve: \{e.to_repr()}")
    Err(@moongard.GuardErr::Dispatch(e)) => Err("dispatch: \{e.to_repr()}")
    Err(@moongard.GuardErr::Audit(e)) => Err("audit: \{e.to_repr()}")
    Err(@moongard.GuardErr::AuditFailed(dual)) =>
      Err(
        "audit_failed(primary=\{dual.primary.to_repr()}, audit=\{dual.audit.to_repr()})",
      )
  }
}

///|
/// 撤销失败分支示例:revoke_session 聚合错误,返回失败项数供调用方重试。
pub async fn snippet_revoke_session_failures(
  store : &@moongard.RefreshStore,
  revocations : &@moongard.RevocationStore,
  family_id : String,
  access_jti : String,
  expires_at : Int64,
) -> Int32 noraise {
  match
    @moongard.revoke_session(
      store, revocations, family_id, access_jti, expires_at,
    ) {
    Ok(_) => 0
    Err(@moongard.RevokeSessionErr::Failed(errs)) => errs.length()
    Err(_) => 0
  }
}

///|
/// 配置校验构造示例:非法 issuer/audience/TTL/drift 返回 ConfigError。
pub fn snippet_config_validation(
  issuer : String,
  audience : String,
  access_ttl_ms : Int64,
  refresh_ttl_ms : Int64,
  allowed_drift_ms : Int64,
) -> Result[@moongard.GuardConfig, @moongard.ConfigError] {
  @moongard.GuardConfig::make(
    issuer~,
    audience~,
    access_ttl_ms~,
    refresh_ttl_ms~,
    allowed_drift_ms~,
  )
}

///|
/// 会话族登出示例:只撤 refresh 族与 access 族墓碑,不涉及具体 access jti。
pub async fn snippet_revoke_session_family(
  refresh_store : &@moongard.RefreshStore,
  revocations : &@moongard.RevocationStore,
  family_id : String,
  expires_at : Int64,
) -> Result[Unit, @moongard.RevokeSessionErr] noraise {
  @moongard.revoke_session_family(
    refresh_store, revocations, family_id, expires_at,
  )
}

///|
/// 幂等刷新包装示例:业务层按 (old_jti, next_jti) 缓存成功结果,响应丢失后
/// 同参数重试直接回放。核心不内置回放缓存,客户端仍须串行化刷新。
pub async fn snippet_idempotent_refresh(
  cache : Map[String, @moongard.Refreshed],
  config : @moongard.GuardConfig,
  signer : &@moongard.Signer,
  verifier : &@moongard.Verifier,
  store : &@moongard.RefreshStore,
  revocations : &@moongard.RevocationStore,
  now : Int64,
  token : String,
  old_jti : String,
  next_jti : String,
) -> Result[@moongard.Refreshed, @moongard.RefreshErr] noraise {
  let key = "\{old_jti}|\{next_jti}"
  match cache.get(key) {
    Some(cached) => Ok(cached)
    None =>
      match
        @moongard.refresh_session(
          config, signer, verifier, store, revocations, now, token, next_jti,
        ) {
        Ok(r) => {
          cache[key] = r
          Ok(r)
        }
        Err(e) => Err(e)
      }
  }
}
