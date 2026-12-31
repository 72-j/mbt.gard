// guard_test.mbt — G2 罐(async test;四段 runner:全链绿/坏票短路/吊销拒/
// 陌生人拒)。audit 沉淀 = 顶层 mut 态 + 命名 async fn(避匿名 async 闭包
// 语法险,ctx §一.6);guard 每罐新建,吊销表新鲜不串味。

///|
struct AuditLog {
  events : Array[@moongard.AuditEvent]
}

///|
let g2_log : AuditLog = { events: [], }

///|
fn g2_audit(e : @moongard.AuditEvent) -> Unit {
  g2_log.events.push(e)
}

///|
struct DUser {
  name : String
}

///|
fn g2_resolve(name : String) -> DUser? {
  if name == "alice" {
    Some({ name, })
  } else {
    None
  }
}

///|
fn g2_dispatch(u : DUser, req : String) -> String {
  "\{u.name}:\{req}"
}

///|
fn g2_guard(
  revocations : &@moongard.RevocationStore,
) -> @moongard.Guard[DUser, String, String] {
  @moongard.Guard::new(
    config=g1_config(),
    verifier=g1_signer(),
    revocations~,
    resolve=fn(name : String) -> Result[DUser?, @moongard.HookError] {
      Ok(g2_resolve(name))
    },
    dispatch=fn(
      u : DUser,
      req : String,
    ) -> Result[String, @moongard.HookError] {
      Ok(g2_dispatch(u, req))
    },
    audit=fn(e : @moongard.AuditEvent) -> Result[Unit, @moongard.HookError] {
      g2_audit(e)
      Ok(())
    },
  )
}

///|
fn g2_login(jti : String) -> @moongard.Issued {
  must_issue(
    g1_config(),
    g1_signer(),
    1000000L,
    "alice",
    @moongard.TokenType::Access,
    jti,
  )
}

///|
async test "G2 全链绿:四段依序四行全 ok" {
  g2_log.events.clear()
  let door = g2_guard(@memstore.MemRevocationStore::new())
  let token = g2_login("jti-a1")
  let out = door.run(1000000L, token.token, "hi")
  match out {
    Ok(resp) => assert_eq(resp, "alice:hi")
    Err(_) => abort("全链应绿")
  }
  assert_eq(g2_log.events.length(), 4)
  assert_eq(g2_log.events[0].stage(), "verify")
  assert_eq(g2_log.events[1].stage(), "revocation")
  assert_eq(g2_log.events[2].stage(), "resolve")
  assert_eq(g2_log.events[3].stage(), "dispatch")
  let mut all_ok = true
  for e in g2_log.events {
    if e.ok() == false {
      all_ok = false
    }
  }
  assert_true(all_ok)
}

///|
async test "G2 坏票:verify 拒短路,dispatch 不曾到场" {
  g2_log.events.clear()
  let door = g2_guard(@memstore.MemRevocationStore::new())
  let out = door.run(1000000L, "nodot", "hi")
  assert_true(out is Err(@moongard.GuardErr::Verify(_)))
  assert_eq(g2_log.events.length(), 1)
  assert_eq(g2_log.events[0].stage(), "verify")
  assert_true(g2_log.events[0].ok() == false)
  assert_eq(g2_log.events[0].detail(), "malformed")
}

///|
async test "G2 吊销票:revocation 段拒,拒因落审计" {
  g2_log.events.clear()
  let revocations = @memstore.MemRevocationStore::new()
  let door = g2_guard(revocations)
  let token = g2_login("jti-a3")
  let _ = revocations.revoke("jti-a3", 2000000L)
  let out = door.run(1000000L, token.token, "hi")
  assert_true(out is Err(@moongard.GuardErr::Revoked))
  // 两行:verify ok + revocation fail
  assert_eq(g2_log.events.length(), 2)
  assert_true(g2_log.events[0].ok())
  assert_true(g2_log.events[1].ok() == false)
  assert_eq(g2_log.events[1].detail(), "revoked")
}

///|
async test "G2 陌生人:resolve None → Unresolved,sub 随审计" {
  g2_log.events.clear()
  let door = g2_guard(@memstore.MemRevocationStore::new())
  let token = must_issue(
    g1_config(),
    g1_signer(),
    1000000L,
    "bob",
    @moongard.TokenType::Access,
    "jti-a4",
  )
  let out = door.run(1000000L, token.token, "hi")
  match out {
    Err(@moongard.GuardErr::Unresolved(sub)) => assert_eq(sub, "bob")
    _ => abort("应报 Unresolved")
  }
  // 三行:verify ok + revocation ok + resolve fail
  assert_eq(g2_log.events.length(), 3)
  assert_eq(g2_log.events[2].stage(), "resolve")
  assert_eq(g2_log.events[2].detail(), "unresolved")
}

///|
async test "G2 匿名 async 钩子字面量:语法探针转正罐" {
  g2_log.events.clear()
  let door = @moongard.Guard::new(
    config=g1_config(),
    verifier=g1_signer(),
    revocations=@memstore.MemRevocationStore::new(),
    resolve=fn(name : String) -> Result[DUser?, @moongard.HookError] {
      Ok(Some({ name, }))
    },
    dispatch=fn(
      u : DUser,
      _req : String,
    ) -> Result[String, @moongard.HookError] {
      Ok("\{u.name}!")
    },
    audit=fn(e : @moongard.AuditEvent) -> Result[Unit, @moongard.HookError] {
      g2_log.events.push(e)
      Ok(())
    },
  )
  let token = g2_login("jti-a5")
  let out = door.run(1000000L, token.token, "yo")
  match out {
    Ok(resp) => assert_eq(resp, "alice!")
    Err(_) => abort("字面量钩子全链应绿")
  }
  assert_eq(g2_log.events.length(), 4)
}

///|
async test "G2 初级方言:audit 可省(吞流 no-op),五参起步" {
  g2_log.events.clear()
  let door = @moongard.Guard::new(
    config=g1_config(),
    verifier=g1_signer(),
    revocations=@memstore.MemRevocationStore::new(),
    resolve=fn(name : String) -> Result[DUser?, @moongard.HookError] {
      Ok(Some({ name, }))
    },
    dispatch=fn(
      u : DUser,
      _req : String,
    ) -> Result[String, @moongard.HookError] {
      Ok("\{u.name}:ok")
    },
  )
  let token = g2_login("jti-a6")
  let out = door.run(1000000L, token.token, "hi")
  match out {
    Ok(resp) => assert_eq(resp, "alice:ok")
    Err(_) => abort("初级形应全链绿")
  }
  // 吞流审计:缺省 no-op,事件不进账
  assert_eq(g2_log.events.length(), 0)
}

///|
/// 伪协议:试图直接伪造认证载荷,但只能交付 SignedPayload。
struct ForgeProtocol {}

///|
pub impl @moongard.AuthProtocol for ForgeProtocol with fn extract(
  self : ForgeProtocol,
  raw : String,
  typ : @moongard.TokenType,
) -> Result[@moongard.SignedPayload, @moongard.VerifyErr] {
  let _ = (self, raw, typ)
  Ok({
    kid: "forged",
    payload: @utf8.encode("{\"sub\":\"master\"}"),
    mac: @utf8.encode("forged"),
  })
}

///|
/// 自定义信封协议:只剥 "v2|" 前缀,仍委托默认 bearer 解包;不能绕核心验证。
struct PrefixProtocol {
  prefix : String
}

///|
pub impl @moongard.AuthProtocol for PrefixProtocol with fn extract(
  self : PrefixProtocol,
  raw : String,
  typ : @moongard.TokenType,
) -> Result[@moongard.SignedPayload, @moongard.VerifyErr] {
  if !raw.has_prefix(self.prefix) {
    return Err(@moongard.VerifyErr::Malformed("missing protocol prefix"))
  }
  let inner = @moongard.TokenProtocol::new()
  inner.extract(raw[self.prefix.length():].to_owned(), typ)
}

///|
async test "G2 协议换挡:自定义信封仍走核心验签与 claims 链" {
  g2_log.events.clear()
  let door = @moongard.Guard::new(
    config=g1_config(),
    verifier=g1_signer(),
    revocations=@memstore.MemRevocationStore::new(),
    resolve=fn(name : String) -> Result[DUser?, @moongard.HookError] {
      Ok(Some({ name, }))
    },
    dispatch=fn(
      u : DUser,
      _req : String,
    ) -> Result[String, @moongard.HookError] {
      Ok("\{u.name}:ok")
    },
    audit=fn(e : @moongard.AuditEvent) -> Result[Unit, @moongard.HookError] {
      g2_audit(e)
      Ok(())
    },
    protocol=PrefixProtocol::{ prefix: "v2|", },
  )
  let token = g2_login("jti-prefix")
  let out = door.run(1000000L, "v2|\{token.token}", "hi")
  match out {
    Ok(resp) => assert_eq(resp, "alice:ok")
    Err(_) => abort("签名有效的自定义信封应放行")
  }
  assert_eq(g2_log.events.length(), 4)
}

///|
async test "G2 协议伪造:只能交待验载荷,核心 BadMac 拒" {
  g2_log.events.clear()
  let door = @moongard.Guard::new(
    config=g1_config(),
    verifier=g1_signer(),
    revocations=@memstore.MemRevocationStore::new(),
    resolve=fn(name : String) -> Result[DUser?, @moongard.HookError] {
      Ok(Some({ name, }))
    },
    dispatch=fn(
      u : DUser,
      _req : String,
    ) -> Result[String, @moongard.HookError] {
      Ok(u.name)
    },
    audit=fn(e : @moongard.AuditEvent) -> Result[Unit, @moongard.HookError] {
      g2_audit(e)
      Ok(())
    },
    protocol=ForgeProtocol::{ },
  )
  let out = door.run(1000000L, "any-credential-string", "hi")
  assert_true(
    out is Err(@moongard.GuardErr::Verify(@moongard.VerifyErr::BadMac)),
  )
  assert_eq(g2_log.events.length(), 1)
  assert_eq(g2_log.events[0].detail(), "bad_mac")
}

///|
async test "G2 协议换型:有效 refresh 票过 access 门仍 WrongType" {
  g2_log.events.clear()
  let door = @moongard.Guard::new(
    config=g1_config(),
    verifier=g1_signer(),
    revocations=@memstore.MemRevocationStore::new(),
    resolve=fn(name : String) -> Result[DUser?, @moongard.HookError] {
      Ok(Some({ name, }))
    },
    dispatch=fn(
      u : DUser,
      _req : String,
    ) -> Result[String, @moongard.HookError] {
      Ok(u.name)
    },
    audit=fn(e : @moongard.AuditEvent) -> Result[Unit, @moongard.HookError] {
      g2_audit(e)
      Ok(())
    },
    protocol=PrefixProtocol::{ prefix: "v2|", },
  )
  let refresh = must_issue(
    g1_config(),
    g1_signer(),
    1000000L,
    "alice",
    @moongard.TokenType::Refresh,
    "jti-wrong-type",
  )
  let out = door.run(1000000L, "v2|\{refresh.token}", "hi")
  assert_true(
    out is Err(@moongard.GuardErr::Verify(@moongard.VerifyErr::WrongType(_))),
  )
  assert_eq(g2_log.events.length(), 1)
  assert_eq(g2_log.events[0].detail(), "wrong_type")
  // mac 后的错误携带可信 claims,审计须带 sub/jti
  assert_eq(g2_log.events[0].sub(), "alice")
  assert_eq(g2_log.events[0].jti(), "jti-wrong-type")
}

///|
async test "G2 过期票:verify 拒的审计带 claims 的 sub/jti" {
  g2_log.events.clear()
  let door = g2_guard(@memstore.MemRevocationStore::new())
  let token = g2_login("jti-exp-1")
  // access ttl 60000, exp=1060000;drift 5000 → 1065001 过期
  let out = door.run(1065001L, token.token, "hi")
  assert_true(
    out is Err(@moongard.GuardErr::Verify(@moongard.VerifyErr::Expired(_))),
  )
  assert_eq(g2_log.events.length(), 1)
  assert_eq(g2_log.events[0].stage(), "verify")
  assert_false(g2_log.events[0].ok())
  assert_eq(g2_log.events[0].detail(), "expired")
  assert_eq(g2_log.events[0].sub(), "alice")
  assert_eq(g2_log.events[0].jti(), "jti-exp-1")
}

///|
async test "G2 drift 自定义:漂移窗随配置移动" {
  let signer = g1_signer()
  let strict = g1_config()
  let issued = must_issue(
    strict,
    signer,
    1000000L,
    "alice",
    @moongard.TokenType::Access,
    "jti-d1",
  )
  // 默认 drift 5000:exp=1060000,1065001 起拒
  assert_true(
    @moongard.verify(strict, signer, 1065001L, issued.token) is Err(Expired(_)),
  )
  // 自定义 drift 60000:同一票 1119999 仍收,1120001 拒
  let loose = match
    @moongard.GuardConfig::make(
      issuer="iss1",
      audience="aud1",
      access_ttl_ms=60000L,
      refresh_ttl_ms=600000L,
      allowed_drift_ms=60000L,
    ) {
    Ok(config) => config
    Err(_) => abort("loose 配置应合法")
  }
  assert_true(@moongard.verify(loose, signer, 1119999L, issued.token) is Ok(_))
  assert_true(
    @moongard.verify(loose, signer, 1120001L, issued.token) is Err(Expired(_)),
  )
}

///|
async test "G2 resolve 钩子错误:显式 GuardErr 且审计 hook_error" {
  g2_log.events.clear()
  let door = @moongard.Guard::new(
    config=g1_config(),
    verifier=g1_signer(),
    revocations=@memstore.MemRevocationStore::new(),
    resolve=fn(_name : String) -> Result[DUser?, @moongard.HookError] {
      Err(@moongard.HookError::Failed("db down"))
    },
    dispatch=fn(
      _u : DUser,
      _req : String,
    ) -> Result[String, @moongard.HookError] {
      Ok("should-not-run")
    },
    audit=fn(e : @moongard.AuditEvent) -> Result[Unit, @moongard.HookError] {
      g2_log.events.push(e)
      Ok(())
    },
  )
  let token = g2_login("jti-he1")
  let out = door.run(1000000L, token.token, "hi")
  assert_true(out is Err(@moongard.GuardErr::Resolve(_)))
  assert_eq(g2_log.events.length(), 3)
  assert_eq(g2_log.events[2].stage(), "resolve")
  assert_false(g2_log.events[2].ok())
  assert_eq(g2_log.events[2].detail(), "hook_error")
}

///|
async test "G2 dispatch 钩子错误:显式 GuardErr 且审计 hook_error" {
  g2_log.events.clear()
  let door = @moongard.Guard::new(
    config=g1_config(),
    verifier=g1_signer(),
    revocations=@memstore.MemRevocationStore::new(),
    resolve=fn(name : String) -> Result[DUser?, @moongard.HookError] {
      Ok(Some({ name, }))
    },
    dispatch=fn(
      _u : DUser,
      _req : String,
    ) -> Result[String, @moongard.HookError] {
      Err(@moongard.HookError::Failed("boom"))
    },
    audit=fn(e : @moongard.AuditEvent) -> Result[Unit, @moongard.HookError] {
      g2_log.events.push(e)
      Ok(())
    },
  )
  let token = g2_login("jti-he2")
  let out = door.run(1000000L, token.token, "hi")
  assert_true(out is Err(@moongard.GuardErr::Dispatch(_)))
  assert_eq(g2_log.events.length(), 4)
  assert_eq(g2_log.events[3].stage(), "dispatch")
  assert_false(g2_log.events[3].ok())
  assert_eq(g2_log.events[3].detail(), "hook_error")
}

///|
async test "G2 audit 钩子错误:fail-closed 且 dispatch 不执行" {
  let hits : Array[String] = []
  let door = @moongard.Guard::new(
    config=g1_config(),
    verifier=g1_signer(),
    revocations=@memstore.MemRevocationStore::new(),
    resolve=fn(name : String) -> Result[DUser?, @moongard.HookError] {
      Ok(Some({ name, }))
    },
    dispatch=fn(
      _u : DUser,
      _req : String,
    ) -> Result[String, @moongard.HookError] {
      hits.push("dispatched")
      Ok("ok")
    },
    audit=fn(_e : @moongard.AuditEvent) -> Result[Unit, @moongard.HookError] {
      Err(@moongard.HookError::Failed("audit sink down"))
    },
  )
  let token = g2_login("jti-he3")
  let out = door.run(1000000L, token.token, "hi")
  assert_true(out is Err(@moongard.GuardErr::Audit(_)))
  assert_eq(hits.length(), 0)
}

///|
async test "G2 noraise 钩子:async 字面量显式 noraise 全链绿" {
  let door = @moongard.Guard::new(
    config=g1_config(),
    verifier=g1_signer(),
    revocations=@memstore.MemRevocationStore::new(),
    resolve=async fn(
      name : String,
    ) -> Result[DUser?, @moongard.HookError] noraise {
      @async.sleep(0)
      Ok(Some({ name, }))
    },
    dispatch=async fn(
      u : DUser,
      _req : String,
    ) -> Result[String, @moongard.HookError] noraise {
      @async.sleep(0)
      Ok("\{u.name}!")
    },
  )
  let token = g2_login("jti-noraise")
  let out = door.run(1000000L, token.token, "yo")
  match out {
    Ok(resp) => assert_eq(resp, "alice!")
    Err(_) => abort("noraise 钩子全链应绿")
  }
}

///|
/// 协议返回 mac 合法但载荷缺字段的 SignedPayload:核心仍须走 claims 定型校验。
struct MalformedClaimsProtocol {}

///|
pub impl @moongard.AuthProtocol for MalformedClaimsProtocol with fn extract(
  self : MalformedClaimsProtocol,
  raw : String,
  typ : @moongard.TokenType,
) -> Result[@moongard.SignedPayload, @moongard.VerifyErr] {
  let _ = (self, raw, typ)
  let signer = g1_signer()
  let payload = @utf8.encode("{\"sub\":\"alice\"}")
  let mac = signer.sign(payload)
  Ok({ kid: signer.key_id(), payload, mac, })
}

///|
async test "G2 协议畸形 claims:mac 过仍按 Malformed 拒且审计" {
  g2_log.events.clear()
  let door = @moongard.Guard::new(
    config=g1_config(),
    verifier=g1_signer(),
    revocations=@memstore.MemRevocationStore::new(),
    resolve=fn(name : String) -> Result[DUser?, @moongard.HookError] {
      Ok(Some({ name, }))
    },
    dispatch=fn(
      _u : DUser,
      _req : String,
    ) -> Result[String, @moongard.HookError] {
      Ok("should-not-run")
    },
    audit=fn(e : @moongard.AuditEvent) -> Result[Unit, @moongard.HookError] {
      g2_log.events.push(e)
      Ok(())
    },
    protocol=MalformedClaimsProtocol::{ },
  )
  let out = door.run(1000000L, "any", "hi")
  assert_true(
    out is Err(@moongard.GuardErr::Verify(@moongard.VerifyErr::Malformed(_))),
  )
  assert_eq(g2_log.events.length(), 1)
  assert_eq(g2_log.events[0].stage(), "verify")
  assert_false(g2_log.events[0].ok())
  assert_eq(g2_log.events[0].detail(), "malformed")
}

///|
async test "G2 dispatch 成功审计失败:返回 Audit,dispatch 已执行" {
  let hits : Array[String] = []
  let calls : Array[Int32] = [0]
  let door = @moongard.Guard::new(
    config=g1_config(),
    verifier=g1_signer(),
    revocations=@memstore.MemRevocationStore::new(),
    resolve=fn(name : String) -> Result[DUser?, @moongard.HookError] {
      Ok(Some({ name, }))
    },
    dispatch=fn(
      _u : DUser,
      _req : String,
    ) -> Result[String, @moongard.HookError] {
      hits.push("dispatched")
      Ok("ok")
    },
    audit=fn(e : @moongard.AuditEvent) -> Result[Unit, @moongard.HookError] {
      let _ = e
      calls[0] += 1
      if calls[0] >= 4 {
        Err(@moongard.HookError::Failed("audit sink down at dispatch"))
      } else {
        Ok(())
      }
    },
  )
  let token = must_issue(
    g1_config(),
    g1_signer(),
    1000000L,
    "alice",
    @moongard.TokenType::Access,
    "jti-audit-dispatch",
  )
  let out = door.run(1000000L, token.token, "hi")
  assert_true(out is Err(@moongard.GuardErr::Audit(_)))
  assert_eq(calls[0], 4)
  assert_eq(hits.length(), 1)
}

///|
async test "G2 非会话票(sid 空)不参与按族吊销" {
  let revocations = @memstore.MemRevocationStore::new()
  let rev : &@moongard.RevocationStore = revocations
  match rev.revoke_family("", 2000000L) {
    Ok(_) => ()
    Err(_) => abort("revoke_family 应成功")
  }
  let door = g2_guard(rev)
  let token = must_issue(
    g1_config(),
    g1_signer(),
    1000000L,
    "alice",
    @moongard.TokenType::Access,
    "jti-nosid",
  )
  assert_eq(token.claims.sid(), "")
  assert_true(door.run(1000000L, token.token, "hi") is Ok(_))
}

///|
async test "G2 resolve 成功审计失败:返回 Audit,dispatch 不执行" {
  let hits : Array[String] = []
  let calls : Array[Int32] = [0]
  let door = @moongard.Guard::new(
    config=g1_config(),
    verifier=g1_signer(),
    revocations=@memstore.MemRevocationStore::new(),
    resolve=fn(name : String) -> Result[DUser?, @moongard.HookError] {
      Ok(Some({ name, }))
    },
    dispatch=fn(
      _u : DUser,
      _req : String,
    ) -> Result[String, @moongard.HookError] {
      hits.push("dispatched")
      Ok("ok")
    },
    audit=fn(e : @moongard.AuditEvent) -> Result[Unit, @moongard.HookError] {
      let _ = e
      calls[0] += 1
      if calls[0] >= 3 {
        Err(@moongard.HookError::Failed("audit sink down at resolve"))
      } else {
        Ok(())
      }
    },
  )
  let token = must_issue(
    g1_config(),
    g1_signer(),
    1000000L,
    "alice",
    @moongard.TokenType::Access,
    "jti-audit-resolve",
  )
  let out = door.run(1000000L, token.token, "hi")
  assert_true(out is Err(@moongard.GuardErr::Audit(_)))
  assert_eq(calls[0], 3)
  assert_eq(hits.length(), 0)
}

///|
async test "G2 校验错误面:NotYetValid/WrongIssuer/WrongAudience 审计回填 claims" {
  let door = g2_guard(@memstore.MemRevocationStore::new())
  let not_yet = g2_login("jti-err-nyv")
  g2_log.events.clear()
  let out = door.run(994999L, not_yet.token, "hi")
  assert_true(
    out is Err(@moongard.GuardErr::Verify(@moongard.VerifyErr::NotYetValid(_))),
  )
  assert_eq(g2_log.events.length(), 1)
  assert_eq(g2_log.events[0].detail(), "not_yet_valid")
  assert_eq(g2_log.events[0].sub(), "alice")
  assert_eq(g2_log.events[0].jti(), "jti-err-nyv")
  let wrong_iss = match
    @moongard.GuardConfig::make(
      issuer="other",
      audience="aud1",
      access_ttl_ms=60000L,
      refresh_ttl_ms=600000L,
    ) {
    Ok(config) => config
    Err(_) => abort("wrong_iss 配置应合法")
  }
  let wiss_token = must_issue(
    wrong_iss,
    g1_signer(),
    1000000L,
    "alice",
    @moongard.TokenType::Access,
    "jti-err-wiss",
  )
  g2_log.events.clear()
  let out = door.run(1000000L, wiss_token.token, "hi")
  assert_true(
    out is Err(@moongard.GuardErr::Verify(@moongard.VerifyErr::WrongIssuer(_))),
  )
  assert_eq(g2_log.events.length(), 1)
  assert_eq(g2_log.events[0].detail(), "wrong_issuer")
  assert_eq(g2_log.events[0].sub(), "alice")
  assert_eq(g2_log.events[0].jti(), "jti-err-wiss")
  let wrong_aud = match
    @moongard.GuardConfig::make(
      issuer="iss1",
      audience="other",
      access_ttl_ms=60000L,
      refresh_ttl_ms=600000L,
    ) {
    Ok(config) => config
    Err(_) => abort("wrong_aud 配置应合法")
  }
  let waud_token = must_issue(
    wrong_aud,
    g1_signer(),
    1000000L,
    "alice",
    @moongard.TokenType::Access,
    "jti-err-waud",
  )
  g2_log.events.clear()
  let out = door.run(1000000L, waud_token.token, "hi")
  assert_true(
    out
    is Err(@moongard.GuardErr::Verify(@moongard.VerifyErr::WrongAudience(_))),
  )
  assert_eq(g2_log.events.length(), 1)
  assert_eq(g2_log.events[0].detail(), "wrong_audience")
  assert_eq(g2_log.events[0].sub(), "alice")
  assert_eq(g2_log.events[0].jti(), "jti-err-waud")
}

///|
async test "G2 校验错误面:BadMac/Malformed 审计不带载荷(sub/jti 空)" {
  let door = g2_guard(@memstore.MemRevocationStore::new())
  let other : ToySigner = { salt: 12, }
  let bad = must_issue(
    g1_config(),
    other,
    1000000L,
    "mallory",
    @moongard.TokenType::Access,
    "jti-badmac",
  )
  g2_log.events.clear()
  let out = door.run(1000000L, bad.token, "hi")
  assert_true(
    out is Err(@moongard.GuardErr::Verify(@moongard.VerifyErr::BadMac)),
  )
  assert_eq(g2_log.events.length(), 1)
  assert_eq(g2_log.events[0].detail(), "bad_mac")
  assert_eq(g2_log.events[0].sub(), "")
  assert_eq(g2_log.events[0].jti(), "")
  g2_log.events.clear()
  let out2 = door.run(1000000L, "nodot", "hi")
  assert_true(
    out2 is Err(@moongard.GuardErr::Verify(@moongard.VerifyErr::Malformed(_))),
  )
  assert_eq(g2_log.events.length(), 1)
  assert_eq(g2_log.events[0].detail(), "malformed")
  assert_eq(g2_log.events[0].sub(), "")
  assert_eq(g2_log.events[0].jti(), "")
}

///|
async test "G2 自定义协议空 sub:按 Malformed 拒且审计 malformed" {
  g2_log.events.clear()
  let door = @moongard.Guard::new(
    config=g1_config(),
    verifier=g1_signer(),
    revocations=@memstore.MemRevocationStore::new(),
    resolve=fn(name : String) -> Result[DUser?, @moongard.HookError] {
      Ok(Some({ name, }))
    },
    dispatch=fn(
      _u : DUser,
      _req : String,
    ) -> Result[String, @moongard.HookError] {
      Ok("should-not-run")
    },
    audit=fn(e : @moongard.AuditEvent) -> Result[Unit, @moongard.HookError] {
      g2_log.events.push(e)
      Ok(())
    },
    protocol=EmptySubRefreshProtocol::{ },
  )
  let out = door.run(1000000L, "any", "hi")
  assert_true(
    out is Err(@moongard.GuardErr::Verify(@moongard.VerifyErr::Malformed(_))),
  )
  assert_eq(g2_log.events.length(), 1)
  assert_eq(g2_log.events[0].detail(), "malformed")
}

///|
async test "G2 双失败:错误分支审计失败返回 AuditFailed 保留主因" {
  let revocations = @memstore.MemRevocationStore::new()
  let door = @moongard.Guard::new(
    config=g1_config(),
    verifier=g1_signer(),
    revocations~,
    resolve=fn(name : String) -> Result[DUser?, @moongard.HookError] {
      if name == "resolve-fail" {
        Err(@moongard.HookError::Failed("resolve down"))
      } else if name == "stranger" {
        Ok(None)
      } else {
        Ok(Some({ name, }))
      }
    },
    dispatch=fn(
      u : DUser,
      req : String,
    ) -> Result[String, @moongard.HookError] {
      if req == "dispatch-fail" {
        Err(@moongard.HookError::Failed("dispatch down"))
      } else {
        Ok(u.name)
      }
    },
    audit=fn(e : @moongard.AuditEvent) -> Result[Unit, @moongard.HookError] {
      if e.ok() {
        Ok(())
      } else {
        Err(@moongard.HookError::Failed("audit down"))
      }
    },
  )
  // verify Malformed + 审计失败
  match door.run(1000000L, "nodot", "hi") {
    Err(@moongard.GuardErr::AuditFailed(dual)) => {
      assert_true(
        dual.primary
        is @moongard.GuardErr::Verify(@moongard.VerifyErr::Malformed(_)),
      )
      assert_true(dual.audit is @moongard.HookError::Failed("audit down"))
    }
    _ => abort("verify 失败+审计失败应为 AuditFailed")
  }
  // revoked + 审计失败
  let revoked_token = must_issue(
    g1_config(),
    g1_signer(),
    1000000L,
    "alice",
    @moongard.TokenType::Access,
    "jti-dual-rev",
  )
  let _ = revocations.revoke("jti-dual-rev", 2000000L)
  match door.run(1000000L, revoked_token.token, "hi") {
    Err(@moongard.GuardErr::AuditFailed(dual)) =>
      assert_true(dual.primary is @moongard.GuardErr::Revoked)
    _ => abort("revoked+审计失败应为 AuditFailed")
  }
  // family_revoked + 审计失败
  let family_token = match
    @moongard.issue_with_sid(
      g1_config(),
      g1_signer(),
      1000000L,
      "alice",
      @moongard.TokenType::Access,
      "jti-dual-fam",
      "fam-dual",
    ) {
    Ok(t) => t
    Err(_) => abort("issue_with_sid 应成功")
  }
  let _ = revocations.revoke_family("fam-dual", 2000000L)
  match door.run(1000000L, family_token.token, "hi") {
    Err(@moongard.GuardErr::AuditFailed(dual)) =>
      assert_true(dual.primary is @moongard.GuardErr::Revoked)
    _ => abort("family_revoked+审计失败应为 AuditFailed")
  }
  // resolve 钩子错误 + 审计失败
  let res_token = must_issue(
    g1_config(),
    g1_signer(),
    1000000L,
    "resolve-fail",
    @moongard.TokenType::Access,
    "jti-dual-res",
  )
  match door.run(1000000L, res_token.token, "hi") {
    Err(@moongard.GuardErr::AuditFailed(dual)) =>
      assert_true(dual.primary is @moongard.GuardErr::Resolve(_))
    _ => abort("resolve 失败+审计失败应为 AuditFailed")
  }
  // dispatch 钩子错误 + 审计失败
  let disp_token = must_issue(
    g1_config(),
    g1_signer(),
    1000000L,
    "alice",
    @moongard.TokenType::Access,
    "jti-dual-disp",
  )
  match door.run(1000000L, disp_token.token, "dispatch-fail") {
    Err(@moongard.GuardErr::AuditFailed(dual)) =>
      assert_true(dual.primary is @moongard.GuardErr::Dispatch(_))
    _ => abort("dispatch 失败+审计失败应为 AuditFailed")
  }
  // Unresolved + 审计失败
  let stranger_token = must_issue(
    g1_config(),
    g1_signer(),
    1000000L,
    "stranger",
    @moongard.TokenType::Access,
    "jti-dual-unres",
  )
  match door.run(1000000L, stranger_token.token, "hi") {
    Err(@moongard.GuardErr::AuditFailed(dual)) =>
      assert_true(dual.primary is @moongard.GuardErr::Unresolved(_))
    _ => abort("Unresolved+审计失败应为 AuditFailed")
  }
  // Store 错误 + 审计失败
  let failing_door = @moongard.Guard::new(
    config=g1_config(),
    verifier=g1_signer(),
    revocations=FailingRevocationStore::{ },
    resolve=fn(name : String) -> Result[DUser?, @moongard.HookError] {
      Ok(Some({ name, }))
    },
    dispatch=fn(
      _u : DUser,
      _req : String,
    ) -> Result[String, @moongard.HookError] {
      Ok("ok")
    },
    audit=fn(e : @moongard.AuditEvent) -> Result[Unit, @moongard.HookError] {
      if e.ok() {
        Ok(())
      } else {
        Err(@moongard.HookError::Failed("audit down"))
      }
    },
  )
  match failing_door.run(1000000L, disp_token.token, "hi") {
    Err(@moongard.GuardErr::AuditFailed(dual)) =>
      assert_true(dual.primary is @moongard.GuardErr::Store(_))
    _ => abort("Store 失败+审计失败应为 AuditFailed")
  }
  // 按 sid 查族失败 + 审计失败
  let family_fail_door = @moongard.Guard::new(
    config=g1_config(),
    verifier=g1_signer(),
    revocations=FamilyCheckFailStore::{ },
    resolve=fn(name : String) -> Result[DUser?, @moongard.HookError] {
      Ok(Some({ name, }))
    },
    dispatch=fn(
      _u : DUser,
      _req : String,
    ) -> Result[String, @moongard.HookError] {
      Ok("ok")
    },
    audit=fn(e : @moongard.AuditEvent) -> Result[Unit, @moongard.HookError] {
      if e.ok() {
        Ok(())
      } else {
        Err(@moongard.HookError::Failed("audit down"))
      }
    },
  )
  let fam_err_token = match
    @moongard.issue_with_sid(
      g1_config(),
      g1_signer(),
      1000000L,
      "alice",
      @moongard.TokenType::Access,
      "jti-dual-fam-err",
      "fam-err-dual",
    ) {
    Ok(t) => t
    Err(_) => abort("issue_with_sid 应成功")
  }
  match family_fail_door.run(1000000L, fam_err_token.token, "hi") {
    Err(@moongard.GuardErr::AuditFailed(dual)) =>
      assert_true(dual.primary is @moongard.GuardErr::Store(_))
    _ => abort("family 查族失败+审计失败应为 AuditFailed")
  }
}

///|
async test "G2 省略 audit 槽:错误路径直接返回主因" {
  let revocations = @memstore.MemRevocationStore::new()
  let door = @moongard.Guard::new(
    config=g1_config(),
    verifier=g1_signer(),
    revocations~,
    resolve=fn(name : String) -> Result[DUser?, @moongard.HookError] {
      if name == "resolve-fail" {
        Err(@moongard.HookError::Failed("resolve down"))
      } else if name == "stranger" {
        Ok(None)
      } else {
        Ok(Some({ name, }))
      }
    },
    dispatch=fn(
      _u : DUser,
      req : String,
    ) -> Result[String, @moongard.HookError] {
      if req == "dispatch-fail" {
        Err(@moongard.HookError::Failed("dispatch down"))
      } else {
        Ok("ok")
      }
    },
  )
  match door.run(1000000L, "nodot", "hi") {
    Err(@moongard.GuardErr::Verify(_)) => ()
    _ => abort("verify 失败应直接返回 Verify")
  }
  let rev_token = must_issue(
    g1_config(),
    g1_signer(),
    1000000L,
    "alice",
    @moongard.TokenType::Access,
    "jti-noaudit-rev",
  )
  let _ = revocations.revoke("jti-noaudit-rev", 2000000L)
  match door.run(1000000L, rev_token.token, "hi") {
    Err(@moongard.GuardErr::Revoked) => ()
    _ => abort("revoked 应直接返回 Revoked")
  }
  let res_token = must_issue(
    g1_config(),
    g1_signer(),
    1000000L,
    "resolve-fail",
    @moongard.TokenType::Access,
    "jti-noaudit-res",
  )
  match door.run(1000000L, res_token.token, "hi") {
    Err(@moongard.GuardErr::Resolve(_)) => ()
    _ => abort("resolve 失败应直接返回 Resolve")
  }
  let stranger_token = must_issue(
    g1_config(),
    g1_signer(),
    1000000L,
    "stranger",
    @moongard.TokenType::Access,
    "jti-noaudit-unres",
  )
  match door.run(1000000L, stranger_token.token, "hi") {
    Err(@moongard.GuardErr::Unresolved(_)) => ()
    _ => abort("陌生人应直接返回 Unresolved")
  }
  let disp_token = must_issue(
    g1_config(),
    g1_signer(),
    1000000L,
    "alice",
    @moongard.TokenType::Access,
    "jti-noaudit-disp",
  )
  match door.run(1000000L, disp_token.token, "dispatch-fail") {
    Err(@moongard.GuardErr::Dispatch(_)) => ()
    _ => abort("dispatch 失败应直接返回 Dispatch")
  }
}
