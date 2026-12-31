// property_test.mbt — async 属性/守恒测试:直调真实 @moongard.refresh 与
// async memstore(替代旧同步镜像状态机,不再复制 rotate 逻辑)。

///|
priv enum Command {
  Seed
  Rotate
  ReplayOld
  Forge
}

///|
#derive(Eq, Debug)
priv enum Response {
  Continue
  Error(Int32)
}

///|
priv enum StubSigner {
  Stub
}

///|
impl @moongard.Signer for StubSigner with fn key_id(self) -> String {
  ignore(self)
  "stub"
}

///|
impl @moongard.Signer for StubSigner with fn sign(self, payload : Bytes) -> Bytes {
  ignore(self)
  payload
}

///|
impl @moongard.Verifier for StubSigner with fn verify(
  self,
  kid : String,
  payload : Bytes,
  mac : Bytes,
) -> Bool {
  ignore(self)
  kid == "stub" && payload == mac
}

///|
fn stub_signer() -> StubSigner {
  Stub
}

///|
fn machine_config() -> @moongard.GuardConfig {
  match
    @moongard.GuardConfig::make(
      issuer="quicktest.mg",
      audience="family-ledger",
      access_ttl_ms=60000L,
      refresh_ttl_ms=600000L,
    ) {
    Ok(config) => config
    Err(_) => abort("machine_config 应合法")
  }
}

///|
const MACHINE_NOW : Int64 = 1000000L

///|
priv struct System {
  store : @memstore.MemRefreshStore
  mut family : String
  mut current_token : String
  mut current_jti : String
  mut prev_token : String?
  mut generation : Int32
  mut dead : Bool
}

///|
fn system_init() -> System {
  {
    store: @memstore.MemRefreshStore::new(),
    family: "",
    current_token: "",
    current_jti: "",
    prev_token: None,
    generation: 0,
    dead: false,
  }
}

///|
async fn family_records(system : System) -> Array[@moongard.RefreshRecord] {
  let found : Array[@moongard.RefreshRecord] = []
  let mut idx = 0
  while idx <= system.generation {
    let jti = "g\{idx}"
    match system.store.get(jti) {
      Ok(Some(record)) =>
        if record.family_id == system.family {
          found.push(record)
        }
      _ => ()
    }
    idx += 1
  }
  found
}

///|
/// 守恒律扫账:
/// ① 链长守恒(族内记录数 == 代际 + 1)
/// ② used 数守恒(used 数 == 代际)
/// ③ 死族全撤(dead 后族内 revoked 全真)
async fn conserve_verify(system : System) -> Response {
  let records = family_records(system)
  if records.length() != system.generation + 1 {
    return Error(1)
  }
  let mut used_count = 0
  let mut revoked_count = 0
  for record in records {
    if record.used {
      used_count += 1
    }
    if record.revoked {
      revoked_count += 1
    }
  }
  if used_count != system.generation {
    return Error(1)
  }
  if system.dead && revoked_count != records.length() {
    return Error(1)
  }
  Continue
}

///|
async fn run_command(command : Command, system : System) -> Response {
  match command {
    Seed => {
      let issued = must_issue(
        machine_config(),
        stub_signer(),
        MACHINE_NOW,
        "alice",
        @moongard.TokenType::Refresh,
        "g0",
      )
      let record : @moongard.RefreshRecord = {
        family_id: "fam0",
        sub: "alice",
        issued_at: MACHINE_NOW,
        expires_at: issued.claims.exp(),
        used: false,
        revoked: false,
      }
      match system.store.put("g0", record) {
        Ok(_) => ()
        Err(_) => return Error(3)
      }
      system.family = "fam0"
      system.current_token = issued.token
      system.current_jti = "g0"
      system.prev_token = None
      system.generation = 0
      system.dead = false
      conserve_verify(system)
    }
    Rotate => {
      let next_jti = "g\{system.generation + 1}"
      match
        @moongard.refresh(
          machine_config(),
          stub_signer(),
          stub_signer(),
          system.store,
          MACHINE_NOW,
          system.current_token,
          next_jti,
        ) {
        Ok(refreshed) => {
          system.prev_token = Some(system.current_token)
          system.current_token = refreshed.refresh.token
          system.current_jti = refreshed.refresh.claims.jti()
          system.generation += 1
          conserve_verify(system)
        }
        Err(_) => Error(2)
      }
    }
    ReplayOld =>
      match system.prev_token {
        Some(old_token) =>
          match
            @moongard.refresh(
              machine_config(),
              stub_signer(),
              stub_signer(),
              system.store,
              MACHINE_NOW,
              old_token,
              "g-ghost",
            ) {
            Err(@moongard.RefreshErr::Replayed(_family)) => {
              system.dead = true
              conserve_verify(system)
            }
            _ => Error(2)
          }
        None => Error(0)
      }
    Forge => {
      let ghost = must_issue(
        machine_config(),
        stub_signer(),
        MACHINE_NOW,
        "mallory",
        @moongard.TokenType::Refresh,
        "g-ghost",
      )
      let before = family_records(system).length()
      match
        @moongard.refresh(
          machine_config(),
          stub_signer(),
          stub_signer(),
          system.store,
          MACHINE_NOW,
          ghost.token,
          "g-ghost-child",
        ) {
        Err(@moongard.RefreshErr::UnknownToken) => {
          let after = family_records(system).length()
          if before == after {
            match system.store.get("g-ghost") {
              Ok(None) => conserve_verify(system)
              _ => Error(1)
            }
          } else {
            Error(1)
          }
        }
        _ => Error(2)
      }
    }
  }
}

///|
fn next_seed(seed : Int32) -> Int32 {
  (seed * 37 + 11) & 0x7FFF
}

///|
fn next_command(system : System, seed : Int32) -> Command {
  if system.current_token == "" {
    Seed
  } else if system.dead {
    Forge
  } else {
    let choice = seed % 3
    if choice == 0 {
      Rotate
    } else if choice == 1 {
      Forge
    } else if system.prev_token is Some(_) {
      ReplayOld
    } else {
      Rotate
    }
  }
}

///|
fn command_index(command : Command) -> Int32 {
  match command {
    Seed => 0
    Rotate => 1
    ReplayOld => 2
    Forge => 3
  }
}

///|
async test "quick async 固定六幕:Seed→Rotate→Forge→Rotate→ReplayOld→Forge" {
  let system = system_init()
  let script = [Seed, Rotate, Forge, Rotate, ReplayOld, Forge]
  for command in script {
    assert_eq(run_command(command, system), Continue)
  }
  assert_eq(system.generation, 2)
  assert_eq(system.current_jti, "g2")
  assert_true(system.dead)
  let records = family_records(system)
  assert_eq(records.length(), 3)
  let mut used_count = 0
  for record in records {
    if record.used {
      used_count += 1
    }
  }
  assert_eq(used_count, 2)
}

///|
async test "quick async 随机 60 例:真实 refresh 守恒律逐步成立" {
  let mut seed = 20261101
  let mut case_idx = 0
  while case_idx < 60 {
    let system = system_init()
    let steps = seed % 12 + 1
    let mut step = 0
    while step < steps {
      seed = next_seed(seed)
      let command = next_command(system, seed)
      assert_eq(run_command(command, system), Continue)
      assert_eq(conserve_verify(system), Continue)
      step += 1
    }
    case_idx += 1
  }
}

///|
async test "quick async 覆盖门:四命令全踩且 Continue 守恒" {
  let mut seed = 12345
  let seen = Array::make(4, false)
  let mut case_idx = 0
  while case_idx < 20 {
    let system = system_init()
    let mut step = 0
    while step < 30 {
      seed = next_seed(seed)
      let command = next_command(system, seed)
      assert_eq(run_command(command, system), Continue)
      seen[command_index(command)] = true
      step += 1
    }
    case_idx += 1
  }
  assert_true(seen[0] && seen[1] && seen[2] && seen[3])
}

///|
/// 测试助手:成功路径签发。
fn must_issue(
  config : @moongard.GuardConfig,
  signer : &@moongard.Signer,
  now : Int64,
  sub : String,
  typ : @moongard.TokenType,
  jti : String,
) -> @moongard.Issued {
  match @moongard.issue(config, signer, now, sub, typ, jti) {
    Ok(issued) => issued
    Err(e) => abort("must_issue 失败: \{e.to_repr()}")
  }
}
