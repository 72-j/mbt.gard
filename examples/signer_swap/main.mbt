// main.mbt — 换 verify 算法演示:同一管线,Signer/Verifier 位三换三绿
// 运行:cd moongard && moon run examples/signer_swap --target native
// D-G6 复利现场:Ed25519 直接来自 adapter/mooncry;HMAC-SHA512 与
// AES-CMAC 是本示例用 mooncry 原语自封装的 Signer/Verifier。交叉核验
// 全拒则演示安全面:签发与验签必须同算法同钥,算法间不换算。

///|
/// HMAC-SHA512 签名者(key ≥ 32B 建议)。
struct HmacSha512Signer {
  key : Bytes
}

///|
impl @moongard.Signer for HmacSha512Signer with fn key_id(self) -> String {
  ignore(self)
  "hmac-sha512"
}

///|
impl @moongard.Signer for HmacSha512Signer with fn sign(self, payload : Bytes) -> Bytes {
  @lib.hmac_sha512(self.key, payload)
}

///|
impl @moongard.Verifier for HmacSha512Signer with fn verify(
  self,
  kid : String,
  payload : Bytes,
  mac : Bytes,
) -> Bool {
  kid == "hmac-sha512" &&
  @lib.bytes_equal(@lib.hmac_sha512(self.key, payload), mac)
}

///|
/// AES-CMAC 签名者(分组密码派生 MAC,tag 16B)。
struct CmacAesSigner {
  key : Bytes
}

///|
impl @moongard.Signer for CmacAesSigner with fn key_id(self) -> String {
  ignore(self)
  "aes-cmac"
}

///|
impl @moongard.Signer for CmacAesSigner with fn sign(self, payload : Bytes) -> Bytes {
  @lib.cmac_aes(payload, self.key)
}

///|
impl @moongard.Verifier for CmacAesSigner with fn verify(
  self,
  kid : String,
  payload : Bytes,
  mac : Bytes,
) -> Bool {
  kid == "aes-cmac" && @lib.bytes_equal(@lib.cmac_aes(payload, self.key), mac)
}

///|
fn hd_config() -> @moongard.GuardConfig {
  match
    @moongard.GuardConfig::make(
      issuer="demo-iss",
      audience="demo-app",
      access_ttl_ms=60000L,
      refresh_ttl_ms=600000L,
    ) {
    Ok(config) => config
    Err(_) => abort("hd_config 应合法")
  }
}

///|
/// 幕 1 助手:单签名者签发→验签往返。
fn roundtrip(
  tag : String,
  signer : &@moongard.Signer,
  verifier : &@moongard.Verifier,
) -> Unit {
  let issued = match
    @moongard.issue(
      hd_config(),
      signer,
      1000L,
      "alice",
      @moongard.TokenType::Access,
      "jti-\{tag}",
    ) {
    Ok(issued) => issued
    Err(e) => {
      println("  [\{tag}] 签发失败 → \{e.to_repr()}")
      return
    }
  }
  match
    @moongard.verify_for(
      hd_config(),
      verifier,
      1000L,
      issued.token,
      @moongard.TokenType::Access,
    ) {
    Ok(_) => println("  [\{tag}] 签发 → 验签 放行")
    Err(_) => println("  [\{tag}] 往返应绿")
  }
}

///|
/// 幕 3 助手:同一道 Guard,只换 signer/verifier 构造参数。
async fn guard_scene(
  tag : String,
  signer : &@moongard.Signer,
  verifier : &@moongard.Verifier,
  revocations : &@moongard.RevocationStore,
) -> Unit {
  let door = @moongard.Guard::new(
    config=hd_config(),
    verifier~,
    revocations~,
    resolve=fn(sub : String) -> Result[String?, @moongard.HookError] {
      Ok(Some(sub))
    },
    dispatch=fn(
      sub : String,
      _req : String,
    ) -> Result[String, @moongard.HookError] {
      Ok("为 \{sub} 服务")
    },
  )
  let issued = match
    @moongard.issue(
      hd_config(),
      signer,
      1000L,
      "alice",
      @moongard.TokenType::Access,
      "jti-\{tag}",
    ) {
    Ok(issued) => issued
    Err(e) => {
      println("  [\{tag}] 签发失败 → \{e.to_repr()}")
      return
    }
  }
  match door.run(1000L, issued.token, "读空间 doc1") {
    Ok(resp) => println("  [\{tag}] 门放行 → \{resp}")
    Err(_) => println("  [\{tag}] 换挡应绿")
  }
}

///|
async fn main {
  let config = hd_config()
  let sha512 = HmacSha512Signer::{ key: Bytes::make(32, b'\x51'), }
  let cmac = CmacAesSigner::{ key: Bytes::make(32, b'\x52'), }
  let seed = Bytes::make(32, b'\x53')
  let ed = @mooncry.Ed25519Signer::new(seed)
  let ed_verifier = @mooncry.Ed25519Verifier::new(ed.public_key())
  println("== 幕 1 三位签名者:各签各验 ==")
  roundtrip("hmac-sha512", sha512, sha512)
  roundtrip("aes-cmac", cmac, cmac)
  roundtrip("ed25519", ed, ed_verifier)
  println("  (ed25519 非对称形:验签方只持公钥 Ed25519Verifier)")
  println("")
  println("== 幕 2 交叉核验:算法不换算,全拒 ==")
  let cross = match
    @moongard.issue(
      config,
      sha512,
      1000L,
      "alice",
      @moongard.TokenType::Access,
      "jti-cross",
    ) {
    Ok(issued) => issued
    Err(e) => {
      println("签发失败 → \{e.to_repr()}")
      return
    }
  }
  let others : Array[(String, &@moongard.Verifier)] = [
    ("aes-cmac", CmacAesSigner::{ key: Bytes::make(32, b'\x52'), }),
    ("ed25519", @mooncry.Ed25519Verifier::new(ed.public_key())),
  ]
  for pair in others {
    let (tag, verifier) = pair
    match
      @moongard.verify_for(
        config,
        verifier,
        1000L,
        cross.token,
        @moongard.TokenType::Access,
      ) {
      Ok(_) => println("  [\{tag} 验 sha512 票] ?!竟通过")
      Err(_) => println("  [\{tag} 验 sha512 票] 拒(BadMac)")
    }
  }
  println("")
  println("== 幕 3 Guard 换挡:只换 signer/verifier 参数,管线零改 ==")
  let revocations = @memstore.MemRevocationStore::new()
  guard_scene("hmac-sha512", sha512, sha512, revocations)
  guard_scene("aes-cmac", cmac, cmac, revocations)
  guard_scene("ed25519", ed, ed_verifier, revocations)
}
