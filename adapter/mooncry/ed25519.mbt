// ed25519.mbt — Ed25519 签名/验签 adapter:非对称,验签方可只持公钥。

///|
/// Ed25519 签名者(seed 签、public 验,签名 64B)。
pub struct Ed25519Signer {
  seed : Bytes
  public : Bytes
  kid : String
}

///|
pub fn Ed25519Signer::new(seed : Bytes) -> Ed25519Signer {
  { seed, public: @lib.ed25519_public_key(seed), kid: "ed25519", }
}

///|
pub fn Ed25519Signer::with_kid(seed : Bytes, kid : String) -> Ed25519Signer {
  { seed, public: @lib.ed25519_public_key(seed), kid, }
}

///|
/// 导出的验签公钥(可交给 Ed25519Verifier/其他验证方)。
pub fn Ed25519Signer::public_key(self : Ed25519Signer) -> Bytes {
  self.public
}

///|
pub impl @moongard.Signer for Ed25519Signer with fn key_id(self) -> String {
  self.kid
}

///|
pub impl @moongard.Signer for Ed25519Signer with fn sign(self, payload : Bytes) -> Bytes {
  @lib.ed25519_sign(self.seed, payload)
}

///|
pub impl @moongard.Verifier for Ed25519Signer with fn verify(
  self,
  kid : String,
  payload : Bytes,
  mac : Bytes,
) -> Bool {
  kid == self.kid && @lib.ed25519_verify(self.public, payload, mac)
}

///|
pub extend Ed25519Signer with @moongard.Signer::{key_id, sign}

///|
pub extend Ed25519Signer with @moongard.Verifier::{verify}

///|
/// Ed25519 纯验签器(只持公钥;对应 verify-only 服务方)。
pub struct Ed25519Verifier {
  public : Bytes
  kid : String
}

///|
pub fn Ed25519Verifier::new(public : Bytes) -> Ed25519Verifier {
  { public, kid: "ed25519", }
}

///|
pub fn Ed25519Verifier::with_kid(
  public : Bytes,
  kid : String,
) -> Ed25519Verifier {
  { public, kid, }
}

///|
pub impl @moongard.Verifier for Ed25519Verifier with fn verify(
  self,
  kid : String,
  payload : Bytes,
  mac : Bytes,
) -> Bool {
  kid == self.kid && @lib.ed25519_verify(self.public, payload, mac)
}

///|
pub extend Ed25519Verifier with @moongard.Verifier::{verify}
