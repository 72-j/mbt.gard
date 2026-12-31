// signer_test.mbt — G3 罐:真加密面(RFC 4231 KAT / issue-verify 回环+
// 篡改拒 / AES-GCM 回环+负向 / Ed25519 与 KeyRing 轮换)。

///|
let g3_key : Bytes = Bytes::make(32, b'\x2b')

///|
fn g3_config() -> @moongard.GuardConfig {
  match
    @moongard.GuardConfig::make(
      issuer="iss1",
      audience="aud1",
      access_ttl_ms=60000L,
      refresh_ttl_ms=600000L,
    ) {
    Ok(config) => config
    Err(_) => abort("g3_config 应合法")
  }
}

///|
test "G3 HMAC-SHA256 RFC 4231 KAT 过 Signer/Verifier trait" {
  let signer = @mooncry.HmacSha256Signer::new(Bytes::make(20, b'\x0b'))
  let mac = signer.sign(@utf8.encode("Hi There"))
  assert_eq(
    @lib.bytes_to_hex(mac),
    "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
  )
  assert_true(signer.verify("hmac-sha256", @utf8.encode("Hi There"), mac))
  assert_false(signer.verify("hmac-sha256", @utf8.encode("Hi There2"), mac))
  assert_false(signer.verify("other-kid", @utf8.encode("Hi There"), mac))
}

///|
test "G3 真签发回环:issue→verify_for,篡改/错 kid 即 BadMac" {
  let config = g3_config()
  let signer = @mooncry.HmacSha256Signer::new(g3_key)
  let issued = must_issue(
    config,
    signer,
    1000000L,
    "alice",
    @moongard.TokenType::Access,
    "jti-real-1",
  )
  let verifier : &@moongard.Verifier = @mooncry.HmacSha256Signer::new(g3_key)
  match
    @moongard.verify_for(
      config,
      verifier,
      1000000L,
      issued.token,
      @moongard.TokenType::Access,
    ) {
    Ok(c) => assert_eq(c.sub(), "alice")
    Err(_) => abort("真签回环应绿")
  }
  let n = issued.token.length()
  let kid_head = if issued.token[3:4] == "a" { "b" } else { "a" }
  let tampered = issued.token[0:3].to_owned() +
    kid_head +
    issued.token[4:n].to_owned()
  assert_true(
    @moongard.verify(config, verifier, 1000000L, tampered)
    is Err(@moongard.VerifyErr::BadMac),
  )
  let wrong_kid : &@moongard.Verifier = @mooncry.HmacSha256Signer::with_kid(
    g3_key, "hmac-sha256-old",
  )
  assert_true(
    @moongard.verify_for(
      config,
      wrong_kid,
      1000000L,
      issued.token,
      @moongard.TokenType::Access,
    )
    is Err(@moongard.VerifyErr::BadMac),
  )
}

///|
test "G3 HMAC-SHA256 RFC 4231 其余向量过 Signer/Verifier trait" {
  let hex_of = fn(key : Bytes, data : Bytes) -> String raise {
    let signer = @mooncry.HmacSha256Signer::new(key)
    let mac = signer.sign(data)
    assert_true(signer.verify("hmac-sha256", data, mac))
    @lib.bytes_to_hex(mac)
  }
  // Case 2
  assert_eq(
    hex_of(@utf8.encode("Jefe"), @utf8.encode("what do ya want for nothing?")),
    "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
  )
  // Case 3
  assert_eq(
    hex_of(Bytes::make(20, b'\xaa'), Bytes::make(50, b'\xdd')),
    "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe",
  )
  // Case 4
  assert_eq(
    hex_of(
      Bytes::makei(25, fn(i) { (i + 1).to_byte() }),
      Bytes::make(50, b'\xcd'),
    ),
    "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b",
  )
  // Case 6
  assert_eq(
    hex_of(
      Bytes::make(131, b'\xaa'),
      @utf8.encode("Test Using Larger Than Block-Size Key - Hash Key First"),
    ),
    "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54",
  )
  // Case 7
  assert_eq(
    hex_of(
      Bytes::make(131, b'\xaa'),
      @utf8.encode(
        "This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm.",
      ),
    ),
    "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2",
  )
}

///|
test "G3 AES-GCM 过 Cipher trait:回环/撕尾拒/篡改拒" {
  let cipher : &@moongard.Cipher = @mooncry.AesGcmCipher::new(g3_key)
  let nonce = Bytes::make(12, b'\x07')
  let aad = @utf8.encode("door:admin")
  let envelope = cipher.seal(@utf8.encode("open sesame"), nonce, aad)
  match cipher.open(envelope, nonce, aad) {
    Some(pt) =>
      assert_eq(
        @lib.bytes_to_hex(pt),
        @lib.bytes_to_hex(@utf8.encode("open sesame")),
      )
    None => abort("GCM 回环应绿")
  }
  // 撕尾(tag 不足 16B)→ None
  assert_true(
    cipher.open(envelope[0:envelope.length() - 1].to_owned(), nonce, aad)
    is None,
  )
  // 篡改 ct 首字节 → None(认证失败统一 None,无 oracle)
  let broken = Bytes::makei(envelope.length(), fn(i) {
    if i == 0 {
      let flipped = envelope[i].to_int() ^ 1
      flipped.to_byte()
    } else {
      envelope[i]
    }
  })
  assert_true(cipher.open(broken, nonce, aad) is None)
  // 篡改 tag 末字节 → None(认证失败统一 None,无 oracle)
  let n = envelope.length()
  let broken_tag = Bytes::makei(n, fn(i) {
    if i == n - 1 {
      let flipped = envelope[i].to_int() ^ 1
      flipped.to_byte()
    } else {
      envelope[i]
    }
  })
  assert_true(cipher.open(broken_tag, nonce, aad) is None)
}

///|
test "G3 AES-GCM 负向:错 key/错 nonce/错 AAD 均拒" {
  let cipher : &@moongard.Cipher = @mooncry.AesGcmCipher::new(g3_key)
  let nonce = Bytes::make(12, b'\x07')
  let aad = @utf8.encode("door:admin")
  let envelope = cipher.seal(@utf8.encode("secret"), nonce, aad)
  let wrong_key : &@moongard.Cipher = @mooncry.AesGcmCipher::new(
    Bytes::make(32, b'\x2c'),
  )
  assert_true(wrong_key.open(envelope, nonce, aad) is None)
  assert_true(cipher.open(envelope, Bytes::make(12, b'\x08'), aad) is None)
  assert_true(cipher.open(envelope, nonce, @utf8.encode("door:other")) is None)
  // 短密文(不足 tag 16B)在拆包前直接拒
  assert_true(cipher.open(b"", nonce, aad) is None)
  assert_true(cipher.open(Bytes::make(15, b'\x00'), nonce, aad) is None)
  assert_true(cipher.open(Bytes::make(16, b'\x00'), nonce, aad) is None)
  // 空明文往返
  let empty_env = cipher.seal(b"", nonce, aad)
  match cipher.open(empty_env, nonce, aad) {
    Some(pt) => assert_eq(pt.length(), 0)
    None => abort("空明文往返应成功")
  }
}

///|
test "G3 Ed25519 adapter:签名/纯验签/错钥与错 kid 拒" {
  let config = g3_config()
  let seed = Bytes::make(32, b'\x54')
  let signer = @mooncry.Ed25519Signer::new(seed)
  let verifier : &@moongard.Verifier = @mooncry.Ed25519Verifier::new(
    signer.public_key(),
  )
  let issued = must_issue(
    config,
    signer,
    1000L,
    "alice",
    @moongard.TokenType::Access,
    "jti-ed-1",
  )
  assert_true(
    @moongard.verify_for(
      config,
      verifier,
      1000L,
      issued.token,
      @moongard.TokenType::Access,
    )
    is Ok(_),
  )
  // 直接验签面:合法签名过,篡改签名首字节拒(无 oracle)
  let payload = @utf8.encode("ed25519-payload")
  let mac = signer.sign(payload)
  assert_true(verifier.verify("ed25519", payload, mac))
  let bad_mac = Bytes::makei(mac.length(), fn(i) {
    if i == 0 {
      let flipped = mac[i].to_int() ^ 1
      flipped.to_byte()
    } else {
      mac[i]
    }
  })
  assert_false(verifier.verify("ed25519", payload, bad_mac))
  let wrong_kid : &@moongard.Verifier = @mooncry.Ed25519Verifier::with_kid(
    signer.public_key(),
    "ed25519-old",
  )
  assert_true(
    @moongard.verify_for(
      config,
      wrong_kid,
      1000L,
      issued.token,
      @moongard.TokenType::Access,
    )
    is Err(@moongard.VerifyErr::BadMac),
  )
  let other = @mooncry.Ed25519Signer::new(Bytes::make(32, b'\x55'))
  let other_verifier : &@moongard.Verifier = @mooncry.Ed25519Verifier::new(
    other.public_key(),
  )
  assert_true(
    @moongard.verify_for(
      config,
      other_verifier,
      1000L,
      issued.token,
      @moongard.TokenType::Access,
    )
    is Err(@moongard.VerifyErr::BadMac),
  )
  // 自定义 kid 轮换形:签名/验签双方 kid 一致才过
  let kid_signer = @mooncry.Ed25519Signer::with_kid(seed, "ed25519-kid")
  let kid_verifier : &@moongard.Verifier = @mooncry.Ed25519Verifier::with_kid(
    kid_signer.public_key(),
    "ed25519-kid",
  )
  let kid_token = must_issue(
    config,
    kid_signer,
    1000L,
    "alice",
    @moongard.TokenType::Access,
    "jti-ed-kid",
  )
  assert_true(
    @moongard.verify_for(
      config,
      kid_verifier,
      1000L,
      kid_token.token,
      @moongard.TokenType::Access,
    )
    is Ok(_),
  )
}

///|
test "G3 KeyRingVerifier:新旧钥宽限与未知 kid 拒" {
  let config = g3_config()
  let old_signer = @mooncry.HmacSha256Signer::with_kid(g3_key, "k-old")
  let new_signer = @mooncry.HmacSha256Signer::with_kid(g3_key, "k-new")
  let keys : Array[(String, &@moongard.Verifier)] = [
    ("k-old", @mooncry.HmacSha256Signer::with_kid(g3_key, "k-old")),
    ("k-new", @mooncry.HmacSha256Signer::with_kid(g3_key, "k-new")),
  ]
  let ring = @moongard.KeyRingVerifier::new(keys)
  let old_token = must_issue(
    config,
    old_signer,
    1000L,
    "alice",
    @moongard.TokenType::Access,
    "jti-old",
  )
  let new_token = must_issue(
    config,
    new_signer,
    1000L,
    "alice",
    @moongard.TokenType::Access,
    "jti-new",
  )
  assert_true(
    @moongard.verify_for(
      config,
      ring,
      1000L,
      old_token.token,
      @moongard.TokenType::Access,
    )
    is Ok(_),
  )
  assert_true(
    @moongard.verify_for(
      config,
      ring,
      1000L,
      new_token.token,
      @moongard.TokenType::Access,
    )
    is Ok(_),
  )
  let unknown = @mooncry.HmacSha256Signer::with_kid(g3_key, "k-unknown")
  let unknown_token = must_issue(
    config,
    unknown,
    1000L,
    "alice",
    @moongard.TokenType::Access,
    "jti-unknown",
  )
  assert_true(
    @moongard.verify_for(
      config,
      ring,
      1000L,
      unknown_token.token,
      @moongard.TokenType::Access,
    )
    is Err(@moongard.VerifyErr::BadMac),
  )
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

///|
test "G3 KeyRingVerifier:同 kid 重复时先匹配者生效(不回退后项)" {
  let config = g3_config()
  let key_old = Bytes::make(32, b'\x61')
  let key_new = Bytes::make(32, b'\x62')
  let signer_old = @mooncry.HmacSha256Signer::with_kid(key_old, "k-dup")
  let signer_new = @mooncry.HmacSha256Signer::with_kid(key_new, "k-dup")
  let keys : Array[(String, &@moongard.Verifier)] = [
    ("k-dup", @mooncry.HmacSha256Signer::with_kid(key_old, "k-dup")),
    ("k-dup", @mooncry.HmacSha256Signer::with_kid(key_new, "k-dup")),
  ]
  let ring = @moongard.KeyRingVerifier::new(keys)
  let new_token = must_issue(
    config,
    signer_new,
    1000L,
    "alice",
    @moongard.TokenType::Access,
    "jti-dup-new",
  )
  assert_true(
    @moongard.verify_for(
      config,
      ring,
      1000L,
      new_token.token,
      @moongard.TokenType::Access,
    )
    is Err(@moongard.VerifyErr::BadMac),
  )
  let old_token = must_issue(
    config,
    signer_old,
    1000L,
    "alice",
    @moongard.TokenType::Access,
    "jti-dup-old",
  )
  assert_true(
    @moongard.verify_for(
      config,
      ring,
      1000L,
      old_token.token,
      @moongard.TokenType::Access,
    )
    is Ok(_),
  )
}
