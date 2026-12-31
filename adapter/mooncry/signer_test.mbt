// signer_test.mbt — G3 罐:真加密面(RFC 4231 KAT 过 trait / issue-verify
// 回环+篡改拒 / AES-GCM 回环+撕尾+篡改拒)。黑盒:@moongard/@mooncry 双前缀。

///|
let g3_key : Bytes = Bytes::make(32, b'\x2b')

///|
test "G3 HMAC-SHA256 RFC 4231 KAT 过 Signer trait" {
  let signer : &@moongard.Signer = @mooncry.HmacSha256Signer::new(
    Bytes::make(20, b'\x0b'),
  )
  let mac = signer.sign(@utf8.encode("Hi There"))
  assert_eq(
    @lib.bytes_to_hex(mac),
    "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
  )
  assert_true(signer.verify(@utf8.encode("Hi There"), mac))
  assert_false(signer.verify(@utf8.encode("Hi There2"), mac))
}

///|
test "G3 真签发回环:issue→verify,篡改即 BadMac" {
  let config = @moongard.GuardConfig::make(
    issuer="iss1",
    audience="aud1",
    access_ttl_ms=60000L,
    refresh_ttl_ms=600000L,
  )
  let signer : &@moongard.Signer = @mooncry.HmacSha256Signer::new(g3_key)
  let issued = @moongard.issue(
    config,
    signer,
    1000000L,
    "alice",
    @moongard.TokenType::Access,
    "jti-real-1",
  )
  match
    @moongard.verify_for(
      config,
      signer,
      1000000L,
      issued.token,
      @moongard.TokenType::Access,
    ) {
    Ok(c) => assert_eq(c.sub, "alice")
    Err(_) => abort("真签回环应绿")
  }
  // 载荷翻一字(mac 必破;真哈希下必然)
  // 首码元翻转:JSON "{" 的 b64 首字符必为 'e',翻 'f' 保解码必破 mac
  let n = issued.token.length()
  let tampered = "f" + issued.token[1:n].to_owned()
  assert_true(
    @moongard.verify(config, signer, 1000000L, tampered)
    is Err(@moongard.VerifyErr::BadMac),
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
}

///|
test "G3 HMAC-SHA256 RFC 4231 其余向量过 Signer trait" {
  let hex_of = fn(key : Bytes, data : Bytes) -> String raise {
    let signer : &@moongard.Signer = @mooncry.HmacSha256Signer::new(key)
    let mac = signer.sign(data)
    assert_true(signer.verify(data, mac))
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
  // 空明文往返
  let empty_env = cipher.seal(b"", nonce, aad)
  match cipher.open(empty_env, nonce, aad) {
    Some(pt) => assert_eq(pt.length(), 0)
    None => abort("空明文往返应成功")
  }
}
