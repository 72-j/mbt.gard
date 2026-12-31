// test_helpers_test.mbt — memstore 测试公用签发助手。

///|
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
