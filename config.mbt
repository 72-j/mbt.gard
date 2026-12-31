// config.mbt — 框架配置:构造期校验注入,无全局无环境变量(D-G5)

///|
/// 配置校验错误:issuer/audience 非空、TTL 为正、allowed_drift_ms >= 0。
#derive(Eq, Debug)
pub(all) enum ConfigError {
  EmptyIssuer
  EmptyAudience
  NonPositiveAccessTtl
  NonPositiveRefreshTtl
  NegativeAllowedDrift
}

///|
/// 框架配置。allowed_drift 界内算有效(时钟漂移容忍);TTL 单位毫秒。
/// 只能经 `GuardConfig::make` 校验构造;非法 issuer/audience/TTL/drift
/// 在构造期显式拒绝,核心不再做运行期归一化兜底。
#derive(Eq, Debug)
pub(all) struct GuardConfig {
  issuer : String
  audience : String
  allowed_drift_ms : Int64
  access_ttl_ms : Int64
  refresh_ttl_ms : Int64
}

///|
/// 唯一构造点:校验 issuer/audience 非空、TTL > 0、allowed_drift_ms >= 0;
/// allowed_drift_ms 可省,缺省 5000ms(D-AUTH8/D-G5)。
pub fn GuardConfig::make(
  issuer~ : String,
  audience~ : String,
  access_ttl_ms~ : Int64,
  refresh_ttl_ms~ : Int64,
  allowed_drift_ms? : Int64,
) -> Result[GuardConfig, ConfigError] {
  let drift = match allowed_drift_ms {
    Some(value) => value
    None => 5000L
  }
  if issuer.is_empty() {
    return Err(ConfigError::EmptyIssuer)
  }
  if audience.is_empty() {
    return Err(ConfigError::EmptyAudience)
  }
  if access_ttl_ms <= 0L {
    return Err(ConfigError::NonPositiveAccessTtl)
  }
  if refresh_ttl_ms <= 0L {
    return Err(ConfigError::NonPositiveRefreshTtl)
  }
  if drift < 0L {
    return Err(ConfigError::NegativeAllowedDrift)
  }
  Ok({
    issuer,
    audience,
    allowed_drift_ms: drift,
    access_ttl_ms,
    refresh_ttl_ms,
  })
}
