// derive_extends.mbt — derive(Eq, Debug) 的显式晋升([0079] 标准动作:
// 只晋升需要的;不补则隐式提升被弃用告警)

///|
pub extend TokenType with Eq::{not_equal, equal}

///|
pub extend TokenType with @moonbitlang/core/debug.Debug::{to_repr}

///|
pub extend Claims with Eq::{not_equal, equal}

///|
pub extend Claims with @moonbitlang/core/debug.Debug::{to_repr}

///|
pub extend GuardConfig with Eq::{not_equal, equal}

///|
pub extend GuardConfig with @moonbitlang/core/debug.Debug::{to_repr}

///|
pub extend ConfigError with Eq::{not_equal, equal}

///|
pub extend ConfigError with @moonbitlang/core/debug.Debug::{to_repr}

///|
pub extend Issued with Eq::{not_equal, equal}

///|
pub extend Issued with @moonbitlang/core/debug.Debug::{to_repr}

///|
pub extend VerifyErr with Eq::{not_equal, equal}

///|
pub extend VerifyErr with @moonbitlang/core/debug.Debug::{to_repr}

///|
pub extend RefreshRecord with Eq::{not_equal, equal}

///|
pub extend RefreshRecord with @moonbitlang/core/debug.Debug::{to_repr}

///|
pub extend RotateOutcome with Eq::{not_equal, equal}

///|
pub extend RotateOutcome with @moonbitlang/core/debug.Debug::{to_repr}

///|
pub extend RefreshErr with Eq::{not_equal, equal}

///|
pub extend RefreshErr with @moonbitlang/core/debug.Debug::{to_repr}

///|
pub extend Refreshed with Eq::{not_equal, equal}

///|
pub extend Refreshed with @moonbitlang/core/debug.Debug::{to_repr}

///|
pub extend GuardErr with Eq::{not_equal, equal}

///|
pub extend GuardErr with @moonbitlang/core/debug.Debug::{to_repr}

///|
pub extend GuardDualErr with Eq::{not_equal, equal}

///|
pub extend GuardDualErr with @moonbitlang/core/debug.Debug::{to_repr}

///|
pub extend AuditEvent with Eq::{not_equal, equal}

///|
pub extend AuditEvent with @moonbitlang/core/debug.Debug::{to_repr}

///|
pub extend StoreError with Eq::{not_equal, equal}

///|
pub extend StoreError with @moonbitlang/core/debug.Debug::{to_repr}

///|
pub extend SessionIssued with Eq::{not_equal, equal}

///|
pub extend SessionIssued with @moonbitlang/core/debug.Debug::{to_repr}

///|
pub extend HookError with Eq::{not_equal, equal}

///|
pub extend HookError with @moonbitlang/core/debug.Debug::{to_repr}

///|
pub extend IssueErr with Eq::{not_equal, equal}

///|
pub extend IssueErr with @moonbitlang/core/debug.Debug::{to_repr}

///|
pub extend SessionInputErr with Eq::{not_equal, equal}

///|
pub extend SessionInputErr with @moonbitlang/core/debug.Debug::{to_repr}

///|
pub extend IssueSessionErr with Eq::{not_equal, equal}

///|
pub extend IssueSessionErr with @moonbitlang/core/debug.Debug::{to_repr}

///|
pub extend RevokeSessionErr with Eq::{not_equal, equal}

///|
pub extend RevokeSessionErr with @moonbitlang/core/debug.Debug::{to_repr}
