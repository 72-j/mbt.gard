# 安全策略

## 支持版本

| 版本 | 支持状态 |
|---|---|
| 0.3.x | 接受安全报告与修复 |
| < 0.3 | 不再支持，请升级到 0.3.x |

MoonGard 仍处于 0.x 实验期，未经独立安全审计；生产部署请自行评审，并配合
信道层（TLS / moonkcp secchan 等）保护传输。

## 私下报告漏洞

**请不要在公开 issue / PR / 讨论中披露漏洞细节或 PoC。**

请通过本仓 GitHub Security Advisories 私下报告：

- 新报告入口：[Report a vulnerability](https://github.com/72-j/mbt.gard/security/advisories/new)
- 也可在仓库 **Security** 标签页选择 **Report a vulnerability**。

报告中请尽量包含：受影响版本或 commit、影响与攻击路径、最小复现（若可）、
建议修复（可选）。我们会在确认后经 advisory 协调修复与披露；请给合理修复
窗口，勿先公开利用细节。

## 威胁模型

### 框架承诺防护（范围内）

- **令牌篡改与伪造**：线形解码后先验 mac，再解析 claims；默认 `v1` 信封、
  `kid` 选钥，mac 校验前的不可信字节不进入 claims 解析。
- **时间与声明校验**：过期、未生效、`iss`/`aud` 不配、access/refresh 型
  错配、`exp <= iat`、空 `sub`/`jti`(按 `Malformed`)等异常一律按固定验证链
  拒绝；mac 前错误不携带载荷，拒绝无认证 oracle。签发/换发期限 checked 加法
  拒绝溢出；verify 的 drift 比较、清理与撤族期限饱和加法，溢出不回绕/不早删。
- **配置校验**：`GuardConfig::make` 构造期校验 issuer/audience 非空、TTL > 0、
  allowed_drift_ms >= 0，非法配置返回 `ConfigError`，不保留运行期归一化兜底。
- **refresh 重放**：`RefreshStore::rotate` 原子检测已用票并撤 refresh 整族；
  `next_jti` 冲突零消费。高层 `refresh_session` 在检测到 `Replayed(family)`
  时强制调用 `revoke_session` 撤销 access 族。
- **吊销与存储故障**：`RevocationStore` 按 `jti` 与 `sid` 会话族拒绝；存储
  返回 `StoreError` 时认证/刷新 fail-closed，不静默放行。`put` 对已存在
  `jti` 返回 `Conflict` 而非覆盖。
- **钩子与扩展点失败**：`resolve`/`dispatch`/`audit` 钩子及 `DoorHandler`
  回调为 `noraise`，预期失败经 `Result[_, HookError]` 显式返回；
  `AuthProtocol::extract` 与 `RefreshStore`/`RevocationStore` 的 async 方法
  同样为 `noraise`，预期失败分别经 `Result` 返回 `VerifyErr`/`StoreError`；
  公开 async API 亦为 `noraise`，均 fail-closed。错误分支审计同时失败时返回
  `GuardErr::AuditFailed(GuardDualErr{primary, audit})`，不以 `Audit` 覆盖
  排障主因。panic/abort 属进程级失败，不作为可恢复的 `HookError`；进程应
  告警并重启。
- **输入边界**：线形 token 设 16KiB 上限，在 base64 解码与 JSON 解析前拒绝；
  claims JSON 拒绝重复键、非整数/溢出数字与非法代理项。
- **标识与输入校验**：verify 统一按 `Malformed` 拒绝空 `sub`/`jti`（旧票与
  自定义协议同门）；`issue`/`issue_with_sid` 校验空标识并返回 `IssueErr`；
  会话入口用独立 `SessionInputErr` 与拆分后的 `IssueSessionErr`/`RevokeSessionErr`
  拒绝空 `sub`/`jti`/`family_id` 与 `access_jti == refresh_jti`（不伪装
  `StoreError`）；`revoke_session` 完成全部三项吊销后聚合返回
  `RevokeSessionErr::Failed`，便于幂等重试；`revoke_session_family` 只撤
  refresh 族与对应 access 族墓碑，不伪造 access jti。

### 不在范围 / 消费方职责（信任边界）

- **传输与信道**：token 的机密性与信道认证（TLS、Noise、PSK-CR 等）不在
  本框架；token 应经既有安全信道承载。
- **claims 机密性**：claims 载荷仅 base64url 明文编码（只保完整性、不加密），
  不要把敏感数据放进 claims。
- **可信计算基实现**：`Signer`、`Verifier`、`AuthProtocol`、
  `RefreshStore`、`RevocationStore` 的实现由消费方提供；有缺陷或恶意的实现
  可以自行放行或破坏原子性。框架承诺限定为默认协议不能跳过核心验证链。
- **时间与熵**：`now`、`jti`、`family_id`、`next_jti` 均由消费方注入；真钟
  与 CSPRNG 是消费方责任。
- **未接入的能力与边界**：核心不提供加密/解密 trait 或占位类型，也未把加密
  接入认证与 refresh 主链；记录加密/rekey 归持久化适配器（待真实适配器需求
  再定型 `key_id`/`version` 封装）；慢哈希（PBKDF2/Argon2）按设计不进 token
  校验路。
- **密钥环边界**：`KeyRingVerifier` 是不可变快照；动态换钥由适配器原子替换
  引用，核心不引入可变密钥环或锁。
- **拒绝服务与并发策略**：限流/资源耗尽不在范围；refresh 严格一次性消费，
  并发刷新或原样重试会触发整族撤销，幂等重试需业务层按 `(old_jti, next_jti)`
  去重。
- **内存存储**：`MemRefreshStore` / `MemRevocationStore` 是单进程参考实现
  （非持久化、非跨线程生产存储，内部字段私有，核心不引入锁）；多实例部署
  必须以事务、Lua 或等价 CAS 让 `rotate` 与 `revoke_family` 落在同一线性化
  状态机上。

## 密钥/凭据泄露处置

原则：**先轮换密钥与吊销会话，再调查与清理；Git 历史清理不是补救前置条件。**

1. **立即轮换签名密钥**：经 `KeyRingVerifier` 引入新 `kid`，签发切到新钥；
   宽限期结束后从校验环移除旧钥（`Signer`/`Verifier` 与 `kid` 隔离）。
2. **轮换相关凭据**：存储凭据、HMAC/Ed25519 私钥、PSK 等按影响面轮换；
   评估已泄露 token 的暴露范围。
3. **吊销会话**：对受影响会话调用 `revoke_session`（撤 refresh 族 + 按族
   吊销 access + 指定 jti），或按 `family_id` 调用 `revoke_session_family`
   （只撤 refresh 族与对应 access 族）；必要时扩大吊销范围。
4. **审计与复盘**：检查审计日志与存储访问轨迹，评估是否存在二次泄露。
5. **Git 历史清理只属卫生手段**：改写历史/强推不能收回已被克隆、fork、缓存
   或 CI 日志留存的旧密钥；必须以上述轮换为先决条件，再按需清理历史。
