# Changelog

本文件记录 MoonGard 的显著变更。格式参照 Keep a Changelog;
版本遵循语义化版本(0.x 为实验期,API 仍可能随反馈调整)。

## 0.3.2（2026-12-31）

### Fixed

- **换发后继 sub 一致性复核**：`refresh` 在 `rotate` 返回后除复核后继非空外，
  增验 `successor.sub` 与已验签 claims 的 `sub` 一致——存储违约/账面漂移返回
  他主体 sub 时按 `RefreshErr::Issue(EmptySub)` 拒绝（fail-closed，旧票已消费），
  不给主体 A 签主体 B 的票。`family_id` 不设与旧票 `sid` 的一致性门：低层
  `issue()` 无 sid 票配带族账本是受支持路径，后继以记录族号为准（正控钉）。
- **`RotateOutcome` 跨包 Eq/Debug 晋升**：`derive_extends` 补该型晋升——此前
  `#derive(Eq, Debug)` 未晋升，消费方跨包 `==` 对拍与 `to_repr` 不可用
  （第三方存储适配器的一致性测试受累）。API 纯增（`equal`/`not_equal`/
  `to_repr` 三方法）。
- README 测试数同步 125 → 128。

## 0.3.1（2026-12-31）

### Added

- **conformance 问题列表 API**：新增 `refresh_store_v1_problems` /
  `revocation_store_v1_problems`，一次收集全部违约项（`Array[String]`）而不
  abort；`check_refresh_store_v1` / `check_revocation_store_v1` 复用同一检查
  并输出全部问题。
- **0.2 → 0.3 升级清单**：`guides/README.md` 汇总存储 trait、签名面、协议位、
  错误面、会话/线形与配置迁移要点，并链至 `CHANGELOG`。
- **幂等刷新示例**：`snippets` 新增 `snippet_idempotent_refresh`（按
  `(old_jti, next_jti)` 缓存成功结果）；`guides/03` 补充业务层回放说明。

### Fixed

- **换发后 access 族号绑定文档**：`guides/03` 与 README 明确新 access 必须用
  `issue_with_sid(..., r.family_id)` 重绑；补充低层 `refresh` 票不入账说明与
  `RotateOutcome::Rotated` 后继非空契约，避免按族吊销漏网。
- **存储协议 v1 一致性检查补强**：补充未知键 `get`、`Missing`/`Replayed` 不写
  后继、`revoke_family` 幂等与不波及其他族、吊销表 jti/族键空间隔离断言。
- **文档/CI 收口**：README 测试数与实际对齐（125 项）；文档门相对链接扫描纳入
  `CHANGELOG.md`；新增 `ci/test-count-check.sh` 对账 README 测试数与
  `moon test` 实际总数，并挂入既有文档门步骤。

## 0.3.0（2026-12-31）

### Added

- **SECURITY.md**：威胁模型（范围内外的信任边界）、支持版本、经 GitHub
  Security Advisories 私下报告漏洞，以及密钥/凭据泄露处置——先轮换密钥并
  吊销会话，Git 历史清理不是补救前置条件。
- **存储协议 v1 新增面**：新增 `StoreError::Backend`/`Conflict`、
  `RevocationStore::family_revoked`、`MemRefreshStore::sweep_after`、
  `MemRevocationStore::sweep`；新增 `conformance` 包与
  `check_refresh_store_v1` / `check_revocation_store_v1`，以同一套契约检查
  仓库内实现和第三方适配器。
- **密钥轮换与 Ed25519 出厂实现**：新增 `KeyRingVerifier` 支持新旧钥并行
  宽限期；`adapter/mooncry` 新增可导出公钥的 `Ed25519Signer`、
  `Ed25519Verifier`，HMAC 支持 `with_kid`。
- **会话与重放联动 API**：新增 `issue_with_sid`、`issue_session`、
  `refresh_session`、`revoke_session` 与 `revoke_session_family`；
  `refresh_session` 在重放分支强制撤销 refresh/access 族，
  `revoke_session_family` 仅按 family 撤销两族而不要求伪造 access jti。
- **结构化错误面**：新增 `ConfigError`、`SessionInputErr`、`IssueErr`、
  `IssueSessionErr`、`RevokeSessionErr`、`GuardDualErr`，以及
  `RefreshErr::Issue`/`Input`/`RevokeFailed`；调用方输入、时间溢出、存储失败
  与部分吊销失败分别建模，撤销 `revoke_session` 的全部事项先尝试再聚合，
  已成功部分保持生效并支持幂等重试。

### Changed

- **存储 trait 改 async + Result**：`RefreshStore`(put/get/rotate/revoke_family)
  与 `RevocationStore` 全部 async 且返回 `Result[_, StoreError]`；新增
  `StoreError::Backend(String)`；`RefreshErr`/`GuardErr` 增 `Store(StoreError)`
  并一律 fail-closed。`RevocationStore::revoke`/`revoke_family` 改为携带
  `expires_at` 墓碑期限；存储失败不再被解释为“不存在/未撤销”。
- **Signer/Verifier 拆分与线形 v1/kid**：`Signer` 仅 `key_id/sign`，
  `Verifier` 仅 `verify(kid, payload, mac)`；线形改为
  `v1.<kid>.<payload>.<mac>`；`issue` 接受 `Signer`、校验接受 `Verifier`，
  `refresh` 需同时传二者；
  `Guard`/`mount` 的 `signer~` 参数更名为 `verifier~`。
- **会话 sid 绑定与撤销语义**：`Claims` 增 `sid` 字段，Guard 吊销阶段同时
  查 jti 与 `sid` 族墓碑；`revoke_session` 返回聚合的
  `RevokeSessionErr::Failed(Array[StoreError])`，`refresh_session` 重放时
  不再仅撤 refresh 族。
- **签发入口 Result 化与入参校验**：`issue`/`issue_with_sid` 返回
  `Result[_, IssueErr]`；空 `sub`/`jti`/`sid`、期限溢出与重复 jti 均显式
  拒绝，`MemRefreshStore::put` 不再覆盖既有记录。所有会话入口拒绝空标识，
  `issue_session` 另拒绝 `access_jti == refresh_jti`；`verify` 在 claims
  解析后统一按 `Malformed` 拒绝空 `sub`/`jti`。
- **移除 Cipher trait 与 AES-GCM 占位**：删除未使用的核心 `Cipher` trait 与
  `adapter/mooncry` 的 AES-GCM 占位实现，核心与适配器不再以占位承诺加密能力；
  记录加密/rekey 归持久化适配器。
- **AuthProtocol 覆盖 refresh**：`extract_access(raw)` 改为
  `extract(raw, typ)`；`refresh(..., protocol?)` 支持自定义信封承载 refresh。
- **Guard/FlexDoor 不透明与 hooks fail-closed**：两结构字段改私有；hooks
  与 `DoorHandler` 回调改为 `noraise`，预期失败经 `Result[_, HookError]`
  显式返回；panic/abort 属进程级失败，不转为 `HookError`；
  `GuardErr` 增 `Resolve/Dispatch/Audit(HookError)` 与 `Store(StoreError)`；
  任一钩子或审计失败即拒绝并短路。
- **Guard 双失败结构化**：`GuardErr::AuditFailed(GuardDualErr)` 在错误分支
  审计同时失败时不再以
  `Audit` 覆盖 Verify/Revoked/Store/Resolve/Dispatch 主因（成功路径审计失败
  仍为 `GuardErr::Audit`）。
- **时间算术溢出收口**：`issue`/`refresh` 签发期限改用 checked 加法，
  不可表示返回 `IssueErr::TimeOverflow`；verify 的 drift 比较、
  `sweep_after` 清理阈值与 `access_family_deadline` 改用饱和加法，溢出不
  回绕/不提前删除。
- **verify 空标识拒绝**：verify 在 claims 解析后统一按 `Malformed` 拒绝空
  `sub`/`jti`，旧票与自定义协议同走此门。
- **GuardConfig 校验构造**：`GuardConfig::make` 返回
  `Result[GuardConfig, ConfigError]`，集中校验 issuer/audience 非空、TTL 为正、
  `allowed_drift_ms >= 0`；移除运行期归一化兜底。
- **公开面收敛**：`Claims`/`AuditEvent`/`GuardConfig` 改只读不透明并配稳定
  访问器（字段私有，字符串访问器稳定返回 `String`）；`MemRefreshStore.table`、
  `MemRevocationStore.tomb/` `families` 私有；存储协议对象 `RefreshRecord`
  等保留公开并作为**存储协议 v1** 契约维护。
- **存储协议 v1 契约定名**：`RefreshStore`/`RevocationStore` 的字段不变式见
  `spec.md`；不向 `RefreshRecord`/`RotateOutcome` 塞 `protocol_version`，
  适配器自有线格式单独带 `schema_version`。
- **0.x 边界定稿（G）**：`Mem*Store` 定位为单进程参考实现（非跨线程生产
  存储，内部字段私有，核心不引入锁）；记录加密与 rekey 归持久化适配器
  （核心不提供加密 trait 或占位类型，待真实适配器需求再定型 `key_id`/`version`
  封装）；`KeyRingVerifier` 保持不可变快照，动态换钥由适配器原子替换引用，
  核心不引入可变密钥环或半套加密协议。
- **元数据仓库地址统一**：`moon.mod` 的 `repository` 从 gitlink 改为
  GitHub `https://github.com/72-j/mbt.gard`，与 `SECURITY.md` 的 GitHub
  Security Advisories 报告入口及远端一致。
- **async 扩展点与公开 API 统一 noraise**：`AuthProtocol::extract`、
  `RefreshStore`/`RevocationStore` 全部方法，以及 `issue_session`、`refresh`、
  `refresh_session`、`revoke_session`、`Guard::run` 标为 `noraise`；预期失败
  只经 `Result` 通道返回，panic/abort 属进程级失败，不再作为可恢复错误。
- **quicktest 改 async 属性测试**：删除同步镜像 `rotate_local` 与 qcs 状态机
  生成件,改为直调真实 `@moongard.refresh` 与 async memstore 的守恒律属性
  测试(固定六幕 + 随机 60 例 + 四命令覆盖门);`moon.mod` 移除 quickcheck 依赖。
- **编码/解码热路径去分配**：`jstr` 与 base64url 编码改用 `StringView` 直接
  写入 `StringBuilder`，`jstr` 合并连续普通码元为单次视图写入；去掉逐字符
  `to_owned` 临时分配；`split_dot` 与 `b64url_decode` 改用 `StringView`
  零拷贝；补 0..64 字节往返与确定性随机畸形 token 性质测试。

### Fixed

- **KeyRingVerifier 同 kid 重复语义**：同 kid 重复项按构造文档先匹配者
  生效，第一项验签失败即拒，不再回退尝试后续重复项；补回归测试。
- **rotate 返回载荷钉死**：`RotateOutcome::Rotated(record)` 明确为实际写入
  `next_jti` 的后继新记录（与操作结束后 `store.get(next_jti)` 逐字段相同），
  memstore 修正误返旧记录的问题，`refresh()` 直接消费后继记录，测试补逐字段
  断言与旧票 `used=true` 对照。
- **Guard 审计回填 claims**：verify 在 mac 校验通过后拒绝时（Expired /
  NotYetValid / WrongIssuer / WrongAudience / WrongType），审计事件回填
  错误携带的 `sub`/`jti`；mac 前错误仍保持空串。
- **JSON 字符串转义边界**：`jstr` 收窄代理对判定（低代理须在
  0xDC00–0xDFFF），孤立代理项替损为 U+FFFD；补引号/反斜杠/控制字符/
  非 BMP/孤立代理往返测试。
- **claims 整数严格解析**：`iat`/`exp` 按 JSON 数字字面量解析 Int64，拒绝
  小数、指数与溢出，避免经 Double 转换丢失精度。
- **claims 重复键与线形长度上限**：claims JSON 解析拒绝重复键；线形 token
  设 16KiB 上限，超长输入在 base64 解码与 JSON 解析前按 `Malformed` 拒。
- **时间窗异常兜底**：`iat`/`exp` 严格解析覆盖 Int64 边界与溢出/下溢；
  `exp <= iat` 的票一律按 `Expired` 拒；签发/换发期限 checked 拒绝溢出，
  verify 比较、sweep 清理与撤族期限饱和不回绕；非法 TTL/drift 由
  `GuardConfig::make` 在构造期拒绝。
- **文档/CI**：修正安装命令与 RefreshErr 嵌套模式示例；CI 静态门补四示例
  wasm 运行；adapter 测试补 RFC 4231 其余向量与 Ed25519/KeyRing 覆盖。

## 0.2.0（2026-12-29）

### Changed

- **refresh 存储契约原子化**：`RefreshStore` 删除公开 `mark_used`，新增
  单次 `rotate(old_jti, next_jti, issued_at, expires_at) -> RotateOutcome`；
  `refresh()` 只根据 `Rotated / Replayed / Revoked / Missing /
  NextCollision` 分支，不再由核心拼 `get → mark → put`。`RefreshErr` 增
  `NextCollision`。多实例存储必须以事务、Lua 或等价 CAS 兑现原子契约。
- **AuthProtocol 收口为信封解包器**：新增 `SignedPayload { payload, mac }`；
  `AuthProtocol::verify_access(...) -> Claims` 改为
  `extract_access(raw) -> SignedPayload`。`Guard::run` 在协议解包后无条件
  执行核心固定链 `Signer.verify → claims → iss/aud/时间窗/typ`，自定义协议
  不能再直接认领 Claims。`Signer` 与 Store 实现仍属于可信计算基。
- **安全边界文档回灌**：明确 refresh 重放只撤 refresh family、access 走
  独立吊销表；`Cipher`/AES-GCM 尚未接入认证与 refresh 主链；CMAC/Ed25519
  示例只自建 Signer 封装，密码学原语来自 mooncry。

## 0.1.3（2026-12-29）

### Added

- **quicktest 守恒律机**(性质测试面):会话族四口径守恒——链长守恒 /
  used 数守恒 / 死族全撤 / 伪造不动账;固定脚本 + 随机 60 例 + 单例
  200 步覆盖门。测试数 38 → 51。纯测试面,公开 API 零变化。

### Changed

- **工具链语法迁移**:derive 尾形 → `#derive` 头属性形(7 件)、.mbti
  头行再生(9 件)——工具链演进涟漪,接口面 0 行差。
- `moon.mod` `repository` 更名修正:mbt.grd → mbt.gard(0.1.2 发版
  时点的旧名残笔)。
- **文档修正**(孵化评审):README/guides 示例 `DoorHandler` 限定名归位
  `@handler`(trait 住 style/handler 包);README 测试数对齐现值;
  spec D-G4 段名对齐实现(verify→revocation→resolve→dispatch);
  README 安装钉补全 + 注册表页链接。
- **内务**(孵化评审三档):quicktest 响应标签拼写归位生成器正典
  `resp:Continue`(手维护面曾小写,与兄弟仓不一);文件名去包名复读——
  `memstore/memstore.mbt`→`ledger.mbt`、`style/handler/handler.mbt`→
  `door.mbt`(配对测试件随改);`quicktest/system.mbt` 生成标记补
  「手维护」后缀(types.mbt 同款诚实形)。

### CI

- 立户 GitHub Actions:static(check --deny-warn + .mbti 漂移门)+
  3 OS × wasm/native 测试矩阵;触发面收紧(push 限 branches)与
  工具链绊线语义收窄(仅链回退告警)。
- 补两步静态门:`moon fmt --check` 与文档门 `ci/docs-check.sh`
  (guides 四底线:恰一 H1 / 相对链接零死链 / kebab-case 命名 / 索引
  覆盖无孤岛;README 与 spec 同入链接扫描);workflow 头注去日期沿革帧。

## 0.1.2（2026-10-27）

### Changed

- **模块更名** `thy1016/moongrd` → `thy1016/moongard`（旧名弃用,不再发版）。
  **Breaking**:导入路径与 `@moongard` 限定名随名——消费方改 import 路径
  与限定前缀即可,其余 API 面不变;代码逻辑零变更。
  **沿革补记（2026-12-02）**:旧名墓碑发版收官——`thy1016/moongrd` 补发
  0.1.3（README 全文换更名启事 + 一枚 `deprecated_migrate_notice` 壳
  fn,deps 清零摘 async/mooncry 旧钉）;registry 页 latest 徽章即启事,
  `moon add thy1016/moongrd` 落启事本体引导迁移,生态零依赖
  （dependents:[]）零破坏。0.1.2 中间版（零包壳）registry 构建门判
  failed 留史无碍（add 默认取 latest）。**全版本弃用旗（0.1.0–0.1.3）
  经 `moon deprecate --reason` 落地（2026-12-02）**——解析面（含传递
  依赖）警告在册、`moon view --versions` 理由可读、`--undo` 可逆。
  本仓面不受累。

## 0.1.1（2026-10-26）

### Changed

- **audit 槽 Option 化**:`Guard.audit` 型由 `async (AuditEvent) ->
  Unit` 改 `(async (AuditEvent) -> Unit)?`——省略 audit 即 `None`
  吞流(D-G11 合法沉没改缺席表示),不再构造空 async 函数;
  `Guard::new` 签名不变,经构造点消费的面无感。

## 0.1.0（2026-10-26）

首个公开版本:Guardian 式认证管道框架,token 核 / 旋转 / 四段管线 /
真加密绑定全线走完。

### Added

- **token 核**:access/refresh 双 token 签发、校验、带门校验;定序 JSON
  + base64url 无垫线形;HMAC 签名;时间与熵全参数注入(核心零时钟零随机)。
- **旋转语义**:refresh 一次性作废;已用票再现 = 重放检测,自动撤全族。
- **memstore**:refresh 族谱 + 吊销表的内存实现(含过期清扫),测试与
  单机用;生产存储按 trait 自带。
- **四段管线**:verify → revocation → resolve → dispatch,段段审计、
  拒绝短路带拒因;Guard 单构造点,钩子全 async、主体泛型。
- **四个换挡位(全 trait)**:算法 Signer、AEAD Cipher、存储
  RefreshStore/RevocationStore、认证协议 AuthProtocol(TokenProtocol
  缺省)——新实现 = 新 impl,框架零改。
- **回调方言(style/handler)**:DoorHandler 三具名回调 + mount 接线;
  stock 预制回调库(名单准入/全放全拒/回声派工/审计三形)+ FlexDoor
  运行时一键换装(紧急停门一行)。
- **adapter/mooncry**:HMAC-SHA256 Signer(RFC 4231 已知答案向量过
  trait)+ AES-GCM Cipher。
- **示例 ×4**:`walkthrough`(全链六幕)/ `session_lifecycle`(会话
  生命周期五幕)/ `handler_demo`(回调方言三幕)/ `signer_swap`(换
  verify 算法三幕)。
- **spec.md**:协议形态、两层切分、慢哈希律、演进锚点总表、设计决策表
  (D-G1~G20 公开版)。

### Security

- 认证失败统一错误形,无认证 oracle;mac 校验前的错误不携带载荷。
- 常量时间 mac 比较(adapter 侧)。
- 慢哈希(PBKDF2/Argon2)不进 token 校验路(慢哈希律,D-G16)。
- **未经独立安全审计**——0.x 实验期;公网部署请配合信道层 PFS(见
  moonkcp secchan)并自行评审。

### Notes

- 核心包零外部依赖;`moonbitlang/async` 为 test-only 依赖;
  `cc06b/mooncry` 仅 adapter 包消费。
- 安全信道(PSK-CR / Noise)不在本框架——token 走信道传,信道不知道
  token 里是什么。
