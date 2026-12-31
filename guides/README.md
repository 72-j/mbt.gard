# MoonGard Guides

按手感选路:初级两篇走回调方言,半小时上一门;高级三篇下到 token 核与
五换挡位。命令均可复制执行;代码块中带 `...` 的是接口轮廓,完整可编译
实况见 `snippets/`、测试与 `examples/`。

> 当前指南对应 0.3.1 API。

## 0.2 → 0.3 升级清单

0.3 系列（自 0.3.0 起）包含破坏性变更；从 0.2.x 升级按项核对（完整变更见
[CHANGELOG](../CHANGELOG.md)）：

- **存储 trait**：`RefreshStore` / `RevocationStore` 全部改为 `async + noraise`，
  返回 `Result[_, StoreError]`；故障须显式上抛，核心 fail-closed；
  `put` 重复 jti 返回 `Conflict` 而不覆盖。
- **签名面**：`Signer` 仅 `key_id/sign`，验签拆 `Verifier`；线形改为
  `v1.<kid>.<payload>.<mac>`；`Guard`/`mount` 的 `signer~` 参数改名 `verifier~`。
- **协议位**：`AuthProtocol::extract_access(raw)` 改为 `extract(raw, typ)`，
  `refresh` 也支持自定义信封承载 refresh。
- **错误面**：`issue` / `issue_with_sid` 返回 `Result[_, IssueErr]`；
  会话错误拆 `IssueSessionErr` / `RevokeSessionErr`；`GuardConfig::make`
  返回 `Result[_, ConfigError]`；hooks 返回 `Result[_, HookError]`。
- **会话与线形**：`Claims` 增 `sid`；登录改用 `issue_session`，登出用
  `revoke_session` / `revoke_session_family`，重放撤 access 族用
  `refresh_session`；旧票不兼容新版本，需重新登录签发。
- **公开面与配置**：`Claims`/`AuditEvent`/`GuardConfig` 改只读不透明，用访问器
  读取；空 issuer/audience、非正 TTL、负 drift 在构造期拒；时间算术溢出显式拒
  或饱和，不依赖运行期兜底。

## 初级(回调方言,零泛型零 async)

| Guide | 内容 |
|---|---|
| [01 · 五分钟上一门](01-getting-started.md) | 安装、发票、起门、进门、读拒因 |
| [02 · 门房回调](02-handler-callbacks.md) | DoorHandler 三回调各职、mount 接线、测试建议 |

## 高级(token 核与换挡位)

| Guide | 内容 |
|---|---|
| [03 · token 核与旋转](03-token-core.md) | 线形、issue/verify/verify_for、refresh 旋转与重放撤族、drift |
| [04 · 四段管线与 Guard 全形](04-guard-pipeline.md) | 段语义、审计事件流、AuthProtocol 信封解包、泛型主体 |
| [05 · 换挡位与 adapter](05-swap-points.md) | Signer/Verifier/双 Store/Handshake 设计与存储协议 v1 一致性 |

## 示例廊对照(一键可跑)

```bash
moon run examples/walkthrough          # 全链六幕(进阶形,重放含 access 族撤销)
moon run examples/session_lifecycle    # 会话一生五幕(token 核,低层 refresh 演示)
moon run examples/handler_demo         # 回调方言三幕(初级)
moon run examples/signer_swap          # 换 verify 算法三幕(换挡位)
```

遇到拒不知道为什么?先看 [03 · token 核](03-token-core.md) 的错误面表;
要改行为,先看 [05 · 换挡位](05-swap-points.md) 对四分法。
