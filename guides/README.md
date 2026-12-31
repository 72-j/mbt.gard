# MoonGard Guides

按手感选路:初级两篇走回调方言,半小时上一门;高级三篇下到 token 核与
六换挡位。命令均可复制执行;代码块中带 `...` 的是接口轮廓,完整可编译
实况见 `snippets/`、测试与 `examples/`。

> 当前指南对应 0.3.0 API；从 0.2.0 升级时，存储 trait async+Result、
> Signer/Verifier 拆分、线形 v1/kid、hooks Result 等破坏性迁移清单见
> CHANGELOG `0.3.0`。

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
| [05 · 换挡位与 adapter](05-swap-points.md) | Signer/Verifier/Cipher/双 Store/Handshake 的 trait 设计与 adapter 编写 |

## 示例廊对照(一键可跑)

```bash
moon run examples/walkthrough          # 全链六幕(进阶形,重放含 access 族撤销)
moon run examples/session_lifecycle    # 会话一生五幕(token 核,低层 refresh 演示)
moon run examples/handler_demo         # 回调方言三幕(初级)
moon run examples/signer_swap          # 换 verify 算法三幕(换挡位)
```

遇到拒不知道为什么?先看 [03 · token 核](03-token-core.md) 的错误面表;
要改行为,先看 [05 · 换挡位](05-swap-points.md) 对四分法。
