# Horizon 41bdb7d 接入核对

已在本机以固定提交 `41bdb7d7c8aa518970ffbe54736bea37b8337c68` 阅读源码，范围仅为登录路径和连接层。

## 结论

- `crates/horizon-client/src/lan/conn.rs::serve_login` 在解析真实 Hello 后，依次处理在线验证、Velocity 转发或离线 UUID，然后调用 `shared.try_admit`、`login_and_configure`、`play`。
- 真正的门禁插入点是 `try_admit` 之前。Wasm 的 `server-events::player-joined` 已经太晚，不能承担身份认证。
- `crates/horizon-protocol/src/connection.rs` 是 TCP/Pipe + Minecraft VarInt/压缩 + 在线模式 AES/CFB8；没有 TLS 会话或 TLS exporter。离线模式更没有可绑定的加密信道。
- 因此不能把当前 LECAuth 的 TLS exporter 门禁直接“塞进”现有 Minecraft 连接，也不能用昵称、IP、随机包字段冒充信道绑定。直接写一个 CustomPayload 只会变成可转发的应用层挑战。
- 当前官方服务器若使用 `online-mode=false`，LECAuth 还不能宣称防实时代理；要么增加真正的 TLS 传输适配并让客户端同样使用，要么明确只提供防重放/防离线伪造的较弱模式。

## 接入顺序

1. 固定 Horizon 增加受保护连接配置，默认关闭；关闭时保持原有服务器行为。
2. 先完成客户端和服务端的同一条 TLS 1.3 传输适配，证书/域名验证不能关闭，TLS 贯穿整个游戏会话。
3. 在 `serve_login` 的 `try_admit` 之前调用 LECAuth `LoginGate::begin`，发送专用登录查询；收到响应后调用 `answer`。任何缺失、错误、超时和证书失败都必须断开，不能降级。
4. 只有 `LoginGate::is_admitted` 为真才允许 `login_and_configure` / `play`。
5. 用真实固定引擎 loopback 验收：无响应、错误响应、重放、跨连接、超时、撤销、重启、普通未保护服务器回归。

这份核对结果是接入前的安全门槛，不是已完成的 Horizon 改造。
