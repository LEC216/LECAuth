## 2026-12-24 08:45 · 登录前门禁协议

- 新增 `src/host_gate.rs`：固定频道 `lecauth:device_proof`、严格版本/事务号/长度校验、一次性响应、错误即销毁连接状态；`LoginGate::begin` 必须在真实 Hello 和 TLS exporter 之后调用，`is_admitted` 通过前才允许宿主进入世界。
- 新增 5 项门禁测试：查询往返、错误事务号关闭且不可重试、空响应关闭、缺 TLS 绑定/重复连接拒绝、跨连接证明拒绝。该层仍是宿主适配器，不等于已接入 Horizon。
- 最新提交：`a56bcb70a6f905086e9fbc1da3a929126632e927`。尚未在独立 LECAuth 环境或固定 Horizon checkout 编译；下一步是把它接入 `serve_login` / `login_and_configure`，并在真实 loopback 客户端-服务器上验证未认证玩家不能进入世界。

# LECAuth 项目状态

## 2026-12-24 09:10 · 固定 Horizon 接入核对

- 本机检查固定 Horizon 41bdb7d：安全门禁插入点确认是 `serve_login` 的 `shared.try_admit` 之前；Wasm `player_joined` 太晚。
- 连接层实际是 Minecraft TCP + AES/CFB8（在线模式）或明文（离线模式），没有 TLS exporter。当前 LECAuth TLS 绑定不能直接套入，不能为了省事改成未绑定的 CustomPayload。已新增 `docs/HORIZON_41BDB7D_MAP.md`，下一步先做客户端/服务端同一 TLS 传输适配，再接登录门禁。


## 2026-12-24 09:08 · 环境恢复与门禁编译验证

- 已恢复 LECAuth 独立云环境并从 GitHub 拉取最新 main。使用 Rust 1.100.1 执行 `cargo test --locked`：核心 20 项、TLS 传输 4 项，全部通过。
- 已确认 `src/host_gate.rs` 可编译，登录前门禁协议的事务号、查询/响应编码、错误关闭、跨连接证明拒绝与准入状态测试通过。当前仍未接入固定 Horizon 的 `serve_login`，因此还没有真实 Minecraft 联机验证。
- 下一步：在固定 Horizon checkout 中做最小宿主接入，只在受保护服务器启用，保留普通服务器原有逻辑；随后运行 loopback 客户端/服务端测试，确认未认证、重放、超时、撤销都无法进入世界。


## 2026-12-24 01:18 · 真实 TCP 传输原型

- 实现 Unix 单 TLS I/O 所有者，私有 socket pair 为游戏读写线程提供阻塞可克隆 I/O；不开放明文监听，poll 事件驱动、固定缓冲、绝对握手超时。限定 TLS 1.3。真实本机 TCP 认证及双向各 512 KiB、主动断开、超时、明文拒绝测试通过；完整测试 19 项，全双工额外重复 10 次。
- 下一步接入固定 Horizon Connection/Stream、serve_login 与 net.rs CustomQuery，保留既有正版/离线/转发语义，受保护入口拒绝未认证。尚未实际进入 Minecraft 或真机，尚无可安装模组。

## 2026-12-24 · 认证核心研发预览

- 当前项目四，公开仓库 LEC216/LECAuth。参考 AuthMe (device+key) 的功能需求，采用独立实现；不复制 GPL 源码。引擎保持固定 Horizon 41bdb7d7c8aa518970ffbe54736bea37b8337c68、LECM Mod API 11、Minecraft Java 26.3。
- 读取真实 WIT、lan/conn.rs、net.rs、horizon-protocol connection.rs，定位登录前宿主鉴权点。API 11 的观察型玩家/聊天/方块事件与游戏中 CustomPayload 不够安全，不能用它们假装完成认证。DeepSeek Flash 一次独立安全审查确认明文挑战签名不能防实时转发；未调用 Codex。 
- 原创 Rust 核心：Ed25519、系统随机挑战、30 秒过期、一次证明、账号/服务器/连接/真实 TLS 1.3 exporter 绑定、预授权和撤销、并发限制、按 IP/全局限速、数据校验、重启默认拒绝。白名单严格解析、0600 原子保存及重启撤销验证；不存储私钥。真实 TLS 握手测试证明不同连接的实时转发被拒且错误证书/域名不通过。
- Rust 1.95 主机测试 17 项（包括真实 rustls TLS 握手 2 项）通过。此处的 TLS 是内存管道，不是 Minecraft 实际网络联机或真机。未修改 iOS、Android、线上服务器；未构建发行包、未发布 Release、未部署。
- README 以及 docs/HOST_INTEGRATION.md 列出实际源代码接入点、约束和验收。普通明文 TCP 不可降级放行；后续需要全连接 TLS I/O、登录前 native hook、服务端真实生效、客户端安全存储与中文管理/提示。独立 Codex 环境未建立；目前直接开发核心，无需消耗其额度。
- 下一步：实现全连接 TLS I/O 与 mandatory login gate，在固定引擎隔离测试环境验证未认证不得进入世界，再做双方平台的安全密钥管理和 UI。不在没有真实验证的情况下称作完成。
