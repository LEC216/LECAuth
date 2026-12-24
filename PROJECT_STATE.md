## 2026-12-24 13:51 · 项目切换交接

- 项目主控已切换到项目一 LECM。
- LECAuth 当前没有可交付服务器镜像：核心测试与接入方案已完成，但固定 Horizon 二进制构建因云端环境掉线/重置中断，未生成新版 ZIP。
- 后续如恢复项目四，必须先重新拉取 Horizon 与服务器镜像、应用离线门禁补丁并重新做编译及打包验证，不能把旧镜像当新版。

## 2026-12-24 08:45 · 登录前门禁协议

- 新增 `src/host_gate.rs`：固定频道 `lecauth:device_proof`、严格版本/事务号/长度校验、一次性响应、错误即销毁连接状态；`LoginGate::begin` 必须在真实 Hello 和 TLS exporter 之后调用，`is_admitted` 通过前才允许宿主进入世界。
- 新增 5 项门禁测试：查询往返、错误事务号关闭且不可重试、空响应关闭、缺 TLS 绑定/重复连接拒绝、跨连接证明拒绝。该层仍是宿主适配器，不等于已接入 Horizon。
- 最新提交：`a56bcb70a6f905086e9fbc1da3a929126632e927`。尚未在独立 LECAuth 环境或固定 Horizon checkout 编译；下一步是把它接入 `serve_login` / `login_and_configure`，并在真实 loopback 客户端-服务器上验证未认证玩家不能进入世界。

## 2026-12-24 · 固定 Horizon 接入口复核

- 已重新核对固定提交 41bdb7d7c8aa518970ffbe54736bea37b8337c68：服务端接入点是 crates/horizon-client/src/lan/conn.rs::serve_login，必须放在身份路径完成后、shared.try_admit 之前。
- 客户端 crates/horizon-client/src/net.rs 目前对所有登录 CustomQuery 自动回空响应；要真正启用 LECAuth，必须同时增加安全密钥读取、签名和只响应 lecauth:device_proof 的逻辑，不能只改服务端。
- 结论：LECAuth 核心已经准备好，但真实接入不是单个 .hmod 能完成的，需要固定 Horizon 的服务端登录钩子 + iOS/Android 客户端登录回包适配。下一步先做独立的 loopback 登录协议测试，再决定跨三个仓库的最小补丁范围。

# LECAuth 项目状态

## 2026-12-24 · 默认开放入服与昵称设备绑定

- 按项目主控最新决定，取消“新人必须管理员预授权才能进服”的默认门槛。
- 首次认证成功后，自动把设备公钥绑定到当前可信昵称；以后其他设备使用同一昵称会被拒绝。每个账号仍只允许一个在线连接。
- 管理员预绑定、换绑和撤销能力保留，作为管理/恢复手段，不再是普通玩家首次入服的必经步骤。
- `AuthResponse` 现在携带设备公钥；`ServerGate::begin_open` 与 `finish_with_key` 完成首次绑定和后续同设备校验。
- 21 项核心测试与 5 项 TLS/会话测试通过。真实 Horizon 登录接入和重启后的绑定持久化仍待宿主适配，尚未声称可直接部署。

## 2026-12-24 09:14 · 固定 Horizon 在线模式兼容桥

- 增加 from_minecraft_session_secret：仅在 Horizon 已完成在线模式 RSA/AES 会话后，将 16 字节会话密钥和服务器 ID 派生为绑定材料。离线模式、明文和未验证代理明确拒绝使用；它不是 TLS 替代品。
- cargo test 通过：核心 20 项，TLS/会话绑定 5 项。新测试确认不同 Minecraft 会话密钥的证明无法通过同一连接门禁。
- 下一步仍是固定 Horizon 的实际 serve_login 接入；当前服务器若保持 online-mode=false，不能启用这条兼容桥。


## 2026-12-24 01:18 · 真实 TCP 传输原型

- 实现 Unix 单 TLS I/O 所有者，私有 socket pair 为游戏读写线程提供阻塞可克隆 I/O；不开放明文监听，poll 事件驱动、固定缓冲、绝对握手超时。限定 TLS 1.3。真实本机 TCP 认证及双向各 512 KiB、主动断开、超时、明文拒绝测试通过；完整测试 19 项，全双工额外重复 10 次。
- 下一步接入固定 Horizon Connection/Stream、serve_login 与 net.rs CustomQuery，保留既有正版/离线/转发语义，受保护入口拒绝未认证。尚未实际进入 Minecraft 或真机，尚无可安装模组。

## 2026-12-24 · 认证核心研发预览

- 当前项目四，公开仓库 LEC216/LECAuth。参考 AuthMe (device+key) 的功能需求，采用独立实现；不复制 GPL 源码。引擎保持固定 Horizon 41bdb7d7c8aa518970ffbe54736bea37b8337c68、LECM Mod API 11、Minecraft Java 26.3。
- 读取真实 WIT、lan/conn.rs、net.rs、horizon-protocol connection.rs，定位登录前宿主鉴权点。API 11 的观察型玩家/聊天/方块事件与游戏中 CustomPayload 不够安全，不能用它们假装完成认证。DeepSeek Flash 一次独立安全审查确认明文挑战签名不能防实时转发；未调用 Codex。 
- 原创 Rust 核心：Ed25519、系统随机挑战、30 秒过期、一次证明、账号/服务器/连接/真实 TLS 1.3 exporter 绑定、首次自动设备绑定、预绑定/换绑和撤销、并发限制、按 IP/全局限速、数据校验、重启默认拒绝。设备绑定表严格解析、0600 原子保存及重启撤销验证；不存储私钥。真实 TLS 握手测试证明不同连接的实时转发被拒且错误证书/域名不通过。
- Rust 1.95 主机测试 17 项（包括真实 rustls TLS 握手 2 项）通过。此处的 TLS 是内存管道，不是 Minecraft 实际网络联机或真机。未修改 iOS、Android、线上服务器；未构建发行包、未发布 Release、未部署。
- README 以及 docs/HOST_INTEGRATION.md 列出实际源代码接入点、约束和验收。普通明文 TCP 不可降级放行；后续需要全连接 TLS I/O、登录前 native hook、服务端真实生效、客户端安全存储与中文管理/提示。独立 Codex 环境未建立；目前直接开发核心，无需消耗其额度。
- 下一步：实现全连接 TLS I/O 与 mandatory login gate，在固定引擎隔离测试环境验证未认证不得进入世界，再做双方平台的安全密钥管理和 UI。不在没有真实验证的情况下称作完成。

## 2026-12-24 · 固定 Horizon 离线模式适配继续

- 核心新增 `TransportBinding::from_offline_parts`、`ServerGate::begin_open_offline` 和 `LoginGate::begin_offline`，为固定 Horizon 的离线模式登录前门禁提供统一入口。
- 这只是协议兼容桥，明确不等同 TLS/正版加密；宿主仍必须在真实登录线程中调用，并在认证通过后才允许 `try_admit`/进入世界。
- iOS 客户端接入已写入 LECM 引擎补丁链，待 Rust/Xcode 构建和服务器宿主接线验证。
