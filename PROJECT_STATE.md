# LECAuth 项目状态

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
