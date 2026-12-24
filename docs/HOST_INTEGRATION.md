# 固定 Horizon 宿主接入设计（API 11）

## 已核对基线

引擎固定 [41bdb7d7c8aa518970ffbe54736bea37b8337c68](https://github.com/Jotspot/horizon-ios/commit/41bdb7d7c8aa518970ffbe54736bea37b8337c68)。LECM 当前共同补丁 API 11，不擅自升级引擎或修改三个既有项目仓库。

- [WIT](https://github.com/Jotspot/horizon-ios/blob/41bdb7d7c8aa518970ffbe54736bea37b8337c68/crates/horizon-mod-sdk/wit/horizon.wit)：server-events::player-joined 已在 players.online 中，聊天和方块事件只能观察，不是登录拦截。已有 GalaxyPhysics 的游戏中 CustomPayload 不是登录权限边界。
- [lan/conn.rs](https://github.com/Jotspot/horizon-ios/blob/41bdb7d7c8aa518970ffbe54736bea37b8337c68/crates/horizon-client/src/lan/conn.rs#L703-L815)：serve_login 解析真实连接昵称、分别执行原正版/Velocity/离线身份路径，随后 shared.try_admit、login_and_configure、play。LECAuth 的强制检查必须位于 try_admit 之前；不得通过玩家已进入世界后修改游戏模式或聊天命令替代。
- 同文件 forward 已展示 login::Clientbound::CustomQuery/Serverbound::CustomQueryAnswer、交易编号和 payload 对应关系；LECAuth 应使用独立频道与独立编号，严格匹配交易，缺失、重复、异常或超时终止连接。
- [net.rs](https://github.com/Jotspot/horizon-ios/blob/41bdb7d7c8aa518970ffbe54736bea37b8337c68/crates/horizon-client/src/net.rs#L651-L660)：当前客户端对 CustomQuery 默认返回 None。只为明确配置的 LECAuth 服务器适配专用认证频道，其他频道原语义不改。
- [connection.rs](https://github.com/Jotspot/horizon-ios/blob/41bdb7d7c8aa518970ffbe54736bea37b8337c68/crates/horizon-protocol/src/connection.rs#L108-L166)：TCP/Pipe 分开的阻塞 I/O 可克隆，游戏期拆成读写线程。TLS 状态必须由同一真实连接连续持有；不能简单双向分别创建 TLS，也不能持有粗粒度 TLS 锁阻塞读导致写死锁。需实现单 TLS I/O 所有者、有限缓冲、读写背压、关闭和绝对超时的适配，再用于登录/配置/整个 play 阶段。

## 固定 Horizon 在线模式兼容桥

from_minecraft_session_secret 只适用于 Horizon 已完成正常在线模式 RSA/AES 会话的连接，使用服务器随机 ID 和 16 字节会话密钥派生绑定。它能防止跨会话重放，但不适用于 online-mode=false、明文连接或未经验证的代理，也不能宣称达到 TLS 1.3 的信道安全。受保护部署应优先使用真实 TLS 传输。

## 握手约束

1. 管理员在受控路径初始化持久化设备绑定表，生成稳定随机 server_id、服务端证书，分发真实可信证书/CA、预期域名及 server_id。私钥不得通过游戏聊天或普通配置共享。
2. 客户端为每服创建独立 Ed25519 密钥，iOS Keychain / Android Keystore 或等效安全存储；明确验证服务器身份后才签名。首次认证成功时，服务端将设备公钥绑定到真实、可信的规范化昵称；之后该昵称只接受同一设备。管理员预绑定、换绑和撤销仍可用。
3. 服务器在接受连接前调用 IP/全局限速并施加握手并发限制、绝对截止时间与有界读取；禁止从未验证的转发字段取得 IP。TLS 1.3 必须独立验证证书与域名，禁用危险 verifier / 0-RTT / 明文降级。受保护入口不能绕过 TLS 直连内部游戏端口。
4. 登录读取真实 Hello 后，服务端从同一真实 TLS 连接取 exporter，创建随机 ConnectionId（连接生命周期内固定，不取自用户报文），发送 `lecauth:device_proof` v1 登录查询。服务端及客户端需通过 `TransportBinding::from_*_tls` 取出口材料，不从网络 payload 读取绑定值。挑战编码：version(1)、server_id(32)、connection_id(16)、nonce(32)、昵称字节长度(1)、ASCII 小写昵称(1..16)。客户端发送设备公钥和签名；首次成功证明时建立绑定，后续必须匹配已绑定公钥。
5. 服务器核验一次，成功才允许继续现有原生白名单/封禁/容量/Microsoft 检查及配置流程；失败、超时、缺少组件或密钥、异常和断开必须销毁会话并拒绝，不能自动降级。管理员撤销需要原子保存新白名单、在同一锁更新 gate、立即断开被撤销连接，任何动作按连接身份授权，不依赖可伪造昵称或 UUID。
6. 不支持无客户端 LECAuth 的受保护连接；普通服务器及普通 LAN/单机仍按其原有逻辑；受保护部署必须拒绝直连绕过、未信任代理、转移与重连绕过。现有状态查询不包含认证凭据，需规划同端口明文状态与加密登录的区分，不能因为状态协议可用而放开登录。

## 传输原型

`src/transport.rs` 已实现 Unix 私有 socket pair 加单一 TLS I/O 线程，事件驱动 poll、固定缓冲、连接握手绝对超时、读写拆分与真实证书验证构造。真实 TCP 双向各 512 KiB、完整挑战签名、主动断开、明文拒绝及握手超时测试通过；全双工测试额外独立重复 10 次。尚未接入 Horizon 的 Stream 枚举、服务器登录/配置及客户端游戏连接，需继续真实引擎验证。

## 已验证与边界

核心用真实 rustls TLS 1.3（测试内存字节管道）证明同连接 exporter 可认证、两个不同 TLS 连接的签名实时转发被拒、错误证书/主机名拒绝。完整游戏网络 I/O、服务端真实登录前拦截、平台密钥存储、注册管理 UI、管理员换绑流程、真实 PixelCloud/手机联机尚未接入或验证。不得将普通离线模式的明文连接当做可信连接，不能宣称独立核心已可防止游戏中的所有攻击。

后续先将传输原型接入固定源代码的 Connection/Stream 与登录前 hook，并使用真实引擎本地客户端/服务器测试：无组件、错误证书、缺失查询、重放、错误密钥、超时、限速、撤销、重启、断开、非受保护服务器回归。再接入 iOS/安卓安全凭据和 UI，保持引擎与客户端功能一致。在这些完成前不发正式 .hmod，不部署生产。

