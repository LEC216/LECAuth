# LECAuth

LECM 服务器身份验证系统。面向采用 Horizon Rust 引擎的 LECM 客户端与服务器，计划提供独立的、跨 iOS 与 Android 的 Wasm 认证组件。

## 项目阶段

方案设计中，尚未发布可用版本。目标是验证服务器上的玩家身份、防止冒用昵称，并在认证完成之前由服务端限制玩家交互。LECAuth 不替代 Microsoft 正版账户认证。

参考项目：[AuthMe (device + key)](https://github.com/roman25565/authme-horizon)（GPL-3.0-only）。本项目仅参考需求和产品机制，采用独立实现；不直接复制第三方原生模组代码。

进度与关键决定见 [PROJECT_STATE.md](PROJECT_STATE.md)。实际部署的密钥、玩家身份数据、凭据和日志不应提交到公开仓库。
