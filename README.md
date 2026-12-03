# CopyToDesk — Clean-Room Cross-Platform Remote Desktop (`v1.4.0`)

Clean-Room 跨平台远程控制工作台（**Windows / macOS Universal / Linux**），支持零独立显卡纯 CPU 多核并行复合瓦片推流、端到端加密（E2EE）与局域网 P2P 自动直连竞速。

## 下载最新三端安装包

直接前往 **[GitHub Releases](https://github.com/MySQL-coder/copytodesk/releases)** 页面即可一键下载最新正式版安装包（无需登录解压 Actions Artifact）：
- **Windows x64**：`.exe`（NSIS 安装向导）/ `.msi`
- **macOS Universal（Apple Silicon + Intel 通用）**：`.dmg`（首次打开开源未公证包如遇拦截，可在终端运行 `sudo xattr -rd com.apple.quarantine /Applications/CopyToDesk.app` 放行）
- **Linux x64**：`.AppImage` / `.deb`

## 核心特性总览（`v1.0.0` 正式版 · P0 – P7）

- **P0 低延迟传输底座**：128×128 增量脏瓦片主动推流（动态 JPEG + 静止分批 PNG 无损精修）、4K 零内存拷贝盒式锐利缩放、读写通道分离零阻塞键鼠注入、同局域网 `LOOKUP` 380ms P2P 直连竞速、20s 中继心跳保活。
- **P1 端到端安全与文件流**：`X25519 + HKDF-SHA256 + ChaCha20-Poly1305` 端到端加密（中继服务器不可解密）、设备号归属签名防抢注、滑动窗口密码防爆破、256 KB 恒定内存大文件分块流式上传/下载（SHA-256 全链路校验）、智能 `⌘ Ctrl ↔ Command` 跨系统快捷键联动。
- **P2 多屏与无人值守**：多显示器枚举与不断连毫秒级热切换、远端原生光标形状与位置增量同步、Linux `dlopen(libXtst)` 零链接依赖原生键鼠注入、RTT 智能自适应码率、双密码体系（临时密码 + 固定无人值守密码）与在线远控会话审计/一键踢出。
- **P3 深度流畅体验**：`createImageBitmap` 异构异步解码与防闪黑分辨率切换、网络闪断指数退避自动重连、「我的伙伴设备簿」一键秒连、全量开发者 IDE 键盘映射 + 触控板像素级平滑滚轮、沉浸全屏悬浮自动隐藏顶栏、中继防设备枚举隐私保护。
- **P4 系统级守护与生态**：系统托盘常驻守护（点击 `×` 最小化至托盘持续保活被控）、三端剪贴板截图/PNG 图片双向同步（`CF_DIB` / macOS `PNGf` / Linux Wayland·X11）、远端沙箱文件管理器（新建文件夹 / 重命名 / 删除 / 传输中途取消）、GitHub Tag 自动发版流水线。
- **P5 多核二进制极致性能与无人值守闭环**：`std::thread::scope` 多核并行脏瓦片编码与并行缩放、Tauri v2 `Channel<InvokeResponseBody>` 零 Base64 原生二进制 `ArrayBuffer` 推流、三端免管理员开机静默自启 + 防系统休眠唤醒保活、远端鼠标右键复制无感自动回传剪贴板、自定义持久化共享目录与整文件夹递归拖拽上传（含远程画面悬浮直传进度）。
- **P6 实时音频、隐私屏、免配置发现与会话录像**：`ChannelId::Audio` 24 kHz IMA-ADPCM 4:1 系统声音实时加密回传（Windows 原生 WASAPI Loopback + Linux PulseAudio 监听 + 静音零带宽门限 + WebAudio 播放）、远程办公防窥隐私屏遮罩（`content_protected` 抓屏穿透 + 鼠标点击穿透 + 断开自动恢复 + 托盘一键恢复）与断开自动锁屏、局域网 `19802/UDP` 免配置广播自动发现伙伴设备、音画同步本地 `.webm` 会话流式录像存证。
- **P7 `v1.0.0` 正式版协作与安全收官**：强制 E2EE 防明文降级 + 14 工具 AI MCP Server 全面升级 `X25519 + ChaCha20-Poly1305` 端到端加密、只读演示密码与会话级「仅观看」权限硬隔离、双端实时加密聊天浮窗（`MsgType::ChatMsg`）、远端整文件夹零依赖流式 `.zip` 打包下载、远程画面一键原画无损 PNG 截屏落盘、应用内在线版本更新检测与一键网络权限自检、公网中继单 IP 防洪泛限流保护。
- **`v1.0.1 – v1.2.1` 安全加固与性能跃升**：零共享默认凭据（CSPRNG 唯一设备号与随机临时密码）、按来源 IP 隔离防爆破限流、严格 Tauri CSP 与 `E2EE v2` 10 万轮加盐 `PBKDF2-HMAC-SHA256` 密钥拉伸（禁止 `v2->v1` 降级）+ `X25519` 低阶点拒绝、中继 `REGISTER2` 防重放挑战-响应归属认证（`0o600` 持久化 + `SO_KEEPALIVE` 300s 僵尸隧道回收）、无控制端按需零抓屏休眠、多控制端拥塞隔离与双向 4 窗口流水线高速分块上传/下载、无 Shell 参数直传受控执行与符号链接防逃逸沙箱。
- **`v1.3.0` 开源生态取长补短进阶（CrossDesk + RustDesk + Moonlight 精华融合）**：实时链路与编解码统计面板（路由模式、远端编码微秒耗时、目标/收帧/渲染帧率、实时码率与 RTT）+ `15 / 30 / 60 FPS` 动态帧率在线调速、**DeskHub 可视化伙伴设备墙**（16:9 实时桌面缩略快照 + 并发在线/局域网可达探测 + 办公/家里/服务器分组标签）、临时密码连入**本机交互式弹窗同意模式**（支持允许完整控制 / 降级仅观看 / 拒绝，固定无人值守密码免确认直连）、复用 ChaCha20-Poly1305 会话的 **E2EE 多路复用 TCP 端口转发隧道**（SSH / 数据库 / 内网 Web 本地回环映射）。
- **`v1.4.0` 零信任免安装浏览器 Web 远控端（WebSocket 二进制隧道 + 浏览器本地 E2EE v2）**：中继服务新增零依赖 RFC 6455 `/ws/tunnel` 二进制盲转发通道（中继零密码、零明文），浏览器前端直接运行完整 `X25519 + 10 万轮加盐 PBKDF2-HMAC-SHA256 + HKDF-SHA256 + ChaCha20-Poly1305` 端到端加解密（自动利用 WebCrypto 硬件加速并兼容纯 HTTP 环境），在任意现代浏览器打开 `http://<relay>:19900` 即可免安装加密远控桌面、收听远端系统声音、双向同步剪贴板与分块传输文件。

## 仓库结构

- **`app/`**：Tauri 2 + Rust 跨平台桌面应用工程（`ctd-protocol` + `ctd-core` + `src-tauri` + `ui`）
- **`mvp/`**：零外部依赖 Windows 原生原型、Python/Node 信令中继服与 13 工具 AI MCP Server
- **`docs/`**：完整架构设计与模块规范文档
- **`.github/workflows/build-multiplatform.yml`**：三端自动单测、打包与 GitHub Release 自动发布流水线
