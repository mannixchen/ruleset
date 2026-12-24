# Network Ruleset (`mannixchen/ruleset`)

多设备（Surge Mac / Surge iOS / Stash）共用的公开通用分流规则库。

## 设计约束

1. **纯匹配条件，不含策略列**：所有 `.list` 文件仅声明匹配类型与目标（如 `DOMAIN-SUFFIX,example.com` 或 `IP-CIDR,192.168.0.0/16,no-resolve`），具体走哪条策略组由客户端主配置决定。
2. **通用域名与桌面进程分离**：
   - `surge/*.list`：纯域名与 IP 规则，三端 Surge 与 Stash (`classical` / `text`) 均可直接订阅。
   - `mac/*.list`：仅 macOS 桌面端使用的 `PROCESS-NAME` 进程规则。
3. **不含任何私有/敏感信息**：家庭私有服务、公司内网、个人 Tailnet 设备/主机信息及代理订阅凭据均不放入本仓库。`surge/tailscale.list` 中的标准 Tailscale 地址段属于通用规则，可以保留。

## 文件清单与推荐绑定策略

### 1. 通用域名与网段 (`surge/`)

| 文件 | 用途 | 推荐策略组 | Raw 地址 |
|---|---|---|---|
| `surge/google_auth.list` | Google 核心登录与 OAuth 会话同步域（置前于 `YouTube.list`，防 `accounts.youtube.com` 分裂） | `🔍 谷歌服务` | `https://raw.githubusercontent.com/mannixchen/ruleset/main/surge/google_auth.list` |
| `surge/google_photos.list` | Google Photos 网页与专用上传 API（前置优先于通用 Google） | `🏪️ 云盘储存` | `https://raw.githubusercontent.com/mannixchen/ruleset/main/surge/google_photos.list` |
| `surge/cloud_storage.list` | Google Drive / PikPak / Box / pCloud 核心域名，及 IDE 插件/Ubuntu 源/开源大文件纯下载 CDN（前置大流量省流例外） | `🏪️ 云盘储存` | `https://raw.githubusercontent.com/mannixchen/ruleset/main/surge/cloud_storage.list` |
| `surge/proxy_yes.list` | 自定义强制走代理的网址域名（含 Jump Desktop 云端 TCP 规则） | `🚀 节点选择` | `https://raw.githubusercontent.com/mannixchen/ruleset/main/surge/proxy_yes.list` |
| `surge/ai_extra.list` | AI 前置补充（OpenAI/Claude 特性开关防广告误杀、KYC/验证码/支付配套及上游未覆盖 AI 平台，需置于广告拦截前） | `🤖 AI 服务` | `https://raw.githubusercontent.com/mannixchen/ruleset/main/surge/ai_extra.list` |
| `surge/ai_platforms.list` | 非 Google 纯 AI 平台与专用端点清单（剔除 Google/Gemini/Antigravity、HuggingFace 与 CF 盾/验证码/支付等共享基础设施，可安全用于旁路由网关 AI `REJECT` 隔离） | `REJECT`（隔离规则）/ `🤖 AI 服务` | `https://raw.githubusercontent.com/mannixchen/ruleset/main/surge/ai_platforms.list` |
| `surge/google_ai.list` | 纯 Google AI 精确服务域（含 Gemini / AI Studio / NotebookLM / Antigravity `aicode` / `jetski-webchannel` / `cloudcode-pa` 等，严禁放宽泛关键字或 `oauth2.googleapis.com`） | `🔍 谷歌服务` | `https://raw.githubusercontent.com/mannixchen/ruleset/main/surge/google_ai.list` |
| `surge/us_carrier.list` | 美区高敏运营商门户、精准 Wi-Fi Calling ePDG 与 VoIP 通信（Ultra Mobile / T-Mobile `mcc310` / Talkatone，置前于广告拦截且外层加 `no-resolve`，不碰国内 `mcc460`） | `📱 美区通信` | `https://raw.githubusercontent.com/mannixchen/ruleset/main/surge/us_carrier.list` |
| `surge/tailscale.list` | Tailscale 标准 IPv4 (`100.64.0.0/10`) 与 IPv6 (`fd7a:115c:a1e0::/48`) 网段 | `Home-Tailscale` | `https://raw.githubusercontent.com/mannixchen/ruleset/main/surge/tailscale.list` |
| `surge/lan_ip.list` | 标准私有局域网、回环与链路本地网段（全量 `no-resolve`，置顶于应用进程规则前且位于 `tailscale.list` 之后） | `DIRECT` | `https://raw.githubusercontent.com/mannixchen/ruleset/main/surge/lan_ip.list` |
| `surge/direct_yes.list` | 自定义强制直连的网址、路由器管理域名与局域网保留网段 | `DIRECT` | `https://raw.githubusercontent.com/mannixchen/ruleset/main/surge/direct_yes.list` |
| `surge/reject_yes.list` | 自定义广告、遥测与追踪拦截黑名单 | `REJECT` | `https://raw.githubusercontent.com/mannixchen/ruleset/main/surge/reject_yes.list` |

### 2. macOS 桌面进程 (`mac/`)

| 文件 | 用途 | 推荐策略组 |
|---|---|---|
| `mac/cloud_apps.list` | Google Photos / Drive / OneDrive / Dropbox / MEGA / PikPak / Box / pCloud 客户端进程 | `🏪️ 云盘储存` |
| `mac/ai_apps.list` | Claude / Claude Code / OpenCode / ChatGPT / Codex 进程 | `🤖 AI 服务` |
| `mac/google_apps.list` | Antigravity / Gemini 桌面端与 `agy` CLI（遵循“Google 系只走谷歌服务”） | `🔍 谷歌服务` |
| `mac/utm_apps.list` | UTM 独立美西 AI 虚拟机进程（置顶于云盘/视频规则之前，防截胡造成 Split-IP） | `🇺🇸 Lisa-链式` |
| `mac/proxy_apps.list` | Spotify / Telegram / Surge 进程 | `🚀 节点选择` |
| `mac/direct_apps.list` | 钉钉 / 百度网盘 / 网速管家 / 剪映 / 腾讯会议 / 阿里云盘 / 115 / MindMaster 进程 | `DIRECT` |
| `mac/reject_apps.list` | 搜狗输入法等禁止联网进程 | `REJECT` |

### 3. 客户端模块与覆写 (`module/`)

| 文件 | 用途 | Raw 地址 |
|---|---|---|
| `module/ios-cn-adblock.sgmodule` | 仅 iOS Surge，由 GitHub Actions 每日自动拉取上游并经 MITM/脚本安全护栏审计生成的 23 项国产 App 去开屏合集（HTTPDNS/广告平台底座 + 高德/百度地图/滴滴/12306/航旅纵横/去哪儿/淘宝/京东/拼多多/闲鱼/菜鸟/美团/盒马/瑞幸/麦当劳/小红书/微信公众号/知乎/百度网盘/阿里云盘/中国联通） | `https://raw.githubusercontent.com/mannixchen/ruleset/main/module/ios-cn-adblock.sgmodule` |
| `module/ios-cn-adblock.stoverride` | 仅 iOS Stash，由 `scripts/sync_ios_cn_adblock.py` 同步生成的等价 23 项去开屏覆写（`mitm: #!append`） | `https://raw.githubusercontent.com/mannixchen/ruleset/main/module/ios-cn-adblock.stoverride` |
| `module/block-mac-update.sgmodule` | 跨端（macOS + iOS）屏蔽 Apple 系统 OTA 更新检查与安装包下载（保留原路径兼容旧订阅） | `https://raw.githubusercontent.com/mannixchen/ruleset/main/module/block-mac-update.sgmodule` |
| `module/block-parallels-update.sgmodule` | 仅 macOS，屏蔽 Parallels Desktop 更新检查、安装包下载、推广页与遥测上报 | `https://raw.githubusercontent.com/mannixchen/ruleset/main/module/block-parallels-update.sgmodule` |
| `module/icloud-hotspot-guard.sgmodule` | 仅在 iPhone 热点网关 `172.20.10.1` 下拦截 Mac 后台同步大流量 | `https://raw.githubusercontent.com/mannixchen/ruleset/main/module/icloud-hotspot-guard.sgmodule` |
| `module/garmin-cn-mobile-headers.sgmodule` | 为 Garmin 中国站 `/gc-api/` 请求设置移动端浏览器标识。使用时需开启 Surge 的 HTTPS 解密和重写。 | `https://raw.githubusercontent.com/mannixchen/ruleset/main/module/garmin-cn-mobile-headers.sgmodule` |
