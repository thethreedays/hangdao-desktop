# 航道桌面端（thethreedays/hangdao-desktop）

航道是一款 **安全与隐私优先** 的 Windows 代理 / 订阅客户端，使用 Tauri 2（Vue 3 + TypeScript + Rust）构建，同时支持官方 **sing-box** 与 **mihomo** 双内核。界面采用「轻雾 MIST」浅色 / 深色风格。

仓库：[`thethreedays/hangdao-desktop`](https://github.com/thethreedays/hangdao-desktop)

本仓库以 **GPL-3.0** 开源。默认零遥测，本地数据进入 AES-256-GCM 保险库；Windows 上数据密钥再由 DPAPI 包裹。

## 为什么这样设计

- **双开关独立**：系统代理只需普通用户权限；TUN 走独立提权服务。两者互不捆绑，避免“开代理就必须改路由”。
- **单活内核**：同一时刻只运行 sing-box 或 mihomo。切换时先停旧核，再按目标引擎重建等价的 DNS / 路由 / 安全规则。
- **加密 DNS**：配置生成器拒绝明文 DNS 上游（无 scheme 的 IP、`udp://`、`tcp://`）。TUN 模式下强制 DNS hijack。
- **默认收敛攻击面**：FakeIP 默认关闭，局域网共享默认关闭，Clash API 只监听 `127.0.0.1` 并使用每会话随机 Bearer。
- **内网绕过**：RFC1918、回环、链路本地地址默认直连，并允许追加企业内网域名 / CIDR。
- **提权服务**：`hangxian-service` 通过带 ACL 的 Named Pipe 提供白名单命令。安装一次后，切换 TUN 不再反复弹出 UAC。服务未安装时客户端会明确提示，而不会留下半残路由。

分应用代理不在本项目范围内。

## 功能概览

- 订阅与导入：HTTPS URL、剪贴板、文件、手动节点；解析 `vless` / `vmess` / `trojan` / `ss` / `hysteria2` / `tuic` / `wireguard`、Clash YAML、sing-box JSON；去重与增量更新；`Subscription-Userinfo` 流量条。
- 节点：延迟分色、排序、隐藏超时、置顶、收藏、规则 / 全局切换、分享链接与二维码（需安全确认；拦截 WireGuard 私钥、链式节点与原始 JSON）。
- 观测：实时速率、7 日流量、活动连接与命中规则、脱敏日志。
- 工具：连接诊断、DNS/IP 泄漏检查、手动出口查询、内容拦截、原始配置查看、多语言（`zh` / `zh-TW` / `en` / `ja`）。
- 托盘：系统代理与 TUN 独立开关；关闭主窗口可卸载 WebView，后台仅保留轻量 Rust 进程。

## 仓库结构

```
src/                 Vue 3 界面
src-tauri/           Tauri 2 桌面后端
src-service/         Windows 提权服务 hangxian-service
.github/workflows/   CI 与 Windows 发布流水线
```

## 本地开发

需要 Node.js 20+、Rust 1.88+。Linux 上编译 Tauri 还需 WebKitGTK 4.1 等开发包。

```bash
npm ci
npm run typecheck
npm run test
npm run build

cargo test --manifest-path src-tauri/Cargo.toml
cargo test --manifest-path src-service/Cargo.toml
cargo clippy --manifest-path src-tauri/Cargo.toml --all-targets -- -D warnings
cargo clippy --manifest-path src-service/Cargo.toml --all-targets -- -D warnings
```

桌面端开发：

```bash
npm run tauri dev
```

## Windows 发布

GitHub Actions 工作流 `.github/workflows/release-windows.yml` 在 `workflow_dispatch`、推送到 `main`、或推送 `v*` 标签时，于 `windows-latest` 上：

1. 下载官方 sing-box 1.14.9 Windows amd64 压缩包，并按钉扎 SHA-256 校验；
2. 编译 `hangxian-service.exe`（Cargo workspace 产物位于仓库根目录 `target/release/`）；
3. 构建 Tauri 2 NSIS 安装包与便携 zip，并生成 `SHA256SUMS`；
4. 上传 workflow / Release 产物。便携 zip 包含 `hangxian-desktop.exe`、`hangxian-service.exe`、`cores/sing-box.exe` 与 `cores-manifest.json`。NSIS 安装包保留 Tauri 生成的文件名（例如 `航道_0.1.0_x64-setup.exe`），并额外提供 ASCII 文件名 `hangdao-x64-setup.exe`。

内核下载与执行前都会做 SHA-256 校验。安装包的 Authenticode 签名取决于发布环境是否配置了证书；本仓库默认流水线保证的是 **内核校验和验证** 与可复现构建产物。

## 安全说明

- 不收集遥测。
- 日志会脱敏 UUID、Bearer、订阅 token 与分享链接。
- 订阅地址必须是 HTTPS。
- 明文 DNS 无法写入运行配置。
- 应用锁使用 Argon2id；胁迫口令可触发保险库擦除。

## 许可证

GPL-3.0-only。详见 [LICENSE](LICENSE)。
