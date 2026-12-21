# IPGuardBreaker — Windows IP 跳变网络熔断卫士

一款面向 Windows 10/11 (x64) 的轻量级桌面防风控工具：当代理节点出口 IP 异常跳变、漂移至高危禁区，或未开代理裸连运行受保护软件时，通过 **Windows Filtering Platform (WFP)** 底层内核过滤规则**自动熔断目标软件网络**，且**仅在用户手动确认恢复后才解除断网**。

特别适用于对 IP 一致性和地区敏感的桌面客户端（如 **Antigravity**、**Google Gemini 桌面端**、**Claude**、**Cursor**、**ChatGPT** 等）。

---

## 为什么不用普通 Windows 防火墙？

普通 Windows Defender 防火墙默认**不拦截 `127.0.0.1` / `::1` 本地回环流量**——当你使用 Clash / Mihomo / v2rayN 等工具的**系统代理模式（如 `127.0.0.1:7897`）**时，普通防火墙规则根本拦不住软件把流量继续发给本地代理端口。

**IPGuardBreaker** 直接调用 Windows 原生内核防火墙 API（`fwpuclnt.dll` / WFP），在独立高优先级 SubLayer 的 `ALE_AUTH_CONNECT_V4/V6` 层写入持久化拦截规则：

- **全通道封堵**：同时拦截直连、TUN 虚拟网卡、以及 `127.0.0.1` 本地代理回环流量；
- **瞬断现有连接**：通过 `iphlpapi!SetTcpEntry` 立即掐断目标进程已建立的 TCP 长连接，**不杀软件进程**（不会丢失编辑中的内容）；
- **持久化锁网**：采用 `FWPM_FILTER_FLAG_PERSISTENT`，即使关闭本软件或重启电脑，熔断状态依然生效，**必须由用户手动点击「手动恢复网络」才会清除规则**。

---

## 核心特性

- **IP 偏离自动熔断**：锁定安全基准 IP，连续偏离超过阈值（默认超过 2 次，即第 3 次触发）自动断网。
- **IP 归属地与运营商识别 + 高危禁区 0 容忍瞬断**：自动查询并本地缓存出口 IP 的国家/地区、城市与 ISP；命中禁区代码（默认 `CN,HK,MO,RU,IR,KP,BY,CU,SY`，可自定义）时不等 3 次直接瞬断。
- **未开代理裸连 AI 立即瞬断**：检测到系统代理与 TUN 均未开启，但受保护软件正在运行时，1 秒复核后直接熔断。
- **代理感知智能待机**：未开代理且无受保护软件运行时自动进入静默待机（零网络请求、不误报本地直连 IP）；检测到开启代理后自动激活监控。
- **换节点宽限模式（默认 30 秒）**：主界面与托盘右键一键开启，从容切换代理节点不误触，宽限结束后自动锁定新节点 IP。
- **单 IP 严锁 / 多 IP 安全白名单双模式**：支持固定单基准 IP，也支持维护常用干净节点白名单。
- **四重高可见度熔断提醒**：置顶红色提醒弹窗（`TopMost` + 提示音，无视专注助手静音）+ 系统托盘气泡 + 红色托盘图标 + 主界面红栏。
- **防自动更新绕过**：按软件安装目录递归扫描 `.exe`，并在熔断期间每 10 秒巡检目录新增版本，自动补齐 WFP 规则。
- **开机免 UAC 静默自启**：一键通过 Windows 任务计划程序（最高权限、电池供电可用）注册开机静默驻留托盘。
- **IP 跳变与节点稳定性历史**：持久化记录历史跳变与熔断事件，支持导出 CSV。
- **精细桌面体验（v2.2.0）**：全新现代侧边栏 + 自绘圆角卡片界面，原生适配高 DPI 缩放、支持各区块 Windows 风格拖动调节（自动记忆并支持一键重置布局）、浅色/护眼深色主题（含 Windows 10/11 原生深色标题栏）、以及「准备关代理」防收工误熔断一键检查。

---

## Clash / Mihomo 规则模式最佳实践

如果你使用 Clash Verge Rev / Mihomo 的**规则模式（Rule Mode）**且存在多个代理策略组（例如 `AI Platform` 和 `漏网之鱼` 选了不同节点），建议在你的分流规则或全局扩展脚本顶部加入一行进程规则，把 `IPGuardBreaker.exe` 固定到与 AI 软件**相同的策略组**：

```yaml
rules:
  - PROCESS-NAME,IPGuardBreaker.exe,🤖 AI Platform  # 替换为你的 AI / Google 策略组名称
```

这样即可在不影响其他软件正常规则分流的前提下，确保监测到的 100% 是 AI 策略组的真实出口 IP。

> **多出口负载均衡节点提示**：如果机场的单个节点在服务端挂了多个固定出口 IP（例如同一机房的两个 AWS IP 轮换），可在「安全白名单」页将这两个 IP 都加入白名单并开启 **「启用多 IP 安全白名单模式」**，即可避免正常负载均衡触发误报，同时依然拦截未知 IP 与高危禁区。

---

## 环境要求与构建

- Windows 10 / 11 (x64)
- [.NET 9.0 Desktop Runtime (x64)](https://dotnet.microsoft.com/download/dotnet/9.0)（或从源码使用 .NET 9.0 SDK 构建）
- 运行需要管理员权限（用于读写 Windows WFP 过滤规则）

```powershell
# 克隆仓库
git clone https://github.com/xiyuehaochen-cell/IPGuardBreaker.git
cd IPGuardBreaker

# 构建 Release 版本
dotnet build -c Release -o ./dist

# 运行程序（会请求 UAC 管理员权限）
.\dist\IPGuardBreaker.exe
```

---

## 数据与隐私说明

- 所有个人配置、基准 IP、白名单、归属地缓存与跳变历史仅保存在本机 `%APPDATA%\IPGuardBreaker\` 目录下，**不上传任何遥测数据**。
- 仅在监控激活时向公开 IP 回显服务（`api4.ipify.org`、`ipv4.icanhazip.com` 等）与归属地接口查询当前出口 IP。

---

## License

[MIT](LICENSE)
