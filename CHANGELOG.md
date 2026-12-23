# 更新日志 (Changelog)

本项目遵循语义化版本号规范（`主版本.次版本.修订号`），每次发版同步更新 `release/NetApiMonitor-Windows.zip` 并推送对应 Git Tag。

---

## v1.0.0 (2026-12-24)

首个正式发布版本，纯 Windows 原生 PowerShell + .NET 零依赖实现（安装包 ~37 KB）。

### 核心功能
- **IP 纯净度 & 精细地理定位**
  - 接入 `ip.xbuding.com` 聚合报告：0~100 综合风险分、原生/广播 IP 判定、Cloudflare Radar 真人流量占比、ASN 与运营商。
  - 结合 `ip-api.com` 与 OpenStreetMap Nominatim 逆地理编码，地址精确到国家 / 省 / 市 / 区 / 镇 / 街道 / 邮编 / 经纬度 / 时区；内置 `ipify` 备用源与 10 秒快速重试。
- **境外版 Google 每秒测速 & 延迟波动（Jitter）**
  - 每秒检测 `https://www.google.com/generate_204`，严格校验 `HTTP 204`（拦截跳转/风控 `/sorry` 立即判红）。
  - 每秒动态同步 Windows 系统代理与 TUN 状态，代理断开或节点失效立即变红报警。
  - 原生 `<canvas>` 离线实时折线图，展示延迟、波动（Jitter ±ms）、稳定率与丢包率。
- **9 大主流 API 管理 & 日/月/年 Token 费用折算**
  - 内置 DeepSeek 官方、Kimi（自动查余额），以及 OpenAI GPT、Google Gemini、xAI Grok、MiniMax、华为云 MaaS、蚂蚁数科 MaaS（零消耗自动测活）和自定义手动记录。
  - 自动统计本机对话日志的今日 / 本月 / 本年 Token 消耗量并按自定义单价与汇率折合人民币。
- **代理与网络掉线日志查询**
  - 自动归类 `PROXY_DOWN`、`TIMEOUT`、`GOOGLE_BLOCKED`、`TLS_ERROR`、`DNS_ERROR`、`NET_RESET`、`HTTP_4xx/5xx` 与 `RECOVERED`（含断线耗时），支持级别筛选、关键词检索与导出 CSV。
- **桌面悬浮提示板 & 8 秒贴边变身安卓小绿人**
  - 双缓冲 + 离屏位图零闪烁渲染，静止 8 秒经三次缓出动画变身纯白圆眼安卓小绿人贴边偷看；肚子显示实时延迟，底部实时显示并发任务进度（`● N个进行中...` / `✓ 全部完成`）。
