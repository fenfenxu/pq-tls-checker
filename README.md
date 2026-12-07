# 后量子 TLS 检测站（一期）

检测常见网站是否支持 **TLS 1.3 后量子混合密钥交换**（RFC 10024，主要是 `X25519MLKEM768`），并提供**浏览器自检**（读 Cloudflare `/cdn-cgi/trace` 的 `kex=`）。

一句话原理：**测的是密钥交换，不是证书。** 现在多数已支持的站点仍用 ECDSA P-256 / RSA 2048 证书。

预定公开域名：`https://pqtls.ganhai.cloud`（DNSPod + EdgeOne；绑域名需在控制台操作，本仓库不自动改 DNS）。

## 功能范围（一期）

1. 常见网站榜单（V2EX [t/1262612](https://www.v2ex.com/t/1262612) 18 站 + 少量补充）
2. 浏览器自检（浏览器直连 Cloudflare trace，不经本站转发）
3. 每日定时批测：Go `crypto/tls` 探测 → Edge Function 写 KV → 前端读 `/eo/results`
4. 「提交域名」只入次日队列，**不做即时扫描**

## 本地预览

```bash
# 1)（可选）重新跑种子探测
cd cloud-functions
go run ./cmd/pqscan -seeds ../public/data/seeds.json -out ../public/data/results.json -c 8

# 单域名
go run ./cmd/pqscan -host example.com -out /tmp/one.json

# 2) 静态站 + 本地 API mock
cd ..
node scripts/local-server.mjs
# 打开 http://127.0.0.1:8787/
```

浏览器自检：点页面按钮即可。CORS 实测 `https://www.cloudflare.com/cdn-cgi/trace` 返回 `access-control-allow-origin: *`。

判定规则：仅 offer 某一 group；**TLS 1.3 且协商 CurveID 精确匹配**才算支持；handshake failure 或落到 TLS 1.2 算不支持。

## 架构

| 组件 | 路径 | 作用 |
|------|------|------|
| 静态前端 | `public/` | 榜单、自检、提交表单 |
| 种子/结果 | `public/data/*.json` | 本地种子；云上 KV 优先 |
| Edge Functions | `functions/eo/*.js` | `results` / `submit` / `cron`（可读写 KV） |
| Cloud Functions (Go) | `cloud-functions/eo/probe.go` | 真实 TLS 探测 |
| 定时任务 | `edgeone.json` → `schedules` | 每天 03:15 Asia/Shanghai → `POST /eo/cron` |

说明：EdgeOne **KV 仅 Edge Functions 可用**，故 cron 在 JS 里调 `/api/probe`（Go）再写 KV。

### 免费套餐相关限制（查自官方文档，2026-11）

- Edge Functions：约 300 万次/月、300 万 ms CPU
- Cloud Functions：约 100 万次/月、5 万 GB-s、单次最长 120s（免费）
- KV：约 1GB；仅 Edge Functions
- schedules：最小间隔约一天

## 部署到 EdgeOne

### 1. 准备

- 已登录/注入 `EDGEONE_API_TOKEN`（或 `EDGEONE_PAGES_API_TOKEN`）
- 控制台创建 **Makers 直传** 项目，建议名 `pq-tls-checker`，区域选全球含中国大陆（`ganhai.cloud` 已备案）

### 2. 绑定 KV

1. 控制台 → KV → 建命名空间（如 `pqtls`）
2. 项目 → KV 存储 → 绑定，**变量名必须为 `pqtls_kv`**（与 `functions/eo/*.js` 一致）

### 3. 环境变量（可选）

- `CRON_SECRET`：若设置，则 `/eo/cron` 需要请求头 `x-cron-secret`（schedules 默认不带时请先别设，或改用平台支持的密钥注入方式）

### 4. 部署命令

**不要**直接 `makers deploy .` 上传含 `cloud-functions/pkg` 的源码树：EdgeOne Go Handler 模式会把非 `package handler` 的包编挂掉。请用脚本打扁平包：

```bash
# 勿把 token 打进日志
./scripts/deploy-edgeone.sh
```

脚本会：拷贝 `public/` + `functions/` + 把探测逻辑扁平进单个 `cloud-functions/api/probe.go` 后部署。

项目 ID 示例：`makers-eb5tqudufce0`（名称 `pq-tls-checker`）。

API 路径：
- Go 探测：`/api/probe`
- Edge Functions：`/eo/results`、`/eo/submit`、`/eo/cron`（避开与 Go `/api/*` 冲突）

### 5. DNS（需你本人确认后操作）

1. EdgeOne 项目 → 域名管理 → 添加 `pqtls.ganhai.cloud`
2. DNSPod：按控制台提示加所有权 TXT / CNAME（主机 `pqtls`，目标照抄控制台）
3. 申请免费 HTTPS 证书

**未得到明确指令前不要改生产 DNS。**

## 安全

- 只连 **443**
- 提交侧：域名格式校验；Go 探测前 DNS 解析并拒绝私网 / 链路本地 / 元数据 / CGNAT / `198.18.0.0/15`
- 提交限速（每 IP 约 1 分钟）
- UA：`pq-tls-checker/1.0 (+https://pqtls.ganhai.cloud; research scanner)`
- 结果带 `checked_at`（Asia/Shanghai）

## 目录

```
public/                 前端与种子 JSON
functions/eo/          Edge Functions
cloud-functions/        Go 探测与 /api/probe
scripts/local-server.mjs 本地预览
edgeone.json            输出目录、schedules、Go maxDuration
```

## License

公益检测小工具；按需使用。无额外授权声明。
