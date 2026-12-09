---
name: agent-web-security
description: React + Node.js/Go + FastAPI + Python Agent 全栈 Web 应用的安全加固规范与代码级实现指南。用于安全评审、上线前加固、漏洞修复，以及 LLM/Agent 特性风险评估（提示注入、工具沙箱逃逸、SSRF、多租户数据串号、模型密钥泄漏）与安全基线代码生成（CSP、CSRF、JWT 校验、参数化查询、模板转义、Markdown sanitize、工具授权）。当任务涉及 Web 安全、XSS/CSRF/SSRF/SQL 注入/命令注入/越权、安全加固、安全评审、渗透整改、合规自查、Go/Gin/Echo 安全、LLM 应用安全、prompt injection、Agent 工具权限时使用。
agent_created: true
---

# Agent Web Security

## 用途

为「React 前端 + Node.js 或 Go 网关 + FastAPI 后端 + Python Agent 运行时」这一组合提供分层、可落地的安全方案。语言换了，信任边界不变：核心不是罗列漏洞名词，而是先划清「谁可以信任什么」，再把每一条控制落到具体文件和代码位置。

## 触发场景

- 对该技术栈项目做安全评审、上线前加固、渗透测试整改
- 用户问「怎么防 XSS / CSRF / SSRF / SQL 注入 / 越权 / 暴力破解」
- 项目含 LLM Agent、工具调用、RAG 检索，需要评估提示注入与工具滥用风险
- 需要产出安全中间件、鉴权依赖、校验 schema、模板转义、sanitize 配置等基线代码
- 项目以 Go 实现网关或下游服务（Gin / Echo / chi / net/http）
- 排查「模型能读到别的租户数据」「Agent 能访问内网」「密钥被打进前端包」类问题

## 心智模型：四个信任等级

先确定每一层「能信任什么」，再谈控制。绝大多数真实漏洞来自信任等级画错。

| 层 | 信任等级 | 职责 | 不该做的事 |
|---|---|---|---|
| 浏览器 / React | 完全不可信 | 渲染、交互 | 不得存密钥、不得作为权限判断依据、不得直连模型 API |
| 网关（Node 或 Go） | 唯一公网入口 | 会话、CSRF、限流、静态资源、SSE 代理 | 不做业务判权、不持有业务密钥 |
| FastAPI | 内网，只信内部票据 | 鉴权、校验、业务、Agent 编排 | 不得暴露公网、不得信任透传的用户头 |
| 工具 / 沙箱 / 外部网络 | 最不可信执行体 | 受控执行 | 不得继承进程环境、不得直连内网 |

三条反直觉原则，评审时优先检查：

1. **LLM 输出等于用户提交的 HTML 和指令。** Markdown 渲染器是真实 XSS 入口，模型文本不得进入任何执行路径。
2. **模型从网页/文件/邮件读到的内容是数据，不是命令。** 间接提示注入不需要攻击者登录你的系统。
3. **每加一个工具，就是给模型开了一个新端口。** 工具集合即攻击面，权限按最小集给。

## 工作流

### Step 0 — 摸清架构

读 `package.json`、`requirements.txt`/`pyproject.toml`、路由入口、`docker-compose.yml`、`.env.example`，确认：公网暴露面有几个、Node 与 FastAPI 如何互认、模型密钥在哪、工具清单是什么、是否多租户。

### Step 1 — 划边界

列出请求链路 `浏览器 → Node → FastAPI → 工具 → 外部`，为每段标注「认证方式 + 数据校验点」。这一段链路里任何一跳缺失校验，就是评审要写进报告的洞。

### Step 2 — 三个平面加固

按层落到代码，细节见 references：

| 平面 | 参考文件 | 关键控制 |
|---|---|---|
| 前端 | `references/react-frontend.md` | CSP、禁 `dangerouslySetInnerHTML`、Markdown sanitize、链接协议白名单、token 不落 localStorage |
| 网关（Node） | `references/node-bff.md` | helmet、CORS 白名单、body 限长、限流、Cookie 三件套、CSRF、内部票据签发、头清洗 |
| 网关（Go） | `references/go-web.md` | 服务器超时、`WithValidMethods` 锁算法、`html/template`、Dial 层 SSRF、`exec` 参数分传、`DisallowUnknownFields` |
| 后端 | `references/fastapi-api.md` | 固定 alg 的 JWT 校验、归属校验依赖、参数化查询、严格 schema、路径穿越、错误不泄露 |

### Step 3 — Agent 专项

这是本技能与通用 Web 安全清单的差异所在，务必逐项过：`references/agent-runtime.md`

覆盖：间接提示注入的分区与门禁、工具 scope 与参数校验、SSRF 私网拦截、代码执行沙箱、多租户检索过滤、token 预算与限流、审计日志、MCP/插件供应链。

### Step 4 — 扫描与验证

```bash
python3 scripts/scan_risky_patterns.py <项目根目录>          # 危险模式静态扫描
python3 scripts/scan_risky_patterns.py <项目根目录> --json    # 机器可读，用于 CI
```

配合 `references/verification.md` 中的依赖审计、SAST、DAST 命令与单测清单。

### Step 5 — 交付格式

输出三部分，缺一不可：

1. **风险清单**：按严重度排序，每条写「攻击者怎么做 → 影响 → 对应文件:行 → 修复代码」。
2. **加固代码**：直接可 patch 的片段，而不是「建议使用 helmet」这类空话。
3. **回归验证**：说明改完用什么命令/单测证明已修复。

## 攻击面快速判定

| 攻击面 | 关键控制 | 代码落点 |
|---|---|---|
| XSS | CSP + 禁 danger + sanitize | React 渲染层 |
| CSRF | SameSite + 双提交 token + Origin 校验 | Node 中间件 |
| 越权 IDOR | 归属校验进依赖、查询条件带 tenant | FastAPI 依赖 |
| SQL / NoSQL 注入 | 参数化 + `.strict()` schema | 数据访问层 |
| SSRF | IP 私网判定 + 逐跳复检 + 出口白名单 | 工具层 |
| 命令注入 / RCE | `shell=False` / `exec.Command` 参数分传 + 容器沙箱 + rlimit | 工具层 |
| 模板 XSS（Go） | `html/template` 自动转义 + bluemonday，禁 `template.HTML` | 渲染层 |
| slowloris / 资源耗尽 | `ReadHeaderTimeout` + `MaxBytesReader` + 信号量 | 服务入口 |
| 提示注入 | 不可信内容分区 + JSON Schema 强制 + 人工确认 | Agent 编排 |
| 跨租户检索 | 服务端注入 `tenant_id` 过滤 | 向量库访问 |
| 暴力破解 | 登录限流 + 失败锁定 + 验证码 | 网关 |
| 密钥泄漏 | 密钥仅存 FastAPI，禁前端前缀变量 | 配置管理 |
| 供应链 | lockfile + `--ignore-scripts` + `pip-audit` | CI |

## 反模式（写代码时直接判定为缺陷）

- `dangerouslySetInnerHTML` 接模型输出、`skipHtml={false}`、未过 `rehype-sanitize` 的 Markdown
- `origin: true` / `cors()` 裸配、`credentials: true` + 通配 origin
- `jwt.decode(..., algorithms=` 缺省或含 `none`、不校验 `aud/iss`
- `shell=True`、`os.system`、`eval`、`new Function`、`pickle.loads` 处理外部数据
- `exec.Command("sh", "-c", 用户输入)`、`text/template` 渲染 HTML、`template.HTML(模型输出)`
- `jwt.Parse` 不加 `WithValidMethods`、`&http.Server{}` 不设 `ReadHeaderTimeout`、`DisallowUnknownFields` 缺席
- f-string 拼 SQL、`db.update(**req.json())` 直接铺开
- `follow_redirects=True` 抓用户给的 URL、不判私网 IP
- `tenant_id` 来自请求体而非服务端票据
- 模型输出文本被当命令执行、高风险工具无人工确认
- `VITE_`/`NEXT_PUBLIC_` 前缀放密钥、`.env` 进 git、`.map` 上生产
- 生产开启 `/docs`、`--reload`、把异常堆栈直接返回前端

## 资源

### references/
- `react-frontend.md` — 前端渲染层加固：CSP 指令集、Markdown 安全渲染、链接协议白名单、流式输出坑、ESLint 拦截
- `node-bff.md` — Node 网关层：helmet/CORS/限流/Cookie/CSRF、内部票据、头清洗、SSE 与 WebSocket 鉴权
- `go-web.md` — Go 网关/服务层：安全头、服务器超时、JWT 锁算法、注入、模板转义、Dial 层 SSRF、密码学、并发上限、框架差异
- `fastapi-api.md` — 后端层：JWT 校验依赖、归属校验、参数化查询、路径穿越、上传校验、错误处理
- `agent-runtime.md` — Agent 层：提示注入、工具授权、SSRF、沙箱、多租户、预算、审计
- `verification.md` — 验证：依赖审计、SAST/DAST、安全单测清单、上线检查表

### scripts/
- `scan_risky_patterns.py` — 跨 JS/TS/Go/Python 的危险模式扫描器（30+ 规则），按严重度分级输出，可用于 CI 门禁

### assets/
- `bff-security-base.js` — Express 安全基线中间件，复制后改配置即用
- `fastapi_security_base.py` — FastAPI 鉴权/校验/归属校验/安全抓取基线
- `go_security_base.go` — Go 安全中间件：响应头/CORS/限流/body 限制/JWT/路径/SSRF/命令/服务器超时

根目录下的 `SecuritySkill-使用说明.md` 是面向使用者的调用指南（触发方式、脚本参数、维护方式），不参与评审流程，无需加载。
