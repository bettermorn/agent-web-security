# SecuritySkill 使用说明

> 技能名：`agent-web-security`
> 适用技术栈：React + Node.js / Go 网关 + FastAPI + Python Agent
> 文档定位：**给人看的使用指南**。`SKILL.md` 是给 AI 读的作业指导书，本文说明如何调用它、如何复用其中的脚本与模板。

---

## 1. 这个技能是什么

它不是可执行程序，而是**被加载后改变 AI 工作方式的作业指导书**：规定先划信任边界再谈控制、按层定位修复位置、交付必须带可 patch 的代码和回归验证命令。

安装位置（用户级，跨项目可用）：

```
~/.workbuddy/skills/agent-web-security/
```

目录结构：

```
agent-web-security/
├── SKILL.md                          # 主文件：信任模型 + 5 步工作流 + 判定表 + 反模式
├── SecuritySkill-使用说明.md          # 本文
├── references/                       # 按需加载的详细规范
│   ├── react-frontend.md             # 前端渲染层
│   ├── node-bff.md                   # Node 网关层
│   ├── go-web.md                     # Go 网关 / 服务层
│   ├── fastapi-api.md                # FastAPI 后端层
│   ├── agent-runtime.md              # Agent / LLM 专项
│   └── verification.md               # 验证、单测、上线检查表
├── scripts/
│   └── scan_risky_patterns.py        # 跨语言危险模式扫描器（46 条规则）
└── assets/                            # 可直接复制的基线模板
    ├── bff-security-base.js
    ├── fastapi_security_base.py
    └── go_security_base.go
```

分发包：`~/.workbuddy/skills/agent-web-security.zip`


## 快速上手（Quick Start）

三步走完，五分钟内出第一个结果。参数、场景与局限的细节见后文。

### 第 1 步：扫一遍，看有没有硬伤

```bash
SKILL=~/.workbuddy/skills/agent-web-security
python3 $SKILL/scripts/scan_risky_patterns.py . --severity high
```

拿到形如 `[HIGH] app/api/users.py:42  字符串拼接 SQL  →  改用参数化查询` 的清单，按 `文件:行` 直接定位。完整参数与退出码见第 6 节。

目录存在即可用，纯标准库、无第三方依赖（Python 3.9+）。

### 第 2 步：把问题说清楚，让技能接手

不用记命令，一句话即可。技能会按层取规范，给出可 patch 的改法：

| 你想做的事 | 这样说 |
|---|---|
| 全量评审 | 用 agent-web-security 评审 ./my-app，重点看 FastAPI 越权和 Markdown 渲染 |
| 单点加固 | 这段 Agent 工具调用有 SSRF 风险吗？帮我改成安全版本 |
| 要基线代码 | 按规范给我一套 Express 安全中间件，会话存 Redis |
| 接 CI | 把安全扫描加进 GitHub Actions，高危直接 fail |
| 上线前自查 | 按清单做一次上线前安全自查 |

五种用法展开见第 5 节，三种唤起方式（自动匹配 / 显式点名 / 斜杠命令）见第 2 节。

### 第 3 步：把基线铺进项目

```bash
cp $SKILL/assets/bff-security-base.js        ./src/middleware/security.js
cp $SKILL/assets/fastapi_security_base.py    ./app/security.py
cp $SKILL/assets/go_security_base.go         ./internal/security/security.go
```

模板是**基线不是终点**：白名单域名、限流阈值、密钥路径、租户字段名都要按项目实际改。

### 最短路径

| 目标 | 做法 | 耗时 |
|---|---|---|
| 知道项目有什么问题 | 第 1 步扫一遍，看 HIGH / CRITICAL | 1 分钟 |
| 把某个洞改对 | 第 2 步描述问题，拿 patch 片段 | 2 分钟 |
| 让团队不再写错 | 第 3 步铺基线 + 接入 CI 门禁（见第 5 节 E） | 半天 |

> 上述命令假设在同一 shell 会话内执行（`$SKILL` 变量在会话内有效）。逐条单独粘贴到新终端时，把 `$SKILL` 换成 `~/.workbuddy/skills/agent-web-security`。

---

## 2. 三种触发方式

### 2.1 自动匹配（最常用）

无需点名。当需求命中 `description` 中的场景时自动加载：

```
帮我评审一下这个 React + FastAPI 项目有没有安全漏洞
Agent 能读到别的租户的数据，帮我查一下原因
这个接口的 XSS 怎么防
Go 网关的 JWT 校验写得对不对
上线前做一次安全自查
```

触发关键词：Web 安全、XSS / CSRF / SSRF / SQL 注入 / 命令注入 / 越权、安全加固、安全评审、渗透整改、合规自查、Go / Gin / Echo 安全、LLM 应用安全、prompt injection、Agent 工具权限。

### 2.2 显式点名

```
用 agent-web-security 技能帮我看这个项目
```

### 2.3 斜杠命令

```
/agent-web-security
```

第一种最自然；后两种适合需要确定性时（例如只想确认「这次是不是按规范走的」）。

---

## 3. 加载后按三级顺序取材料

理解这一点，就能判断回答会不会跑偏：

| 级别 | 内容 | 体量 | 作用 |
|---|---|---|---|
| 第 1 级 | `description` | 约 100 字，常驻 | 决定「要不要用这个技能」 |
| 第 2 级 | `SKILL.md` 正文 | 约 3K 字，触发时读 | 决定「按什么流程做、查哪些面」 |
| 第 3 级 | `references/` `scripts/` `assets/` | 按需取 | 提供具体代码、命令、模板 |

`SKILL.md` 刻意只放**判断逻辑**（信任模型、工作流、判定表、反模式），具体代码全部推到 `references/`。所以问「怎么防 XSS」只会读 `react-frontend.md` 一节；问「Go 的 SSRF」只读 `go-web.md`。不会为单个问题把六份文档全灌进上下文。

---

## 4. SKILL.md 各部分的作用

| 部分 | 作用 | 加载后拿它做什么 |
|---|---|---|
| 触发场景 | 边界声明 | 判断本次任务是否在射程内 |
| 四个信任等级表 | 组织框架 | 先画请求链路，找信任等级画错的地方 |
| 工作流 Step 0–5 | 执行顺序 | 摸架构 → 划边界 → 分层加固 → Agent 专项 → 验证 → 交付 |
| 攻击面判定表 | 索引 | 从「症状」反查「控制点」，定位改哪个文件 |
| 反模式清单 | 硬否决 | 见到这类写法直接判缺陷，不讨论 |

**Step 5 交付格式**值得单独注意：它强制输出三件套——风险清单（含 `文件:行`）、可直接 patch 的代码、验证命令。目的是避免出现「建议使用 helmet」这种没有落点的回答。

---

## 5. 五个可直接复制的用法

### A. 全量评审

```
用 agent-web-security 评审 ./my-app，重点看 FastAPI 的越权和服务端 Markdown 渲染
```

产出：按严重度排序的风险清单 + patch 片段 + 回归命令。

### B. 单点加固

```
我这段 Agent 工具调用有 SSRF 风险吗？帮我改成安全版本
```

按需读 `agent-runtime.md` 第 3 节 + `go-web.md` 第 7 节，给出对照改法。

### C. 取基线代码

```
按规范给我一套 Express 安全中间件，我项目用 Redis 存会话
```

从 `assets/bff-security-base.js` 取模板修改，而非现场重写一份风格不一致的。

### D. 跑静态扫描

```
扫一下这个项目有哪些高危写法
```

### E. 接入 CI

```
把安全扫描加进 GitHub Actions，高危就直接 fail
```

用 `--fail-on high`，退出码非 0 即阻断流水线。

---

## 6. 脚本与模板的直接用法

技能装在用户级目录，任何项目都能调用：

```bash
SKILL=~/.workbuddy/skills/agent-web-security

# 全量扫描
python3 $SKILL/scripts/scan_risky_patterns.py ./my-app

# 只看高危以上
python3 $SKILL/scripts/scan_risky_patterns.py . --severity high

# CI 门禁：有高危则退出码 1
python3 $SKILL/scripts/scan_risky_patterns.py . --severity high --fail-on high

# 机器可读输出
python3 $SKILL/scripts/scan_risky_patterns.py . --json > sec.json
```

参数说明：

| 参数 | 说明 |
|---|---|
| `--severity` | 最低报告级别，可选 `low` / `medium` / `high` / `critical`，默认 `low` |
| `--json` | 输出 JSON，便于入库或二次处理 |
| `--fail-on` | 达到该级别即返回退出码 1 |
| 退出码 | `0` 正常、`1` 触发门禁、`2` 目录不存在 |

覆盖语言：JS / TS / JSX / TSX、Python、Go、`.yml` / `.toml` / `.ini` / `.sh` / `.env` / Dockerfile。自动跳过 `node_modules`、`venv`、`dist`、`build` 等目录。

三个基线模板复制即用，**须改配置后再上生产**：

| 文件 | 用途 |
|---|---|
| `assets/bff-security-base.js` | Express：响应头 / CORS / 限流 / Cookie / CSRF / 内部票据 |
| `assets/fastapi_security_base.py` | FastAPI：JWT / 归属校验 / 参数化 / 路径穿越 / SSRF / 工具授权 |
| `assets/go_security_base.go` | Go：响应头 / CORS / 限流 / JWT / SafeJoin / SafeClient / SafeCommand / Server 超时 |

---

## 7. 使用前提与局限

1. **项目文件必须可读。** 看不到代码就只能给通用建议，价值降一档。给路径、报错信息或关键片段都可以。
2. **不会自动改文件。** 技能输出的是 patch 片段和改法说明，落盘需要确认——评审类任务默认不动代码。
3. **扫描器不是完整 SAST。** 46 条规则覆盖的是「写错一次就是漏洞」的高频模式，抓不到业务逻辑漏洞（例如权限模型本身设计错了）。这类问题靠人工走流程，配合 `references/verification.md` 里的 semgrep / gosec / govulncheck / bandit / DAST。
4. **模板是基线不是终点。** 白名单域名、密钥路径、限流阈值、租户字段名都需要按项目实际调整。

---

## 8. 维护与更新

修改 `SKILL.md` 或任一资源后，重新校验并打包：

```bash
cd /Applications/WorkBuddy.app/Contents/Resources/app.asar.unpacked/resources/plugins/workbuddy-builtin/skills/skill-creator

python3 scripts/quick_validate.py ~/.workbuddy/skills/agent-web-security
python3 scripts/package_skill.py ~/.workbuddy/skills/agent-web-security ~/.workbuddy/skills
```

注意：打包脚本会纳入目录下所有文件，提交前清理 `__pycache__`、`*.pyc` 等临时产物。

若要扩展新语言或新攻击面，按同一模式增补三处：
`references/` 加一层规范 → `scripts/scan_risky_patterns.py` 加规则与扩展名 → `assets/` 加基线模板，最后同步 `SKILL.md` 的分层表、攻击面表、反模式清单和资源索引。
