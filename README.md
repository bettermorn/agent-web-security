# agent-web-security 产物文件说明

- 本文件说明目录下各产物是做什么的、何时生效。
- 合计 2425 行，扫描规则 46 条。

## 概览


| # | 类别       | 包含文件                         | 何时生效             |
| - | ---------- | -------------------------------- | -------------------- |
| 1 | 主控文件   | `CodeSecuritySKILL.md`           | 技能被触发时读       |
| 2 | 使用说明   | `CodeSecuritySkill-使用说明.md`  | 人阅读，不参与执行   |
| 3 | 分层规范   | `references/` 6 份               | 按任务涉及的层按需读 |
| 4 | 可执行工具 | `scripts/scan_risky_patterns.py` | 需要扫描时执行       |
| 5 | 基线模板   | `assets/` 3 份                   | 需要写安全代码时复制 |

按「谁读」划分：`CodeSecuritySKILL.md` 和 `references/` 是给 AI 的作业指导书，`CodeSecuritySkill-使用说明.md` 和 `assets/` 是给人用的，`scripts/` 是被执行的工具。

## 快速使用（Quick Start）

> 只想马上用起来，看完这一节就够。完整用法见技能目录里的 `SecuritySkill-使用说明.md`。

### 第 0 步：确认技能在位

```bash
SKILL=~/.workbuddy/skills/agent-web-security
ls $SKILL/CodeSecuritySKILL.md && python3 $SKILL/scripts/scan_risky_patterns.py --help | head -5
```

目录存在即可用，不需要安装依赖（纯标准库，Python 3.9+）。

> 下面命令假设在同一 shell 会话内执行（`$SKILL` 变量在会话内有效）。逐条单独粘贴时，把 `$SKILL` 换成 `~/.workbuddy/skills/agent-web-security` 即可。

### 第 1 步：一条命令摸底

```bash
# 扫当前项目，只看高危以上
python3 $SKILL/scripts/scan_risky_patterns.py . --severity high

# 机器可读，便于贴进工单或存档
python3 $SKILL/scripts/scan_risky_patterns.py . --json > sec.json
```

输出形如 `[HIGH] app/api/users.py:42  字符串拼接 SQL  →  改用参数化查询`，按 `文件:行` 直接定位，不用再猜。

### 第 2 步：一句话唤起技能

不用记命令，把需求说清楚就行，技能会按层只取相关规范：


| 你想做的事 | 这样说                                                                       |
| ---------- | ---------------------------------------------------------------------------- |
| 全量评审   | 「用 agent-web-security 评审 ./my-app，重点看 FastAPI 越权和 Markdown 渲染」 |
| 单点加固   | 「这段 Agent 工具调用有 SSRF 风险吗？帮我改成安全版本」                      |
| 要基线代码 | 「按规范给我一套 Express 安全中间件，会话存 Redis」                          |
| 接 CI      | 「把安全扫描加进 GitHub Actions，高危直接 fail」                             |
| 上线前自查 | 「按清单做一次上线前安全自查」                                               |

也可显式指定：输入 `/agent-web-security`，或说「用 agent-web-security 技能看这个项目」。

### 第 3 步：直接取基线模板

三个模板复制即用，**改配置后**再上生产：

```bash
cp $SKILL/assets/bff-security-base.js        ./src/middleware/security.js
cp $SKILL/assets/fastapi_security_base.py    ./app/security.py
cp $SKILL/assets/go_security_base.go         ./internal/security/security.go
```

### 第 4 步：CI 门禁一行接入

```yaml
- name: Security pattern scan
  run: python3 $HOME/.workbuddy/skills/agent-web-security/scripts/scan_risky_patterns.py . --severity high --fail-on high
```

退出码：`0` 通过（可放行）/ `1` 触发门禁（阻断合并）/ `2` 路径错误（要修流水线，别当成漏洞）。

### 三条最短路径


| 目标               | 最短做法                        | 耗时   |
| ------------------ | ------------------------------- | ------ |
| 知道项目有什么问题 | 第 1 步扫一遍，看 HIGH/CRITICAL | 1 分钟 |
| 把某个洞改对       | 第 2 步描述问题，拿 patch 片段  | 2 分钟 |
| 让团队不再写错     | 第 4 步接 CI + 第 3 步铺基线    | 半天   |

## 1. `CodeSecuritySKILL.md` — 总控入口（134 行）

技能的调度核心。

- `description` 字段决定什么需求会自动触发它；
- 正文提供四层信任模型、Step 0–5 工作流、攻击面判定表、反模式清单、资源索引；
- 刻意只写判断逻辑、不写具体代码，加载成本低，具体实现留给第 3 类按需取。

**它决定了「按什么顺序做、查哪些面、交付什么格式」。** Step 5 强制输出三件套：风险清单（含 `文件:行`）、可直接 patch 的代码、验证命令，避免给出「建议使用 helmet」这类没有落点的回答。

## 2. `CodeSecuritySkill-使用说明.md` — 人类文档（210 行）

给使用者看，**不参与 AI 的评审流程**（`CodeSecuritySkill.md` 里已注明这一点，防止被误当规范加载）。

内容包括：

- 三种触发方式：自动匹配 / 显式点名 / 斜杠命令，附触发关键词
- 三级加载机制：`description` → `CodeSecuritySkill.md` → 按需取资源
- 五个典型用法：全量评审 / 单点加固 / 取基线 / 跑扫描 / 接 CI
- 脚本参数表、退出码（`0` 正常 / `1` 触发门禁 / `2` 目录不存在）
- 使用前提与局限（扫描器不是完整 SAST）
- 维护与重新打包命令，含「打包前先清 `__pycache__`」这个坑

**它的作用是让人知道这套东西怎么调、边界在哪。**

## 3. `references/` — 六份分层规范（合计 1132 行）

按「前端 / 网关 / 后端 / Agent / 验证」拆开，避免一个问题把六份全灌进上下文：


| 文件                | 行数 | 覆盖内容                                                                                                                                                                     |
| ------------------- | ---: | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `react-frontend.md` |  134 | CSP、Markdown sanitize、流式输出解析时机、token 存放、开放重定向                                                                                                             |
| `node-bff.md`       |  174 | helmet/CORS/限流/Cookie/CSRF、内部票据、SSE 与 WebSocket 鉴权、静态资源与 sourcemap                                                                                          |
| `go-web.md`         |  301 | 服务器超时防 slowloris、`WithValidMethods` 锁 JWT 算法、`html/template` vs `text/template`、`SafeJoin`、`Dialer.Control` 做 SSRF、`exec.Command` 参数分传、Gin/Echo/chi 差异 |
| `fastapi-api.md`    |  168 | JWT 校验依赖、归属校验进 dependency、参数化查询、严格 schema、路径穿越、上传校验                                                                                             |
| `agent-runtime.md`  |  187 | **本技能的差异化部分**：提示注入、工具授权、SSRF、代码执行沙箱、多租户检索过滤、RAG 投毒、token 预算、审计日志、MCP 供应链                                                   |
| `verification.md`   |  168 | 依赖审计、SAST/DAST 命令、跨语言安全单测样例、上线检查表、修复优先级                                                                                                         |

## 4. `scripts/scan_risky_patterns.py` — 唯一的执行体（389 行）

46 条规则，覆盖 JS/TS/Python/Go/配置文件，输出「文件:行 + 说明 + 修复建议」并按严重度分级。

- 命中模式举例：`dangerouslySetInnerHTML`、`cors()` 裸配、`shell=True`、`exec.Command("sh","-c",…)`、`fmt.Sprintf` 拼 SQL、`template.HTML`、`ParseUnverified`、`InsecureSkipVerify`、`sk-` 硬编码
- 参数：`--severity` / `--json` / `--fail-on`，退出码 `0/1/2` 可做 CI 门禁
- 自动跳过 `node_modules`、`venv`、`dist` 等目录；跳过自身文件避免自指噪声

**它是把规范变成可验证事实的那一环**——没有它，评审结论只能靠肉眼。

## 5. `assets/` — 三份基线模板（合计 560 行）

复制后改配置即用，保证不同项目产出的安全代码风格一致：


| 文件                       | 行数 | 内含模块                                                                                                                |
| -------------------------- | ---: | ----------------------------------------------------------------------------------------------------------------------- |
| `bff-security-base.js`     |  114 | Express：安全头、CORS、双维度限流、会话加载、CSRF、内部票据签发与头清洗、统一错误处理                                   |
| `fastapi_security_base.py` |  173 | `Principal` 依赖、`owned_doc`、严格 Pydantic 模型、`SafeJoin`、SSRF 私网拦截与逐跳复检、工具授权 `dispatch`、上传校验   |
| `go_security_base.go`      |  273 | `JWTMiddleware`、`SafeJoin`、`SafeDialer`/`SafeClient`、`SafeCommand`、`MaxBytesReader`、`NewServer` 超时、常量时间比较 |

其中 `go_security_base.go` 已实测 `gofmt` 零改动、`go build` 编译通过。

## 附：一次评审中的协作顺序

```
CodeSecuritySkill.md 判定触发 → 四层信任模型画链路
  → references/ 按层取规范（前端 / 网关 / 后端 / Agent 各取一份）
  → scripts/scan_risky_patterns.py 扫出「文件:行」
  → assets/ 取对应模板生成 patch
  → verification.md 给回归命令与单测
  → SKILL.md Step 5 约束交付格式（风险清单 + 代码 + 验证）
```

当前状态：技能已通过 `quick_validate.py`；扫描器对自身目录零误报；Go 样例 16 处命中、JS/Python 样例 22 处命中，无回归。
