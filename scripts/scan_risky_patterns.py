#!/usr/bin/env python3
"""跨 JS/TS/Python 的危险模式静态扫描器。

按严重度分级输出，可作为 CI 门禁。不是完整的 SAST，而是把
"写错一次就是漏洞" 的高频模式挡在 review 之前。

用法:
    python3 scan_risky_patterns.py <项目根目录>
    python3 scan_risky_patterns.py . --severity high --json
    python3 scan_risky_patterns.py . --fail-on high     # CI 用，有高危则退出码 1
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

SEVERITY_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}
SEVERITY_LABEL = {"critical": "CRITICAL", "high": "HIGH", "medium": "MED", "low": "LOW"}

SKIP_DIRS = {
    ".git", "node_modules", ".venv", "venv", "env", "__pycache__",
    "dist", "build", ".next", ".nuxt", "coverage", ".mypy_cache",
    ".pytest_cache", ".ruff_cache", ".tox", "vendor", ".idea", ".vscode",
}

JS_EXT = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}
PY_EXT = {".py"}
GO_EXT = {".go"}
CFG_EXT = {".yml", ".yaml", ".json", ".toml", ".ini", ".conf", ".sh", ".env"}
# 无扩展名但含配置的文件（Dockerfile 等），按 CFG 处理
FILENAME_EXTRA = {"dockerfile", "makefile", "procfile"}

# (规则名, 严重度, 适用扩展名, 正则, 说明, 修复建议)
RULES: list[tuple[str, str, set[str], str, str, str]] = [
    # ---- 前端 XSS ----
    ("js.dangerous-html", "high", JS_EXT,
     r"dangerouslySetInnerHTML",
     "直接注入 HTML，模型/用户内容由此进入 DOM",
     "改用 react-markdown + rehype-sanitize，或 DOMPurify 白名单"),
    ("js.innerhtml", "medium", JS_EXT,
     r"\.innerHTML\s*=",
     "innerHTML 赋值绕过 React 转义",
     "改用 textContent 或经 DOMPurify.sanitize"),
    ("js.eval", "high", JS_EXT,
     r"\beval\s*\(|new\s+Function\s*\(",
     "动态执行字符串",
     "禁止；需要解析用 JSON.parse 或显式解析器"),
    ("js.token-localstorage", "medium", JS_EXT,
     r"localStorage\.(set|get)Item\s*\([^)]*(token|jwt|session|auth)",
     "凭证存 localStorage，XSS 可直接窃取",
     "改用 httpOnly Cookie"),
    ("js.public-env-secret", "critical", JS_EXT | {".env"},
     r"(VITE_|NEXT_PUBLIC_|REACT_APP_)[A-Z0-9_]*(KEY|SECRET|TOKEN|PASSWORD)",
     "带公开前缀的密钥变量会被打进浏览器 bundle",
     "密钥只放服务端，改名去掉公开前缀"),

    # ---- 网关配置 ----
    ("js.cors-open", "high", JS_EXT,
     r"origin\s*:\s*(true|\*)|cors\s*\(\s*\)",
     "CORS 放开任意来源",
     "改为显式域名白名单；credentials 与通配 origin 不可共存"),
    ("js.tls-verify-off", "high", JS_EXT,
     r"rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0",
     "关闭 TLS 证书校验",
     "生产环境必须开启校验，自签证书走 CA 注入"),
    ("js.static-dotdot", "medium", JS_EXT,
     r"express\.static\s*\([^)]*(__dirname|process\.cwd\(\))",
     "静态目录覆盖项目根，可能暴露源码与 .env",
     "只暴露构建产物目录"),
    ("js.cmd-injection", "high", JS_EXT,
     r"(exec|execSync)\s*\(\s*[`'\"][^`'\"]*\$\{",
     "拼接用户输入执行 shell 命令",
     "改用 execFile/spawn 传数组参数"),

    # ---- Python 注入与反序列化 ----
    ("py.shell-true", "high", PY_EXT,
     r"shell\s*=\s*True",
     "shell=True 允许命令注入",
     "改 shell=False 并用列表传参"),
    ("py.os-system", "high", PY_EXT,
     r"\bos\.system\s*\(",
     "os.system 直接进 shell",
     "改用 subprocess.run([...], shell=False)"),
    ("py.pickle", "high", PY_EXT,
     r"pickle\.loads?\s*\(|cPickle\.loads?\s*\(",
     "反序列化外部数据可导致 RCE",
     "只接受 JSON；确需 pickle 则签名校验来源"),
    ("py.yaml-unsafe", "medium", PY_EXT,
     r"yaml\.load\s*\(",
     "yaml.load 默认构造任意对象（PyYAML<6）",
     "改 yaml.safe_load"),
    ("py.eval", "high", PY_EXT,
     r"\b(eval|exec)\s*\(",
     "动态执行字符串",
     "禁止；改用显式分支或白名单映射"),
    ("py.dynamic-import-tool", "high", PY_EXT,
     r"(getattr|__import__|import_module)\s*\([^)]*(tool|name|action)",
     "按模型给出的名字动态解析工具，等于 RCE 入口",
     "改用固定字典 TOOLS = {...}"),
    ("py.sql-fstring", "high", PY_EXT,
     r"(f['\"][^'\"]*(SELECT|INSERT|UPDATE|DELETE|WHERE)[^'\"]*\{|"
     r"\.format\([^)]*\).*(SELECT|INSERT|UPDATE|DELETE))",
     "SQL 字符串拼接",
     "改参数化查询 $1/:name"),
    ("py.sql-text-fstring", "high", PY_EXT,
     r"text\s*\(\s*f['\"]",
     "SQLAlchemy text() 内拼接",
     "改 text(\"... :id\") + 参数字典"),

    # ---- 网络请求 ----
    ("py.tls-verify-off", "high", PY_EXT,
     r"verify\s*=\s*False",
     "关闭 TLS 证书校验",
     "生产环境必须开启"),
    ("py.redirect-follow", "medium", PY_EXT,
     r"(follow_redirects|allow_redirects)\s*=\s*True",
     "自动跟随重定向，SSRF 逐跳校验失效",
     "改 False 并手动逐跳复检 host"),
    ("py.jwt-no-alg", "medium", PY_EXT,
     r"jwt\.decode\s*\(",
     "检查是否显式指定 algorithms 白名单",
     "必须传 algorithms=[\"RS256\"]，不得含 none"),

    # ---- 文件与路径 ----
    ("py.tempfile-mktemp", "low", PY_EXT,
     r"tempfile\.mktemp\s*\(",
     "mktemp 存在竞态",
     "改用 tempfile.mkstemp / NamedTemporaryFile"),
    ("py.open-concat", "low", PY_EXT,
     r"open\s*\(\s*(os\.path\.join\s*\(|\w+\s*\+)",
     "路径拼接未规范化，可能穿越",
     "resolve() 后校验 is_relative_to(base)"),

    # ---- Go ----
    ("go.shell-exec", "high", GO_EXT,
     r"exec\.Command(Context)?\s*\([^)]*\"(/bin/)?(ba)?sh\"\s*,\s*\"-c\"",
     "经 shell 执行命令，命令注入直接生效",
     "改 exec.CommandContext(ctx, bin, args...)，参数分传"),
    ("go.tls-insecure", "high", GO_EXT,
     r"InsecureSkipVerify\s*:\s*true",
     "关闭 TLS 证书校验",
     "生产必须开启；测试用 httptest 的证书"),
    ("go.tls-old-version", "medium", GO_EXT,
     r"MinVersion\s*:\s*tls\.VersionTLS1[01]\b",
     "允许 TLS 1.0/1.1",
     "设 tls.VersionTLS12 或更高"),
    ("go.template-unescape", "high", GO_EXT,
     r"template\.(HTML|JS|URL|HTMLAttr|Srcset)\s*\(",
     "显式关闭模板转义，等价于白名单外的 XSS",
     "先过 bluemonday 再转换，或改用结构化数据"),
    ("go.text-template", "medium", GO_EXT,
     r"\"text/template\"",
     "text/template 不转义，用于 HTML 即 XSS",
     "渲染 HTML 必须用 html/template"),
    ("go.sql-sprintf", "high", GO_EXT,
     r"fmt\.Sprintf\s*\(\s*\"[^\"]*(SELECT|INSERT|UPDATE|DELETE|WHERE)",
     "SQL 字符串拼接",
     "改占位符 $1/? 传参"),
    ("go.sql-concat", "high", GO_EXT,
     r"\"[^\"]*(SELECT|INSERT|UPDATE|DELETE)[^\"]*\"\s*\+",
     "SQL 字符串拼接",
     "改占位符 $1/? 传参"),
    ("go.jwt-no-validmethods", "medium", GO_EXT,
     r"jwt\.(ParseWithClaims|Parse)\s*\(",
     "未锁定签名算法，存在算法混淆风险",
     "必须加 jwt.WithValidMethods([]string{\"RS256\"})"),
    ("go.jwt-unverified", "high", GO_EXT,
     r"ParseUnverified",
     "未校验签名即取 claims",
     "仅可用于选 key，之后必须完整校验"),
    ("go.cors-wildcard", "high", GO_EXT,
     r"AllowOrigins\s*:\s*\[\]string\{?\s*\"\*\"|Access-Control-Allow-Origin\"\s*,\s*\"\*\"",
     "CORS 通配来源，配合 credentials 即任意站点可读",
     "改为显式域名白名单"),
    ("go.weak-hash", "medium", GO_EXT,
     r"md5\.New\s*\(\s*\)|sha1\.New\s*\(\s*\)",
     "MD5/SHA1 不适合口令与签名",
     "口令用 bcrypt/argon2id，签名用 SHA-256 及以上"),
    ("go.math-rand", "low", GO_EXT,
     r"\"math/rand\"",
     "math/rand 可预测，不得用于令牌/nonce",
     "改 crypto/rand"),
    ("go.gob-decode", "medium", GO_EXT,
     r"gob\.NewDecoder\s*\(",
     "gob 反序列化可触发类型混淆与资源耗尽",
     "对外接口只收 JSON"),
    ("go.path-join-user", "low", GO_EXT,
     r"filepath\.Join\s*\([^)]*(r\.URL|req\.|r\.FormValue|r\.PathValue|params\[)",
     "拼接用户输入构造路径，可能穿越",
     "Abs+Rel 校验前缀，参考 SafeJoin"),
    ("go.server-no-timeout", "medium", GO_EXT,
     r"&http\.Server\{",
     "http.Server 缺少 ReadHeaderTimeout，易被 slowloris 拖死",
     "必设 ReadHeaderTimeout/ReadTimeout/IdleTimeout"),
    ("go.error-leak", "low", GO_EXT,
     r"http\.Error\w*\([^)]*err\.Error\(\)",
     "把内部错误文本返回给客户端",
     "返回固定文案，细节只进日志"),
    ("go.pprof", "medium", GO_EXT,
     r"\"net/http/pprof\"",
     "pprof 暴露运行时信息与性能端点",
     "不要挂公网 mux，或加鉴权与独立端口"),

    # ---- 密钥 ----
    ("secret.openai-key", "critical", JS_EXT | PY_EXT | GO_EXT | CFG_EXT,
     r"sk-[A-Za-z0-9_\-]{20,}",
     "疑似硬编码模型 API Key",
     "立刻轮换并移出仓库；改为密钥管理服务"),
    ("secret.aws-key", "critical", JS_EXT | PY_EXT | GO_EXT | CFG_EXT,
     r"\bAKIA[0-9A-Z]{16}\b",
     "疑似硬编码 AWS Access Key",
     "立刻轮换，改用 IAM Role"),
    ("secret.private-key", "critical", JS_EXT | PY_EXT | GO_EXT | CFG_EXT,
     r"-----BEGIN\s+(RSA|EC|OPENSSH|PGP)?\s*PRIVATE KEY-----",
     "私钥入库",
     "移出仓库并轮换，改用 KMS/Secret Manager"),
    ("secret.assignment", "medium", PY_EXT | GO_EXT | CFG_EXT,
     r"(?i)(password|passwd|secret|api_key|apikey|access_token)\s*[:=]\s*['\"][^'\"\s]{8,}['\"]",
     "疑似硬编码凭证",
     "改用环境变量/密钥服务；确认非测试占位值"),

    # ---- 部署 ----
    ("deploy.privileged", "high", CFG_EXT,
     r"privileged\s*:\s*true|--privileged",
     "容器特权模式，沙箱隔离失效",
     "去掉 privileged，按需能力单独 --cap-add"),
    ("deploy.host-network", "medium", CFG_EXT,
     r"network_mode\s*:\s*host|--net(work)?[= ]host",
     "共享宿主网络，内网可达",
     "代码执行沙箱必须 --network=none"),
    ("deploy.docker-sock", "high", CFG_EXT,
     r"/var/run/docker\.sock",
     "挂载 docker socket 等于宿主 root",
     "移除；需要容器管理走受控 API"),
]


ALL_EXTS = JS_EXT | PY_EXT | GO_EXT | CFG_EXT
PLACEHOLDERS = {"changeme", "password", "secret", "your-key-here", "xxx", "dummy", "test"}


def iter_files(root: Path, self_path: Path):
    """单次遍历，避免同一文件被多个扩展名分组重复处理。"""
    for p in root.rglob("*"):
        if not p.is_file() or p.resolve() == self_path:
            continue
        if any(part in SKIP_DIRS for part in p.parts):
            continue
        name = p.name.lower()
        if p.suffix in ALL_EXTS or name.startswith(".env") or name in FILENAME_EXTRA:
            yield p


def literal_window(lines: list[str], idx: int, max_lines: int = 40) -> str:
    """从第 idx 行（1-based）收集到复合字面量闭合为止。

    避免固定行数窗口越界到下一个函数，造成漏报。
    """
    depth = 0
    out: list[str] = []
    for line in lines[idx - 1: idx - 1 + max_lines]:
        out.append(line)
        depth += line.count("{") - line.count("}")
        if depth <= 0:
            break
    return " ".join(out)


def rule_applies(f: Path, exts: set[str]) -> bool:
    if f.suffix in exts:
        return True
    name = f.name.lower()
    if name.startswith(".env"):
        return ".env" in exts
    if name in FILENAME_EXTRA:
        return ".yml" in exts          # Dockerfile 等按 CFG 规则集处理
    return False


def scan(root: Path, min_severity: str) -> list[dict]:
    self_path = Path(__file__).resolve()
    floor = SEVERITY_ORDER[min_severity]
    findings: list[dict] = []
    seen: set[tuple[str, str, int, int]] = set()

    for f in iter_files(root, self_path):
        try:
            lines = f.read_text(encoding="utf-8", errors="ignore").splitlines()
        except OSError:
            continue
        rel = str(f.relative_to(root))

        for idx, line in enumerate(lines, start=1):
            if len(line) > 4000:
                continue
            window = " ".join(lines[idx - 1:idx + 5])     # 看紧跟的几行
            for rule, sev, exts, pattern, msg, hint in RULES:
                if SEVERITY_ORDER[sev] < floor or not rule_applies(f, exts):
                    continue
                m = re.search(pattern, line)
                if not m:
                    continue
                if rule == "py.yaml-unsafe" and "SafeLoader" in window:
                    continue
                if rule == "py.jwt-no-alg" and "algorithms" in window:
                    continue
                if rule == "go.jwt-no-validmethods" and "WithValidMethods" in window:
                    continue
                if rule == "go.server-no-timeout" and "ReadHeaderTimeout" in literal_window(lines, idx):
                    continue
                if rule == "secret.assignment":
                    val = re.split(r"[:=]", m.group(0))[-1].strip().strip("'\"")
                    if val.lower() in PLACEHOLDERS:
                        continue
                key = (rule, rel, idx, m.start())
                if key in seen:
                    continue
                seen.add(key)
                findings.append({
                    "rule": rule,
                    "severity": sev,
                    "file": rel,
                    "line": idx,
                    "column": m.start() + 1,
                    "message": msg,
                    "hint": hint,
                    "snippet": line.strip()[:180],
                })

    findings.sort(key=lambda x: (-SEVERITY_ORDER[x["severity"]], x["file"], x["line"]))
    return findings


def print_report(root: Path, findings: list[dict]) -> None:
    print(f"\n扫描目标: {root}")
    if not findings:
        print("未发现已知危险模式。仍需依赖审计与 DAST 覆盖。\n")
        return

    counts: dict[str, int] = {}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    summary = "  ".join(
        f"{SEVERITY_LABEL[s]}={counts[s]}" for s in SEVERITY_ORDER if s in counts
    )
    print(f"共 {len(findings)} 处  ({summary})\n")

    for f in findings:
        print(f"[{SEVERITY_LABEL[f['severity']]}] {f['file']}:{f['line']}  {f['rule']}")
        print(f"    {f['message']}")
        print(f"    > {f['snippet']}")
        print(f"    → {f['hint']}\n")


def main() -> int:
    ap = argparse.ArgumentParser(description="跨语言危险模式扫描")
    ap.add_argument("root", nargs="?", default=".", help="项目根目录")
    ap.add_argument("--severity", default="low",
                    choices=list(SEVERITY_ORDER), help="最低报告级别")
    ap.add_argument("--json", action="store_true", help="输出 JSON")
    ap.add_argument("--fail-on", default=None, choices=list(SEVERITY_ORDER),
                    help="达到该级别即返回退出码 1")
    args = ap.parse_args()

    root = Path(args.root).resolve()
    if not root.is_dir():
        print(f"目录不存在: {root}", file=sys.stderr)
        return 2

    findings = scan(root, args.severity)

    if args.json:
        print(json.dumps({"root": str(root), "findings": findings}, ensure_ascii=False, indent=2))
    else:
        print_report(root, findings)

    if args.fail_on:
        floor = SEVERITY_ORDER[args.fail_on]
        if any(SEVERITY_ORDER[f["severity"]] >= floor for f in findings):
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
