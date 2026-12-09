# 验证与上线检查

安全改动无法靠肉眼确认。以下命令应进 CI，能自动化的不要靠人工 review。

## 静态扫描

```bash
# 本技能自带的危险模式扫描，按严重度分级
python3 scripts/scan_risky_patterns.py . --severity high

# SAST
semgrep --config=auto --severity=ERROR .
bandit -r api/ -ll                      # Python
npx eslint . --max-warnings 0           # 依赖 react/no-danger、no-eval 规则
```

## 依赖审计

```bash
npm ci --ignore-scripts                 # 阻断 postinstall 任意脚本
npm audit --omit=dev --audit-level=high

pip-audit -r requirements.txt
pip install --require-hashes -r requirements.lock

trufflehog filesystem . --only-verified # 密钥泄漏
gitleaks detect --no-git
```

```bash
# Go
govulncheck ./...                       # 官方漏洞库，按可达性排序，优先修可达的
gosec -severity high ./...              # G401 弱哈希 / G304 路径穿越 / G402 TLS / G404 math/rand
go vet ./... && staticcheck ./...
```

`--ignore-scripts` 会让部分需要编译 native 模块的包失效，改用 `npm ci --ignore-scripts` 后再对白名单包单独 `npm rebuild <pkg>`。

## 动态扫描

```bash
docker run --rm -t ghcr.io/zaproxy/zaproxy:stable \
  zap-baseline.py -t https://staging.example.com -r zap.html

nuclei -u https://staging.example.com -severity high,critical
```

DAST 对 Agent 应用覆盖有限（它无法构造提示注入 payload），这部分靠下面的单测补。

## 必须写单测的关键处

这些地方写错一次就是漏洞，靠人记不住：

```python
def test_path_traversal_blocked():
    with pytest.raises(PermissionError):
        safe_path("/srv/files", "../../etc/passwd")

def test_ssrf_blocks_metadata():
    with pytest.raises(PermissionError):
        assert_public("169.254.169.254")

@pytest.mark.asyncio
async def test_tenant_isolation(client):
    a = await client.get("/docs/1", headers=auth("tenant-a"))
    b = await client.get("/docs/1", headers=auth("tenant-b"))
    assert b.status_code == 404          # 跨租户必须 404，不是 403 也不是 200

def test_jwt_rejects_none_alg(client):
    token = jwt.encode({"sub": "x"}, None, algorithm="none")
    assert client.get("/me", headers={"authorization": f"Bearer {token}"}).status_code == 401

def test_schema_rejects_extra_fields(client):
    assert client.post("/search", json={"q": "x", "is_admin": True}).status_code == 422

def test_tool_scope_denied():
    with pytest.raises(PermissionError):
        dispatch("run_python", {}, principal(scopes=["doc:read"]))
```

Go 侧同样要覆盖，`go test -race ./...` 一并跑：

```go
func TestSafeJoinRejectsTraversal(t *testing.T) {
	for _, name := range []string{"../../etc/passwd", "..%2f..%2fetc/passwd", "/etc/passwd"} {
		if _, err := SafeJoin("/srv/files", name); err == nil {
			t.Fatalf("traversal not blocked: %s", name)
		}
	}
}

func TestJWTRejectsNoneAlg(t *testing.T) {
	tok := jwt.NewWithClaims(jwt.SigningMethodNone, jwt.RegisteredClaims{Subject: "x"})
	raw, _ := tok.SignedString(jwt.UnsafeAllowNoneSignatureType)

	h := JWTMiddleware(testPubKey)(okHandler)
	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Set("Authorization", "Bearer "+raw)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("alg=none accepted, got %d", w.Code)
	}
}

func TestSSRFBlocksMetadata(t *testing.T) {
	if _, err := SafeClient.Get("http://169.254.169.254/latest/meta-data/"); err == nil {
		t.Fatal("metadata endpoint reachable")
	}
}
```

`TestJWTRejectsNoneAlg` 用 `jwt.UnsafeAllowNoneSignatureType` 构造恶意 token，是 Go 项目最容易被漏测的一条。

前端侧用 Playwright 断言 XSS 被拦截：注入 `<img src=x onerror="window.__xss=1">`，断言 `window.__xss` 为 undefined 且 DOM 中无对应元素。

## 上线检查表

**网络与配置**
- [ ] FastAPI 无公网入口，安全组只放行 Node 网段
- [ ] TLS 全链路，HSTS 已开启
- [ ] 生产关闭 `/docs`、`/redoc`、`--reload`、调试端点
- [ ] `.map` 未发布或已鉴权
- [ ] `.env` 不在 git 历史中（已泄漏则轮换，不是删除）

**认证**
- [ ] 会话 Cookie 具备 `httpOnly` / `Secure` / `SameSite`
- [ ] JWT `alg` 白名单，`aud`/`iss`/`exp` 均校验
- [ ] 登录限流按 IP + 账号双维度，失败锁定已生效
- [ ] 所有资源接口带 tenant 过滤与归属校验

**Agent**
- [ ] 工具清单固定，参数严格 schema，`extra=forbid`
- [ ] 高风险工具走人工确认，`approval_id` 绑定参数哈希
- [ ] 代码执行工具在无网、只读、非 root 沙箱内
- [ ] `read_url` 类工具判私网 + 逐跳复检
- [ ] 模型 key 仅在 FastAPI，前端 bundle 已确认无泄漏
- [ ] 单用户配额、并发上限、单轮超时已设

**可观测**
- [ ] 工具调用审计日志含 trace_id / user / tool / decision
- [ ] 异常信号（频繁 blocked host、跨租户探测）接告警
- [ ] 日志已脱敏，不含完整 token 与 prompt 明文

**Go 专项**（若使用 Go）
- [ ] `http.Server` 设了 `ReadHeaderTimeout`，请求体经 `MaxBytesReader`
- [ ] `jwt.Parse` 带 `WithValidMethods`，`ParseUnverified` 未用于取身份
- [ ] 渲染 HTML 用 `html/template`，无 `template.HTML(用户或模型内容)`
- [ ] `exec.Command` 未走 `sh -c`，子进程环境为白名单构造
- [ ] 出网客户端使用 `Dialer.Control` 校验，非字符串层判断
- [ ] `govulncheck` 与 `gosec` 已进 CI

**供应链**
- [ ] lockfile 已提交，CI 使用 `npm ci` / `--require-hashes`
- [ ] Dependabot/Renovate 已开启
- [ ] 镜像非 root、最小基础镜像、已扫 CVE

## 修复优先级

按「可利用性 × 影响」排序，不要按修复难度排序：

1. 密钥泄漏进前端 bundle / git — 立即轮换，几分钟内可被扫到
2. 越权与跨租户 — 直接数据泄漏
3. 提示注入导致的工具滥用 / SSRF — 内网横向
4. 存储型 XSS — 接管管理员会话
5. 依赖高危 CVE — 视是否可达
6. 缺失安全头 — 纵深防御缺口
