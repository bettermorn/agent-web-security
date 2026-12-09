# Go Web 应用加固

Go 常担任两种角色：替代 Node 做公网 BFF（Gin/Echo/chi/net/http），或作为 FastAPI 旁边的下游服务。信任模型不变——**是否暴露公网决定它必须做哪些控制**，与语言无关。

标准库能覆盖大部分需求，不是必须上框架。以下示例以 `net/http` 为准，框架差异在最后一节点明。

## 1. 安全响应头

```go
func SecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy",
			"default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "+
				"img-src 'self' data: https:; connect-src 'self'; object-src 'none'; "+
				"base-uri 'self'; frame-ancestors 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "strict-origin-when-cross-origin")
		h.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		h.Del("Server")
		next.ServeHTTP(w, r)
	})
}
```

`X-Frame-Options` 由 CSP 的 `frame-ancestors` 取代，两者同时给也不冲突。

## 2. 服务器超时：Go 默认值会让你被 slowloris 拖死

`http.ListenAndServe` 没有超时。必须显式构造：

```go
srv := &http.Server{
	Addr:              ":8080",
	Handler:           mux,
	ReadHeaderTimeout: 5 * time.Second,   // 关键：只给了这个才是真正防 slowloris
	ReadTimeout:       15 * time.Second,
	WriteTimeout:      60 * time.Second,  // SSE 端点单独置 0 并靠 context 控制
	IdleTimeout:       120 * time.Second,
	MaxHeaderBytes:    1 << 20,
}
```

同时限制请求体，否则一个大 POST 就能吃满内存：

```go
r.Body = http.MaxBytesReader(w, r.Body, 1<<20)   // 1MB
dec := json.NewDecoder(r.Body)
dec.DisallowUnknownFields()                       // 防 mass assignment
```

`DisallowUnknownFields` 是 Go 版的 `extra="forbid"`：不给它，客户端塞 `"is_admin": true` 就可能被直接写进结构体。

## 3. JWT：算法必须锁死

`golang-jwt` 默认会按 token 头里的 `alg` 选算法，不锁定就是算法混淆漏洞。

```go
var claims = &Claims{}

tok, err := jwt.ParseWithClaims(raw, claims,
	func(t *jwt.Token) (any, error) { return publicKey, nil },
	jwt.WithValidMethods([]string{"RS256"}),   // 必须
	jwt.WithAudience("agent-api"),
	jwt.WithIssuer("bff"),
	jwt.WithExpirationRequired(),
)
if err != nil || !tok.Valid {
	http.Error(w, "unauthorized", http.StatusUnauthorized)
	return
}
```

`ParseUnverified` 只能用于「先看 header 再决定 key」的场景，且之后必须重新完整校验；直接拿它取 claims 当身份用是严重漏洞。

## 4. 越权：中间件只做认证，归属校验必须在查询里

```go
func (s *Server) GetDoc(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r.Context())
	id := r.PathValue("id")       // Go 1.22+ 路由参数

	var doc Doc
	err := s.db.QueryRowContext(r.Context(),
		`SELECT id, title, owner_id FROM docs WHERE id = $1 AND tenant_id = $2`,
		id, p.Tenant,
	).Scan(&doc.ID, &doc.Title, &doc.OwnerID)

	switch {
	case errors.Is(err, sql.ErrNoRows), doc.OwnerID != p.Sub:
		http.NotFound(w, r)        // 统一 404，不泄露资源是否存在
		return
	case err != nil:
		s.log.Error("get doc", "err", err, "request_id", requestID(r))
		http.Error(w, "internal_error", http.StatusInternalServerError)
		return
	}
	writeJSON(w, doc)
}
```

`tenant_id` 必须进 SQL，不能查出来再在内存里比对——一旦漏比对就是跨租户泄漏。

## 5. 注入

| 注入面 | 错误写法 | 正确写法 |
|---|---|---|
| SQL | `fmt.Sprintf("... id='%s'", id)` | `$1` / `?` 占位符 + 参数 |
| 命令 | `exec.Command("sh", "-c", user)` | `exec.CommandContext(ctx, "bin", args...)` |
| 路径 | `filepath.Join(base, user)` | Abs + Rel 校验前缀 |
| 模板 | `text/template` 输出 HTML | `html/template`（自动转义） |
| 反序列化 | `gob.NewDecoder(r.Body).Decode(&v)` | 只收 JSON |

```go
// SQL：占位符，注意 pgx 用 $1，MySQL 用 ?
rows, err := s.db.QueryContext(ctx,
	`SELECT id, title FROM docs WHERE tenant_id = $1 AND title ILIKE $2 LIMIT $3`,
	p.Tenant, "%"+q+"%", limit)

// GORM 同样要求占位符：Where("id = ?", id)，绝不能 Where("id = " + id)
```

**列名不能参数化**，排序字段必须走白名单：

```go
var sortable = map[string]string{"created": "created_at", "title": "title"}

col, ok := sortable[r.URL.Query().Get("sort")]
if !ok {
	col = "created_at"
}
```

```go
// 路径穿越
func SafeJoin(base, name string) (string, error) {
	root, err := filepath.Abs(base)
	if err != nil {
		return "", err
	}
	target, err := filepath.Abs(filepath.Join(root, name))
	if err != nil {
		return "", err
	}
	rel, err := filepath.Rel(root, target)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", errors.New("path traversal")
	}
	return target, nil
}
```

```go
// 命令执行：参数分列传，环境变量白名单构造
cmd := exec.CommandContext(ctx, "python3", "-I", "-S", "runner.py")
cmd.Dir = workdir
cmd.Env = []string{"PATH=/usr/local/bin", "PYTHONHASHSEED=0"}
out, err := cmd.Output()
```

`exec.Command` 本身不经过 shell，所以 `exec.Command("git", "log", userInput)` 不会命令注入——**但 `exec.Command("sh", "-c", userInput)` 会**。这一条是 Go 项目里最常见的误判点：框架安全了，用法把安全还回去了。

## 6. 模板：`text/template` 就是 XSS

`html/template` 按上下文自动转义（HTML、属性、JS、URL），`text/template` 完全不转义。渲染任何 HTML 都必须用 `html/template`。

逃生舱 `template.HTML(...)`、`template.JS(...)`、`template.URL(...)` 是显式关闭转义，**对模型输出和用户输入一律禁用**。必须用时，先过 HTML sanitizer（如 `bluemonday`）：

```go
import "github.com/microcosm-cc/bluemonday"

var policy = bluemonday.UGCPolicy()   // 或自行白名单

tmpl.Execute(w, map[string]any{
	"Body": template.HTML(policy.Sanitize(modelOutput)),
})
```

Agent 应用的 Markdown 渲染同理：服务端渲染就用 bluemonday，客户端渲染就靠 React 的 `rehype-sanitize`，两边都不要「先信后转义」。

## 7. SSRF：在 Dial 层拦截才可靠

字符串层面判断 host 会被 DNS rebinding 绕过（校验时解析到公网，连接时解析到内网）。Go 给了一个更干净的位置——`Dialer.Control`，在**建立连接的实际地址**上校验：

```go
var safeDialer = &net.Dialer{
	Timeout:   5 * time.Second,
	KeepAlive: 30 * time.Second,
	Control: func(network, address string, _ syscall.RawConn) error {
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return err
		}
		ip := net.ParseIP(host)
		if ip == nil || blockedIP(ip) {
			return fmt.Errorf("blocked address: %s", host)
		}
		return nil
	},
}

func blockedIP(ip net.IP) bool {
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast() {
		return true
	}
	return ip.Equal(net.ParseIP("169.254.169.254")) || ip.Equal(net.ParseIP("fd00:ec2::254"))
}

var safeClient = &http.Client{
	Transport: &http.Transport{DialContext: safeDialer.DialContext},
	Timeout:   8 * time.Second,
	CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 3 {
			return errors.New("too many redirects")
		}
		return nil                 // 每跳仍会走 Control 校验
	},
}
```

`net.IP.IsPrivate()` 覆盖 RFC1918 与 `fc00::/7`，比手写网段列表更省事。还要拦协议：只允许 `http`/`https`，拒绝 `file`、`gopher`。

## 8. 密码与随机数

```go
// 密码：bcrypt（成本 >= 12）或 argon2id
hash, err := bcrypt.GenerateFromPassword([]byte(pw), 12)
err = bcrypt.CompareHashAndPassword(hash, []byte(pw))

// 令牌：必须 crypto/rand，math/rand 是可预测的
b := make([]byte, 32)
if _, err := rand.Read(b); err != nil {   // crypto/rand
	return "", err
}
token := base64.RawURLEncoding.EncodeToString(b)

// 比较令牌：常量时间
if subtle.ConstantTimeCompare([]byte(a), []byte(b)) != 1 {
	return errors.New("mismatch")
}
```

`md5`/`sha1` 用于完整性校验可以，用于口令与签名一律不合格。

## 9. 并发与资源上限

Go 起 goroutine 太容易，一个请求扇出上千个就是自伤：

```go
var sem = make(chan struct{}, 8)   // 或 golang.org/x/sync/semaphore

func (s *Server) run(ctx context.Context, fn func() error) error {
	select {
	case sem <- struct{}{}:
		defer func() { <-sem }()
	case <-ctx.Done():
		return ctx.Err()
	}
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	return fn()
}
```

配合 `http.MaxBytesReader`、`sync.Pool`（谨慎使用）、分页上限，避免单个请求把进程拖垮。

## 10. 错误处理与日志

```go
func (s *Server) fail(w http.ResponseWriter, r *http.Request, err error) {
	s.log.Error("request failed",
		"err", err,
		"path", r.URL.Path,
		"request_id", requestID(r),
	)
	http.Error(w, "internal_error", http.StatusInternalServerError)  // 不回显 err.Error()
}
```

`log/slog` 默认不脱敏，`slog.String("token", t)` 会原样落盘。敏感字段用自定义 `LogValuer` 返回 `slog.StringValue("[REDACTED]")`，从类型层面杜绝。

## 11. 与 Node / FastAPI 共存时的接口约定

- Go 若替代 Node 做 BFF：沿用「内部票据」方案，用同一对 RSA 密钥，`aud`/`iss` 保持一致，FastAPI 无需区分调用方
- Go 若做下游服务：同样只信任内部票据，不接受透传的用户身份头
- 跨语言时最容易出错的是一致性——**CSP、CORS 白名单、Cookie 属性、限流阈值必须统一**，否则最弱的一环决定实际防护水平。把这几项抽成共享配置（如 configmap），不要让两个服务各写一份

## 12. 框架差异

| 需求 | net/http | Gin | Echo |
|---|---|---|---|
| 安全头 | 自写中间件 | `gin.HandlerFunc` | `echo.MiddlewareFunc` |
| CORS | 自写 | `gin-contrib/cors` | `middleware.CORSWithConfig` |
| 限流 | `golang.org/x/time/rate` | 自写 + `rate.Limiter` | `middleware.RateLimiter` |
| 路由参数 | `r.PathValue("id")` | `c.Param("id")` | `c.Param("id")` |
| body 限制 | `http.MaxBytesReader` | `c.Request.Body` 包一层 | `middleware.BodyLimit` |

框架默认值不等于安全：Gin 的 `c.ShouldBindJSON` 默认**不**拒绝未知字段（需显式 `binding:"-"` 或 `DisallowUnknownFields`）；Echo 的 `c.Bind` 同理。这一条在评审里几乎每次都能命中。
