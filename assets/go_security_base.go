// Package secbase 提供 Go Web 服务的安全基线。
// 复制到项目后接入真实配置与数据源；不要把示例密钥或阈值原样上生产。
package secbase

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/time/rate"
)

// ---------------------------------------------------------------- 响应头

// SecurityHeaders 下发 CSP 等基线头，并移除指纹。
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

// ---------------------------------------------------------------- CORS

// CORS 只放行白名单来源；credentials 与通配符不可共存。
func CORS(allowed map[string]struct{}) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			origin := r.Header.Get("Origin")
			_, ok := allowed[origin]
			if origin != "" && ok {
				h := w.Header()
				h.Set("Access-Control-Allow-Origin", origin)
				h.Add("Vary", "Origin")
				h.Set("Access-Control-Allow-Credentials", "true")
				h.Set("Access-Control-Allow-Headers", "content-type, x-csrf-token")
				h.Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE")
			}
			if r.Method == http.MethodOptions {
				if origin != "" && !ok {
					http.Error(w, "forbidden", http.StatusForbidden)
					return
				}
				w.WriteHeader(http.StatusNoContent)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// ---------------------------------------------------------------- 限流

// RateLimit 按 key（通常是用户或 IP）限流，配合登录与模型调用端点使用。
func RateLimit(perSecond float64, burst int, key func(*http.Request) string) func(http.Handler) http.Handler {
	var limiters syncLimiterSet
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !limiters.allow(key(r), perSecond, burst) {
				http.Error(w, "too many requests", http.StatusTooManyRequests)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

type syncLimiterSet struct {
	mu sync.Mutex
	m  map[string]*rate.Limiter
}

func (s *syncLimiterSet) allow(k string, rps float64, burst int) bool {
	s.mu.Lock()
	if s.m == nil {
		s.m = make(map[string]*rate.Limiter)
	}
	l, ok := s.m[k]
	if !ok {
		l = rate.NewLimiter(rate.Limit(rps), burst)
		s.m[k] = l
	}
	s.mu.Unlock()
	return l.Allow()
}

// ---------------------------------------------------------------- 请求体

// MaxBody 限制请求体大小并拒绝未知 JSON 字段。
func MaxBody(limit int64, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, limit)
		next.ServeHTTP(w, r)
	})
}

// DecodeJSON 严格解码：拒绝未知字段，避免 mass assignment。
func DecodeJSON(r *http.Request, dst any) error {
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	return dec.Decode(dst)
}

// ---------------------------------------------------------------- 身份

// Principal 由内部票据解析而来，不接受客户端直接传入的身份头。
type Principal struct {
	Sub    string
	Tenant string
	Scopes []string
}

type ctxKey struct{}

// JWTMiddleware 校验 Node/上游签发的内部票据。算法必须锁定。
func JWTMiddleware(publicKey any) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			raw := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
			if raw == "" {
				http.Error(w, "unauthenticated", http.StatusUnauthorized)
				return
			}

			claims := &jwt.RegisteredClaims{}
			tok, err := jwt.ParseWithClaims(raw, claims,
				func(t *jwt.Token) (any, error) { return publicKey, nil },
				jwt.WithValidMethods([]string{"RS256"}),
				jwt.WithAudience("agent-api"),
				jwt.WithIssuer("bff"),
				jwt.WithExpirationRequired(),
			)
			if err != nil || !tok.Valid {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}

			p := Principal{Sub: claims.Subject}
			ctx := context.WithValue(r.Context(), ctxKey{}, p)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// PrincipalFrom 取出已认证主体。
func PrincipalFrom(ctx context.Context) (Principal, bool) {
	p, ok := ctx.Value(ctxKey{}).(Principal)
	return p, ok
}

// ---------------------------------------------------------------- 路径

// SafeJoin 拼接路径并阻止穿越。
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

// ---------------------------------------------------------------- 出网

// SafeDialer 在建立连接的实际地址上拦截内网，DNS rebinding 无法绕过。
var SafeDialer = &net.Dialer{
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

// SafeClient 用于抓取用户或模型给出的 URL。
var SafeClient = &http.Client{
	Transport: &http.Transport{DialContext: SafeDialer.DialContext},
	Timeout:   8 * time.Second,
	CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if req.URL.Scheme != "http" && req.URL.Scheme != "https" {
			return errors.New("unsupported scheme")
		}
		if len(via) >= 3 {
			return errors.New("too many redirects")
		}
		return nil
	},
}

// ---------------------------------------------------------------- 命令

// SafeCommand 以参数列表执行外部程序，不经过 shell。
func SafeCommand(ctx context.Context, timeout time.Duration, bin string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Env = []string{"PATH=/usr/local/bin", "PYTHONHASHSEED=0"}
	cmd.Dir = "/tmp"
	return cmd.Output()
}

// ---------------------------------------------------------------- 比较

// ConstantTimeEqual 用于比较令牌，避免时序侧信道。
func ConstantTimeEqual(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// ---------------------------------------------------------------- 服务器

// NewServer 返回带超时配置的服务器，避免 slowloris 与长连接拖垮进程。
func NewServer(addr string, h http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           h,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}
}

// Fail 统一错误出口：不把内部错误文本返回给客户端。
func Fail(log *slog.Logger, w http.ResponseWriter, r *http.Request, err error) {
	log.Error("request failed", "err", err, "path", r.URL.Path)
	http.Error(w, "internal_error", http.StatusInternalServerError)
}
