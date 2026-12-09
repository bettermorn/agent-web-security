# 网关层加固（Node.js BFF）

Node 是唯一公网入口，负责会话、CSRF、限流、静态资源、SSE 代理。它不该做业务判权，也不该持有业务密钥。

## 1. 安全基线中间件

顺序很重要：helmet → cors → body 限制 → 会话 → 限流 → 路由。限流必须在鉴权之前，否则暴力破解会先打到数据库。

```js
import express from 'express';
import helmet from 'helmet';
import cors from 'cors';
import rateLimit from 'express-rate-limit';

const app = express();
app.disable('x-powered-by');
app.set('env', 'production');
app.set('trust proxy', 1); // 仅当确实位于 nginx/ALB 之后

app.use(helmet({
  contentSecurityPolicy: {
    useDefaults: true,
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'"],
      styleSrc: ["'self'", "'unsafe-inline'"],
      imgSrc: ["'self'", 'data:', 'https:'],
      connectSrc: ["'self'"],
      objectSrc: ["'none'"],
      baseUri: ["'self'"],
      formAction: ["'self'"],
      frameAncestors: ["'none'"],
      upgradeInsecureRequests: [],
    },
  },
  crossOriginResourcePolicy: { policy: 'same-site' },
  referrerPolicy: { policy: 'strict-origin-when-cross-origin' },
}));

app.use(cors({
  origin: ['https://app.example.com'],
  credentials: true,
  methods: ['GET', 'POST', 'PUT', 'DELETE'],
  allowedHeaders: ['content-type', 'x-csrf-token'],
  maxAge: 600,
}));

app.use(express.json({ limit: '100kb' }));
app.use(express.urlencoded({ extended: false, limit: '100kb' }));

app.use('/api/auth', rateLimit({ windowMs: 15 * 60_000, limit: 10, standardHeaders: 'draft-7', legacyHeaders: false }));
app.use('/api',      rateLimit({ windowMs: 60_000, limit: 120, standardHeaders: 'draft-7', legacyHeaders: false }));
```

`style-src 'unsafe-inline'` 在多数 React 项目里不可避免（内联 style 属性、CSS-in-JS）。若使用 SSR 且注入 `<style>` 标签，改走 nonce；`unsafe-inline` 与 nonce 同时存在时 nonce 会失效。

## 2. Cookie 三件套 + CSRF

```js
res.cookie('sid', sessionToken, {
  httpOnly: true,      // JS 读不到
  secure: true,        // 仅 HTTPS
  sameSite: 'lax',     // 跨站 POST 不带 cookie
  path: '/',
  maxAge: 3600_000,
});

res.cookie('csrf', csrfToken, { httpOnly: false, secure: true, sameSite: 'lax', path: '/' });
```

```js
// 双提交校验：header 与 cookie 必须一致，且用常量时间比较
import { timingSafeEqual } from 'node:crypto';

export function csrfGuard(req, res, next) {
  if (['GET', 'HEAD', 'OPTIONS'].includes(req.method)) return next();
  const fromCookie = req.cookies?.csrf ?? '';
  const fromHeader = req.get('x-csrf-token') ?? '';
  const a = Buffer.from(fromCookie);
  const b = Buffer.from(fromHeader);
  if (a.length === 0 || a.length !== b.length || !timingSafeEqual(a, b)) {
    return res.status(403).json({ error: 'csrf' });
  }
  next();
}
```

`SameSite=Lax` 已挡掉大部分场景。只有当前后端不同站（跨域部署）时才需要 `SameSite=None; Secure`，此时双提交 token 从「可选」变「必须」。

## 3. 向 FastAPI 转发：内部票据而非透传

不要把用户的 JWT 原样透传。Node 验证会话后，签发一个短命、受众受限的内部票据，FastAPI 只信任这个签名。这样 FastAPI 无需公网、无需理解用户 token 格式，也无法被外部直接调用。

```js
import jwt from 'jsonwebtoken';

export function internalTicket({ userId, tenantId, scopes }) {
  return jwt.sign(
    { sub: userId, tenant: tenantId, scopes, aud: 'agent-api', iss: 'bff' },
    PRIVATE_KEY,
    { algorithm: 'RS256', expiresIn: '120s' }
  );
}
```

转发时清洗请求头，防止客户端伪造身份或污染审计：

```js
const STRIP = [
  'x-internal-auth', 'x-user-id', 'x-tenant', 'x-scopes',
  'x-forwarded-for', 'x-real-ip', 'x-original-url', 'cookie', 'authorization',
];

export function cleanHeaders(req) {
  const h = { ...req.headers };
  for (const k of STRIP) delete h[k];
  h['x-internal-auth'] = internalTicket(req.session);
  h['x-request-id'] = req.id;
  return h;
}
```

`x-request-id` 贯穿两层，用于把 Node 日志与 FastAPI 日志串起来做溯源。

## 4. 认证端点专项

登录/注册/找回密码是最容易被刷的入口，单独加固：

```js
app.post('/api/auth/login',
  rateLimit({ windowMs: 15 * 60_000, limit: 10, keyGenerator: (req) => `${req.ip}:${req.body?.email ?? ''}` }),
  async (req, res) => {
    const ok = await verifyCredentials(req.body);
    // 成功与失败的响应体、耗时保持一致，避免用户枚举
    if (!ok) await sleep(300);
    res.status(ok ? 200 : 401).json({ ok });
  });
```

失败计数落 Redis 并对账号加锁（如 5 次 / 15 分钟），不要只靠 IP 限流——攻击者可以换 IP。

## 5. SSE 与 WebSocket 鉴权

`EventSource` 不能带自定义 header，这是最常见的坑：

- **优先**：用 `fetch` + `ReadableStream` 消费 SSE，把票据放 `Authorization` 头
- **退而求其次**：依赖同站 Cookie 鉴权，但服务端**必须**校验 `Origin`，否则任意站点可发起跨站订阅

```js
app.get('/api/stream', (req, res) => {
  if (req.get('origin') !== 'https://app.example.com') return res.sendStatus(403);
  // ... SSE
});
```

WebSocket 同理，握手中显式检查 `Origin`，并限制单连接消息速率（防一句话触发上千次模型调用）。

## 6. 静态资源与源码泄漏

- 不要把项目根目录交给 `express.static`
- `.map` sourcemap 不上生产，或加鉴权后单独提供
- 关闭 `NODE_ENV=development`，Express 生产模式下不返回堆栈
- 统一错误处理器，避免把内部错误信息带给客户端

```js
app.use((err, req, res, _next) => {
  req.log.error({ err, requestId: req.id }, 'unhandled');
  res.status(err.status ?? 500).json({ error: 'internal_error', requestId: req.id });
});
```

## 7. 反向代理层

Node 之上的 nginx/ALB 也要配：`client_max_body_size 2m`、`proxy_read_timeout 60s`、`limit_conn`、只允许必要的方法、剥离 `X-Forwarded-*` 之外的自定义头。这些不属于代码层，但漏掉会让上面的代码控制失效。
