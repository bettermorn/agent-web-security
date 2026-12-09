// Express 安全基线。复制到项目后按需改配置，不要原样上生产。
// 顺序：helmet → cors → body 限制 → 会话 → CSRF → 限流 → 路由 → 错误处理

import express from 'express';
import helmet from 'helmet';
import cors from 'cors';
import cookieParser from 'cookie-parser';
import rateLimit from 'express-rate-limit';
import jwt from 'jsonwebtoken';
import { timingSafeEqual } from 'node:crypto';

const ALLOWED_ORIGIN = process.env.ALLOWED_ORIGIN ?? 'https://app.example.com';
const PRIVATE_KEY = process.env.INTERNAL_SIGNING_KEY; // RS256 私钥或 PEM 路径

export function createBff({ sessionLoader }) {
  const app = express();
  app.disable('x-powered-by');
  app.set('env', 'production');
  app.set('trust proxy', 1); // 仅在 nginx/ALB 之后启用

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
    origin: [ALLOWED_ORIGIN],
    credentials: true,
    methods: ['GET', 'POST', 'PUT', 'DELETE'],
    allowedHeaders: ['content-type', 'x-csrf-token'],
    maxAge: 600,
  }));

  app.use(express.json({ limit: '100kb' }));
  app.use(express.urlencoded({ extended: false, limit: '100kb' }));
  app.use(cookieParser());

  app.use('/api/auth', rateLimit({
    windowMs: 15 * 60_000, limit: 10, standardHeaders: 'draft-7', legacyHeaders: false,
  }));
  app.use('/api', rateLimit({
    windowMs: 60_000, limit: 120, standardHeaders: 'draft-7', legacyHeaders: false,
  }));

  // 会话：httpOnly cookie，前端不可读
  app.use('/api', async (req, res, next) => {
    const sid = req.cookies?.sid;
    if (!sid) return res.status(401).json({ error: 'unauthenticated' });
    const session = await sessionLoader(sid);
    if (!session) return res.status(401).json({ error: 'unauthenticated' });
    req.session = session;
    next();
  });

  // CSRF 双提交：非安全方法必须 header 与 cookie 一致
  app.use('/api', (req, res, next) => {
    if (['GET', 'HEAD', 'OPTIONS'].includes(req.method)) return next();
    const a = Buffer.from(req.cookies?.csrf ?? '');
    const b = Buffer.from(req.get('x-csrf-token') ?? '');
    if (a.length === 0 || a.length !== b.length || !timingSafeEqual(a, b)) {
      return res.status(403).json({ error: 'csrf' });
    }
    next();
  });

  return app;
}

// 转发给 FastAPI：签发短命内部票据，并清洗客户端可伪造的头
const STRIP = [
  'x-internal-auth', 'x-user-id', 'x-tenant', 'x-scopes',
  'x-forwarded-for', 'x-real-ip', 'x-original-url', 'cookie', 'authorization',
];

export function toUpstream(req) {
  const headers = { ...req.headers };
  for (const k of STRIP) delete headers[k];
  headers['x-internal-auth'] = jwt.sign(
    {
      sub: req.session.userId,
      tenant: req.session.tenantId,
      scopes: req.session.scopes,
      aud: 'agent-api',
      iss: 'bff',
    },
    PRIVATE_KEY,
    { algorithm: 'RS256', expiresIn: '120s' },
  );
  headers['x-request-id'] = req.id;
  return headers;
}

// 统一错误处理：不把内部信息带给客户端
export function errorHandler() {
  return (err, req, res, _next) => {
    req.log?.error?.({ err, requestId: req.id }, 'unhandled');
    res.status(err.status ?? 500).json({ error: 'internal_error', requestId: req.id });
  };
}
