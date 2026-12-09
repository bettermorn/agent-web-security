# 前端渲染层加固（React）

React 默认转义文本，绝大多数 XSS 来自三个地方：`dangerouslySetInnerHTML`、自己渲染的 Markdown、以及流式输出时的解析时机。

## 1. CSP 是兜底，不是主防线

CSP 由 Node 下发（见 `node-bff.md`）。前端要配合的是：不引入 inline script、不用 `eval`、第三方脚本走 `nonce` 或固定 hash。Vite/CRA 生产构建默认不产生 inline script，`script-src 'self'` 通常可用；如果必须内联，用 nonce 而不是 `'unsafe-inline'`。

自检：打开 DevTools Console，出现 `Refused to execute inline script` 说明还有内联脚本需要处理。

## 2. 永久禁止 dangerouslySetInnerHTML

项目里用 lint 钉死，比靠 code review 可靠：

```jsonc
// .eslintrc.cjs
module.exports = {
  rules: {
    "react/no-danger": "error",
    "no-eval": "error",
    "no-implied-eval": "error",
    "no-new-func": "error",
  },
};
```

确有必要渲染富文本（如用户上传的富文本编辑器内容），必须走 DOMPurify，且只允许白名单标签：

```jsx
import DOMPurify from 'dompurify';

const clean = DOMPurify.sanitize(dirty, {
  ALLOWED_TAGS: ['p', 'br', 'strong', 'em', 'ul', 'ol', 'li', 'a', 'code', 'pre'],
  ALLOWED_ATTR: ['href', 'title'],
  ALLOWED_URI_REGEXP: /^(?:https?|mailto):/i,
  FORBID_TAGS: ['style', 'iframe', 'object', 'embed', 'form'],
  FORBID_ATTR: ['style', 'onerror', 'onload'],
});
```

**不要**给 `DOMPurify.sanitize` 传 `ADD_ATTR: ['target']` 之外的宽松选项；也**不要**先用正则「清洗」再交给 DOMPurify，正则不是 HTML 解析器。

## 3. Markdown 渲染：Agent 应用的头号风险

模型输出、以及模型从网页/PDF 抓来的内容，都会走 Markdown 渲染。默认配置下 `react-markdown` 已经会转义，但以下三点必须显式配置：

```jsx
import ReactMarkdown from 'react-markdown';
import rehypeSanitize, { defaultSchema } from 'rehype-sanitize';

const schema = {
  ...defaultSchema,
  protocols: { href: ['http', 'https', 'mailto'] },
  attributes: {
    ...defaultSchema.attributes,
    a: [...(defaultSchema.attributes?.a ?? []), ['rel'], ['target']],
    img: [['src'], ['alt']],
  },
};

const safeHref = (h = '') => (/^https?:\/\//i.test(h) ? h : undefined);

export function AgentMessage({ text }) {
  return (
    <ReactMarkdown
      skipHtml
      rehypePlugins={[[rehypeSanitize, schema]]}
      components={{
        a: ({ href, children }) => (
          <a href={safeHref(href)} target="_blank" rel="noopener noreferrer nofollow">
            {children}
          </a>
        ),
        img: ({ src, alt }) => (safeHref(src) ? <img src={src} alt={alt ?? ''} loading="lazy" /> : null),
      }}
    >
      {text}
    </ReactMarkdown>
  );
}
```

要点：

- `skipHtml` 必开，原始 HTML 一律不解析
- `protocols` 白名单挡掉 `javascript:`、`data:`、`vbscript:`
- 外链一律 `rel="noopener noreferrer nofollow"`，否则 `window.opener` 可被反向控制
- 图片也要校验 src，`<img src=x onerror=...>` 在部分渲染管线仍会被触发

## 4. 流式输出的解析时机

边收 token 边渲染有两个坑：未闭合标签会被浏览器自动补全成有效元素；sanitize 对不完整片段判断不同。

推荐做法——流式阶段只做纯文本，结束后再交给 Markdown 渲染：

```jsx
{streaming ? <pre className="stream">{buffer}</pre> : <AgentMessage text={buffer} />}
```

如果必须流式渲染 Markdown，按块边界（`\n\n`）增量解析，且每块都过一遍 sanitize，绝不把半截 HTML 塞进 DOM。

## 5. Token 存放

| 方案 | XSS 风险 | 说明 |
|---|---|---|
| `localStorage` | 高：任意 XSS 可直接读走 | 不推荐存长期凭证 |
| `httpOnly` Cookie | 低：JS 读不到 | 推荐，配合 SameSite 与 CSRF 防护 |

结论：会话凭证放 `httpOnly; Secure; SameSite=Lax` Cookie，前端只保留非敏感的 UI 状态（主题、语言）。前端永远不存 refresh token。

## 6. 前端不做的三件事

- **不做权限判断**：隐藏按钮是体验，不是控制。所有 resource 归属判断在 FastAPI。
- **不直连模型 API**：前端拿着 key 就等于公开 key。所有模型调用走 FastAPI 代理。
- **不信任 URL 参数**：`?redirect=` 必须校验为同源相对路径，否则就是开放重定向。

```js
function safeRedirect(raw) {
  if (!raw) return '/';
  // 只允许以单个 / 开头的站内路径，挡掉 //evil.com 与 http://evil.com
  return /^\/(?!\/)[\w\-./?=&%]*$/.test(raw) ? raw : '/';
}
```

## 7. 第三方脚本

嵌入聊天 SDK、埋点、客服组件时：优先自托管；必须外链则加 SRI：

```html
<script src="https://cdn.example.com/sdk.js"
        integrity="sha384-..." crossorigin="anonymous"></script>
```

并在 CSP 里把这些域名写进 `script-src`/`connect-src` 白名单，而不是放宽成 `https:`。
