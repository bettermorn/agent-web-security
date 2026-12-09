# 后端加固（FastAPI / Python）

## 1. JWT 校验：算法必须写死

`alg` 取默认值、或从 header 读取算法，是 JWT 最经典的绕过。`alg=none` 与 HS/RS 混淆攻击都靠这一点生效。

```python
import jwt
from jwt.exceptions import InvalidTokenError
from fastapi import Depends, HTTPException
from fastapi.security import HTTPBearer

bearer = HTTPBearer(auto_error=False)

class Principal(BaseModel):
    sub: str
    tenant: str
    scopes: list[str]

async def principal(cred=Depends(bearer)) -> Principal:
    if cred is None:
        raise HTTPException(401, "unauthenticated")
    try:
        p = jwt.decode(
            cred.credentials,
            PUBLIC_KEY,
            algorithms=["RS256"],            # 白名单，不接受 alg 头
            audience="agent-api",
            issuer="bff",
            options={"require": ["exp", "iat", "sub", "aud", "iss"]},
        )
    except InvalidTokenError:
        raise HTTPException(401, "invalid token")
    return Principal(sub=p["sub"], tenant=p["tenant"], scopes=p.get("scopes", []))
```

`PRIVATE_KEY` 只在 Node 侧，FastAPI 只持公钥——单向签名，FastAPI 被攻破也伪造不出票据。

## 2. 越权（IDOR）：把归属校验做成依赖

越权排 OWASP 第一，根因是「只校验了登录，没校验这个资源是不是他的」。正确做法是把归属判断放进 FastAPI dependency，让 handler 拿不到越权数据。

```python
async def owned_doc(doc_id: str, p=Depends(principal), db=Depends(get_db)):
    row = await db.fetchrow(
        "SELECT * FROM docs WHERE id = $1 AND tenant_id = $2", doc_id, p.tenant
    )
    if row is None or row["owner_id"] != p.sub:
        raise HTTPException(404, "not found")   # 用 404 而非 403，避免枚举
    return row

@router.get("/docs/{doc_id}")
async def read_doc(doc=Depends(owned_doc)):
    return doc
```

两条纪律：

- **tenant 条件必须出现在 SQL 里**，而不是查出来再到内存里比对——否则一旦漏比对就是跨租户泄漏
- **列表接口同样要带 tenant 过滤**，`WHERE 1=1` 配分页是常见漏点

## 3. 注入

| 注入面 | 错误写法 | 正确写法 |
|---|---|---|
| SQL | `f"... WHERE id='{uid}'"` | `text("... WHERE id = :id")` + 参数字典 |
| NoSQL | `User.find({email: body.email})` | 强类型 schema，拒绝对象值 |
| 命令 | `exec(f"ping {host}")` | 列表参数 + `shell=False` |
| 路径 | `open(base + name)` | `resolve()` + `is_relative_to(base)` |
| 反序列化 | `pickle.loads(body)` | 只收 JSON；YAML 用 `safe_load` |
| 模板 | `Template(用户串).render()` | 模板来自代码，不来自数据 |

```python
rows = await db.fetch(
    "SELECT id, title FROM docs WHERE tenant_id=$1 AND title ILIKE $2 LIMIT $3",
    p.tenant, f"%{q}%", limit,
)
```

```python
from pathlib import Path

def safe_path(base: str, name: str) -> Path:
    root = Path(base).resolve()
    target = (root / name).resolve()
    if not target.is_relative_to(root):     # Python 3.9+
        raise PermissionError("path traversal")
    return target
```

SQLAlchemy ORM 的 `filter(User.name == name)` 是安全的（自动参数化）；危险的是 `text()` 里拼字符串和 `.extra()`/`order_by()` 接用户输入——列名不能参数化，只能走白名单映射：

```python
SORTABLE = {"created": "created_at", "title": "title"}
col = SORTABLE.get(sort_by, "created_at")   # 绝不把 sort_by 直接插进 SQL
```

## 4. 入参校验：严格模式

`extra="forbid"` 拒绝多余字段，避免 mass assignment（`db.update(**body)` 直接把 `is_admin=true` 写进去）。

```python
from pydantic import BaseModel, Field, ConfigDict

class SearchIn(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    q: str = Field(min_length=1, max_length=200)
    limit: int = Field(default=20, ge=1, le=100)
```

禁止写成 `**req_body.dict()` 直接铺进 ORM 更新，改显式字段白名单：

```python
ALLOWED = {"title", "content"}
await db.execute(
    "UPDATE docs SET title=$1, content=$2 WHERE id=$3 AND tenant_id=$4",
    body.title, body.content, doc_id, p.tenant,
)
```

## 5. 文件上传

只看内容不看扩展名，随机命名，与站点分域存放或走对象存储。

```python
MAGIC = {b"\x89PNG": "image/png", b"%PDF": "application/pdf", b"\xff\xd8\xff": "image/jpeg"}
MAX_SIZE = 10 << 20

async def handle_upload(f: UploadFile, p: Principal):
    head = await f.read(8)
    mime = next((v for k, v in MAGIC.items() if head.startswith(k)), None)
    if mime is None:
        raise HTTPException(415, "unsupported file")
    key = f"{p.tenant}/{uuid4().hex}"        # 丢弃原始文件名
    await storage.put(key, f, max_size=MAX_SIZE)
    return {"key": key}
```

下载时设 `Content-Disposition: attachment` 与 `X-Content-Type-Options: nosniff`，避免 HTML/PDF 在应用域内被浏览器渲染成页面（存储型 XSS 的另一种形态）。

## 6. 错误处理不泄露

```python
app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)  # 生产关闭

@app.exception_handler(Exception)
async def unhandled(request: Request, exc: Exception):
    logger.exception("unhandled", extra={"request_id": request.state.request_id})
    return JSONResponse({"error": "internal_error", "request_id": request.state.request_id}, 500)
```

`ValidationError` 的默认响应会回显字段结构，若字段含敏感信息需要自定义 handler 做裁剪。`--reload`、`--no-server-header` 同理属于启动参数：生产开 `--no-server-header`，永不开 `--reload`。

## 7. 限流与配额

Node 已做粗粒度限流，FastAPI 仍需按用户维度限流——攻击者可以绕过 Node（内网直连）或持合法会话刷接口。

```python
from slowapi import Limiter
limiter = Limiter(key_func=lambda r: r.state.principal.sub)

@router.post("/agent/chat")
@limiter.limit("20/minute")
async def chat(body: ChatIn, p=Depends(principal)):
    ...
```

模型调用另设 token 预算与并发上限，见 `agent-runtime.md`。
