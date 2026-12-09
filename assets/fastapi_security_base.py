"""FastAPI 安全基线：鉴权、归属校验、严格入参、路径穿越、安全抓取、工具授权。

复制到项目后接上真实 DB / 存储 / 工具注册表。仅信任 Node BFF 签发的内部票据。
"""

from __future__ import annotations

import ipaddress
import socket
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit

import httpx
import jwt
from fastapi import Depends, FastAPI, HTTPException, Request, UploadFile
from fastapi.responses import JSONResponse
from fastapi.security import HTTPBearer
from jwt.exceptions import InvalidTokenError
from pydantic import BaseModel, ConfigDict, Field

PUBLIC_KEY = None  # 从 KMS / 环境注入的 RSA 公钥
ISSUER = "bff"
AUDIENCE = "agent-api"

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)  # 生产关闭文档
bearer = HTTPBearer(auto_error=False)


# ---------------------------------------------------------------- 身份
class Principal(BaseModel):
    sub: str
    tenant: str
    scopes: list[str] = Field(default_factory=list)


async def principal(cred=Depends(bearer)) -> Principal:
    if cred is None:
        raise HTTPException(401, "unauthenticated")
    try:
        p = jwt.decode(cred.credentials, PUBLIC_KEY, algorithms=["RS256"],
                       audience=AUDIENCE, issuer=ISSUER,
                       options={"require": ["exp", "iat", "sub", "aud", "iss"]})
    except InvalidTokenError:
        raise HTTPException(401, "invalid token")
    return Principal(sub=p["sub"], tenant=p["tenant"], scopes=p.get("scopes", []))


# ---------------------------------------------------------------- 归属校验
async def owned_doc(doc_id: str, p=Depends(principal), db=None):
    row = await db.fetchrow(
        "SELECT * FROM docs WHERE id = $1 AND tenant_id = $2", doc_id, p.tenant
    )
    if row is None or row["owner_id"] != p.sub:
        raise HTTPException(404, "not found")  # 404 而非 403，避免枚举
    return row


# ---------------------------------------------------------------- 入参
class SearchIn(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    q: str = Field(min_length=1, max_length=200)
    limit: int = Field(default=20, ge=1, le=100)


class UrlIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    url: str = Field(max_length=2048)


class CodeIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    code: str = Field(max_length=10_000)


# ---------------------------------------------------------------- 路径穿越
def safe_path(base: str, name: str) -> Path:
    root = Path(base).resolve()
    target = (root / name).resolve()
    if not target.is_relative_to(root):
        raise PermissionError("path traversal")
    return target


# ---------------------------------------------------------------- SSRF
BLOCKED = [ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
    "169.254.0.0/16",                    # 云元数据
    "172.16.0.0/12", "192.168.0.0/16",
    "::1/128", "fc00::/7", "fe80::/10",
)]


def assert_public(host: str | None) -> None:
    if not host:
        raise PermissionError("no host")
    for *_, sa in socket.getaddrinfo(host, None):
        ip = ipaddress.ip_address(sa[0].split("%")[0])
        if getattr(ip, "ipv4_mapped", None):
            ip = ip.ipv4_mapped
        if (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved
                or any(ip in n for n in BLOCKED)):
            raise PermissionError("blocked host")


async def safe_get(url: str) -> bytes:
    if urlsplit(url).scheme not in ("http", "https"):
        raise PermissionError("scheme")
    async with httpx.AsyncClient(follow_redirects=False, timeout=5) as client:
        for _ in range(3):
            assert_public(urlsplit(url).hostname)
            r = await client.get(url)
            if r.is_redirect:
                url = str(r.next_request.url)
                continue
            return r.content[:2_000_000]  # 限大小，防内存打爆
    raise PermissionError("too many redirects")


# ---------------------------------------------------------------- 工具授权
TOOL_SCOPES = {"search_docs": "doc:read", "read_url": "net:read", "run_python": "sandbox:exec"}
TOOL_ARGS = {"search_docs": SearchIn, "read_url": UrlIn, "run_python": CodeIn}
HIGH_RISK = {"run_python"}          # 需人工确认
REGISTRY = {}                        # 固定字典，禁止 getattr 动态解析


async def dispatch(name: str, raw_args: dict, p: Principal):
    if name not in TOOL_SCOPES:
        raise PermissionError("unknown tool")
    if TOOL_SCOPES[name] not in p.scopes:
        raise PermissionError("scope denied")
    args = TOOL_ARGS[name].model_validate(raw_args)
    if name == "read_url":
        return await safe_get(args.url)
    return await REGISTRY[name](args, p)


# ---------------------------------------------------------------- 上传
MAGIC = {b"\x89PNG": "image/png", b"%PDF": "application/pdf", b"\xff\xd8\xff": "image/jpeg"}
MAX_SIZE = 10 << 20


async def validate_upload(f: UploadFile) -> str:
    head = await f.read(8)
    mime = next((v for k, v in MAGIC.items() if head.startswith(k)), None)
    if mime is None:
        raise HTTPException(415, "unsupported file")
    return mime


# ---------------------------------------------------------------- 错误处理
@app.exception_handler(Exception)
async def unhandled(request: Request, exc: Exception) -> JSONResponse:
    request.app.logger.exception("unhandled", extra={"request_id": request.state.request_id})
    return JSONResponse(
        {"error": "internal_error", "request_id": getattr(request.state, "request_id", "")},
        status_code=500,
    )


# ---------------------------------------------------------------- 示例路由
@app.get("/docs/{doc_id}")
async def read_doc(doc=Depends(owned_doc)):
    return {"id": doc["id"], "title": doc["title"]}


@app.post("/search")
async def search(body: SearchIn, p=Depends(principal), db=None):
    rows = await db.fetch(
        "SELECT id, title FROM docs WHERE tenant_id=$1 AND title ILIKE $2 LIMIT $3",
        p.tenant, f"%{body.q}%", body.limit,
    )
    return {"hits": [dict(r) for r in rows]}
