import asyncio
import logging
import os
import re

from dsf_agent import DsfClient
from fastapi import FastAPI, Header, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

dsf = DsfClient(
    os.environ.get("DSF_AGENT_SOCKET", "/run/dsf/agent.sock"),
    integration="fastapi-app",
    logger=logging.getLogger("dsf").warning,
)
ACTOR_KEY = os.environ.get("DSF_ACTOR_KEY", "change-me")

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)


class Login(BaseModel):
    email: str = Field(max_length=256)
    password: str = Field(max_length=1024)


def actor_of(request: Request) -> str:
    host = request.client.host if request.client else ""
    return DsfClient.actor_ref(f"{host}|{request.headers.get('user-agent', '')}", ACTOR_KEY)


def answer(status: int, message: str) -> JSONResponse:
    return JSONResponse({"error": message}, status_code=status)


@app.get("/admin/backup")
async def admin_backup(request: Request) -> JSONResponse:
    """A route nothing links to: whoever asks is looking around."""
    resource = await asyncio.to_thread(dsf.register_resource, "configuration", "routes/admin/backup")
    if resource:
        await asyncio.to_thread(dsf.interaction, resource, "accessed", actor_of(request))
    return answer(404, "not found")


@app.post("/login")
async def login(body: Login, request: Request) -> JSONResponse:
    await asyncio.to_thread(dsf.check_canary, body.password, True, actor_of(request))
    return answer(401, "invalid credentials")


@app.get("/api/me")
async def me(request: Request, authorization: str = Header(default="")) -> JSONResponse:
    token = re.sub(r"(?i)^bearer ", "", authorization)
    await asyncio.to_thread(dsf.check_canary, token, True, actor_of(request))
    return answer(401, "invalid token")


@app.get("/files")
async def files(request: Request, name: str = "") -> JSONResponse:
    if ".." in re.split(r"[\\/]", name):
        await asyncio.to_thread(
            dsf.event, "filesystem.path_traversal_attempted", "high",
            None, {"route": "/files"}, actor_of(request),
        )
    return answer(404, "not found")
