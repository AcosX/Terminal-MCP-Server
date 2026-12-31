import asyncio
import base64
import codecs
import json
import logging
import os
import signal
import socket
import time
from pathlib import Path
from typing import Any

from fastmcp import Context, FastMCP
from fastmcp.server.auth.providers.debug import DebugTokenVerifier
from fastmcp.server.auth.providers.in_memory import InMemoryOAuthProvider
from fastmcp.server.auth.providers.jwt import JWTVerifier
from mcp.shared.auth import OAuthClientInformationFull
from pydantic import BaseModel, Field
from starlette.requests import Request
from starlette.responses import JSONResponse


DEFAULT_TIMEOUT = int(os.getenv("MCP_COMMAND_TIMEOUT", "30"))
MAX_TIMEOUT = int(os.getenv("MCP_COMMAND_MAX_TIMEOUT", "120"))
MAX_OUTPUT_BYTES = int(os.getenv("MCP_MAX_OUTPUT_BYTES", "131072"))
AUDIT_LOG = Path(os.getenv("MCP_AUDIT_LOG", "/var/log/terminal-mcp/audit.log"))

logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO"))
logger = logging.getLogger("terminal-mcp")


def _env_first(*names: str, default: str = "") -> str:
    for name in names:
        value = os.getenv(name)
        if value is not None and value.strip():
            return value.strip()
    return default


def _csv_value(value: str) -> list[str]:
    return [item.strip() for item in value.split(",") if item.strip()]


def _csv_env(*names: str, default: str = "") -> list[str]:
    value = _env_first(*names, default=default)
    return [item.strip() for item in value.split(",") if item.strip()]


def _required_scopes() -> list[str]:
    mode = os.getenv("MCP_AUTH_MODE", "none").strip().lower()
    default = "terminal.run"
    return _csv_env("MCP_REQUIRED_SCOPES", "ENTRA_REQUIRED_SCOPES", default=default)


def _advertised_scopes() -> list[str]:
    configured = _csv_env("MCP_ADVERTISED_SCOPES", "MCP_OAUTH_SCOPES")
    return configured or _required_scopes()


def _entra_tenant_id() -> str:
    return _env_first("MCP_ENTRA_TENANT_ID", "ENTRA_TENANT_ID").lower()


def _entra_audiences() -> list[str]:
    raw = _env_first("MCP_ENTRA_AUDIENCE", "ENTRA_AUDIENCE", "MCP_JWT_AUDIENCE")
    values = _csv_value(raw)
    expanded: list[str] = []
    for value in values:
        expanded.append(value)
        expanded.append(value.removeprefix("api://") if value.startswith("api://") else f"api://{value}")
    return list(dict.fromkeys(expanded))


def _entra_audience() -> str:
    return _env_first("MCP_ENTRA_AUDIENCE", "ENTRA_AUDIENCE", "MCP_JWT_AUDIENCE")


def _entra_allowed_oids() -> set[str]:
    return {
        value.lower()
        for value in _csv_env(
            "MCP_ENTRA_ALLOWED_OIDS",
            "ENTRA_ALLOWED_OIDS",
            "ENTRA_ALLOWED_USERS",
        )
    }


def _entra_issuer(tenant_id: str) -> str:
    return f"https://login.microsoftonline.com/{tenant_id}/v2.0"


def _entra_authority(tenant_id: str) -> str:
    return f"https://login.microsoftonline.com/{tenant_id}"


def _entra_jwks_uri(tenant_id: str) -> str:
    return f"https://login.microsoftonline.com/{tenant_id}/discovery/v2.0/keys"


def _decode_jwt_payload_unverified(token: str) -> dict[str, Any]:
    try:
        parts = token.split(".")
        if len(parts) < 2:
            return {}
        payload = parts[1] + "=" * (-len(parts[1]) % 4)
        decoded = base64.urlsafe_b64decode(payload.encode("ascii"))
        return json.loads(decoded)
    except Exception:
        return {}


def _bearer_token_from_context(ctx: Context | None) -> str | None:
    request = ctx.request_context.request if ctx and ctx.request_context else None
    if request is None:
        return None
    header = request.headers.get("authorization", "")
    if not header.lower().startswith("bearer "):
        return None
    return header.split(" ", 1)[1].strip() or None


def _entra_claims_from_context(ctx: Context | None) -> dict[str, Any]:
    token = _bearer_token_from_context(ctx)
    return _decode_jwt_payload_unverified(token) if token else {}


def _audience_matches(claim_audience: Any, expected: str) -> bool:
    if not expected:
        return True
    expected_values = {expected}
    if expected.startswith("api://"):
        expected_values.add(expected.removeprefix("api://"))
    else:
        expected_values.add(f"api://{expected}")
    if isinstance(claim_audience, list):
        return any(str(value) in expected_values for value in claim_audience)
    return str(claim_audience) in expected_values


def _validate_entra_claims(ctx: Context | None) -> dict[str, Any]:
    if os.getenv("MCP_AUTH_MODE", "none").strip().lower() != "entra":
        return {}

    claims = _entra_claims_from_context(ctx)
    if not claims:
        raise PermissionError("Entra claims are unavailable")

    tenant_id = _entra_tenant_id()
    if tenant_id and str(claims.get("tid", "")).lower() != tenant_id:
        raise PermissionError("Entra tenant is not allowed")

    audiences = _entra_audiences()
    if audiences and not any(_audience_matches(claims.get("aud"), audience) for audience in audiences):
        raise PermissionError("Entra audience is not allowed")

    allowed_oids = _entra_allowed_oids()
    oid = str(claims.get("oid", "")).lower()
    if allowed_oids and oid not in allowed_oids:
        raise PermissionError("Entra user is not allowed")

    required_scopes = set(_required_scopes())
    token_scopes = set(str(claims.get("scp", "")).split())
    if required_scopes and not required_scopes.issubset(token_scopes):
        raise PermissionError("Required Entra scope is missing")

    return claims


def _safe_auth_audit(ctx: Context | None, claims: dict[str, Any]) -> dict[str, Any]:
    request = ctx.request_context.request if ctx and ctx.request_context else None
    headers = request.headers if request else {}
    client_host = request.client.host if request and request.client else None
    return {
        "client_id": ctx.client_id if ctx else None,
        "request_id": ctx.request_id if ctx and ctx.request_context else None,
        "session_id": ctx.session_id if ctx and ctx.request_context else None,
        "source_ip": client_host,
        "user_agent": headers.get("user-agent"),
        "jwt_iss": claims.get("iss"),
        "jwt_sub": claims.get("sub"),
        "jwt_aud": claims.get("aud"),
        "jwt_scope": claims.get("scp") or claims.get("scope"),
        "jwt_roles": claims.get("roles"),
        "user_id": claims.get("oid") or claims.get("sub"),
        "user_name": claims.get("upn") or claims.get("preferred_username") or claims.get("email"),
    }


class CommandResult(BaseModel):
    command: str
    cwd: str
    exit_code: int
    stdout: str
    stderr: str
    timed_out: bool
    duration_ms: int
    hostname: str
    truncated: bool = False


class _Output:
    def __init__(self) -> None:
        self.data = bytearray()
        self.total = 0

    async def drain(self, stream: asyncio.StreamReader) -> None:
        # Keep draining after the limit so neither pipe can block the command.
        while chunk := await stream.read(64 * 1024):
            self.total += len(chunk)
            remaining = MAX_OUTPUT_BYTES - len(self.data)
            if remaining > 0:
                self.data.extend(chunk[:remaining])

    def result(self) -> tuple[str, bool]:
        truncated = self.total > len(self.data)
        # A non-final decode leaves an incomplete trailing character unconsumed.
        text, _ = codecs.utf_8_decode(self.data, "replace", not truncated)
        if "\ufffd" in text:
            # Replacing malformed input can itself expand the encoded output.
            encoded = text.encode("utf-8")
            if len(encoded) > MAX_OUTPUT_BYTES:
                return encoded[:MAX_OUTPUT_BYTES].decode("utf-8", "ignore"), True
        return text, truncated


async def _start_command(
    command: str, workdir: Path, stdout: _Output, stderr: _Output
) -> tuple[asyncio.subprocess.Process, list[asyncio.Task]]:
    proc = await asyncio.create_subprocess_exec(
        "/bin/bash",
        "-lc",
        command,
        cwd=str(workdir),
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        start_new_session=True,
    )
    return proc, [
        asyncio.create_task(proc.wait()),
        asyncio.create_task(stdout.drain(proc.stdout)),
        asyncio.create_task(stderr.drain(proc.stderr)),
    ]


async def _stop_command(start: asyncio.Task) -> None:
    try:
        proc, tasks = await start
    except Exception:
        # The launch error is already propagated by the caller.
        return

    # The shell may already have exited while its descendants still hold pipes.
    for sig, grace in ((signal.SIGTERM, 0.25), (signal.SIGKILL, 1.0)):
        try:
            os.killpg(proc.pid, sig)
        except ProcessLookupError:
            pass
        await asyncio.wait(tasks, timeout=grace)

    # A pipe can stay open beyond the lifetime of the entire process group.
    for task in tasks:
        task.cancel()
    await asyncio.gather(*tasks, return_exceptions=True)


def _audit(record: dict[str, Any]) -> None:
    try:
        AUDIT_LOG.parent.mkdir(parents=True, exist_ok=True)
        with AUDIT_LOG.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, ensure_ascii=True) + "\n")
    except Exception:
        logger.exception("failed to write audit log")


server_instructions = """
This MCP server exposes terminal command execution on the host. The run_command
tool can read, write, start services, and change system state according to the
Linux user's permissions. Treat every call as sensitive and review commands
before allowing them from ChatGPT.
"""


def _auth_provider():
    mode = os.getenv("MCP_AUTH_MODE", "none").strip().lower()
    token = os.getenv("MCP_BEARER_TOKEN", "").strip()
    required_scopes = _required_scopes()
    if mode in ("", "none") and not token:
        return None
    if mode in ("", "bearer", "debug_bearer") and token:
        return DebugTokenVerifier(
            validate=lambda supplied: supplied == token,
            client_id="terminal-mcp",
            scopes=required_scopes,
            required_scopes=required_scopes,
        )
    if mode == "jwt":
        return JWTVerifier(
            public_key=os.getenv("MCP_JWT_PUBLIC_KEY") or None,
            jwks_uri=os.getenv("MCP_JWKS_URI") or None,
            issuer=os.getenv("MCP_JWT_ISSUER") or None,
            audience=os.getenv("MCP_JWT_AUDIENCE") or None,
            algorithm=os.getenv("MCP_JWT_ALGORITHM") or None,
            required_scopes=required_scopes,
        )
    if mode == "entra":
        tenant_id = _entra_tenant_id()
        audiences = _entra_audiences()
        if not tenant_id:
            raise ValueError("MCP_ENTRA_TENANT_ID is required when MCP_AUTH_MODE=entra")
        if not audiences:
            raise ValueError("MCP_ENTRA_AUDIENCE is required when MCP_AUTH_MODE=entra")
        return JWTVerifier(
            jwks_uri=_env_first("MCP_JWKS_URI", "ENTRA_JWKS_URI") or _entra_jwks_uri(tenant_id),
            issuer=_env_first("MCP_JWT_ISSUER", "ENTRA_ISSUER") or _entra_issuer(tenant_id),
            audience=audiences,
            algorithm=os.getenv("MCP_JWT_ALGORITHM", "").strip() or "RS256",
            required_scopes=required_scopes,
        )
    if mode == "memory_oauth":
        base_url = os.getenv("MCP_PUBLIC_BASE_URL", "").strip() or None
        resource_base_url = os.getenv("MCP_RESOURCE_BASE_URL", "").strip() or None
        provider = InMemoryOAuthProvider(
            base_url=base_url,
            resource_base_url=resource_base_url,
            required_scopes=required_scopes,
        )
        client_id = os.getenv("MCP_OAUTH_CLIENT_ID", "").strip()
        redirect_uris = [
            uri.strip()
            for uri in os.getenv("MCP_OAUTH_REDIRECT_URIS", "").split(",")
            if uri.strip()
        ]
        if client_id and redirect_uris:
            client_secret = os.getenv("MCP_OAUTH_CLIENT_SECRET", "").strip() or None
            provider.clients[client_id] = OAuthClientInformationFull(
                client_id=client_id,
                client_secret=client_secret,
                client_secret_expires_at=0 if client_secret else None,
                redirect_uris=redirect_uris,
                token_endpoint_auth_method="client_secret_post" if client_secret else "none",
                grant_types=["authorization_code", "refresh_token"],
                response_types=["code"],
                scope=" ".join(required_scopes),
                client_name="Terminal MCP",
            )
        return provider
    raise ValueError(f"unsupported MCP_AUTH_MODE: {mode}")


mcp = FastMCP(
    name="terminal-mcp",
    instructions=server_instructions,
    auth=_auth_provider(),
)


def _resource_metadata() -> dict[str, Any]:
    base = os.getenv("MCP_RESOURCE_BASE_URL", "").strip() or "http://127.0.0.1:8767"
    auth_base = _oauth_issuer()
    resource = base.rstrip("/") if base.startswith("api://") else f"{base.rstrip('/')}/mcp"
    return {
        "resource": resource,
        "authorization_servers": [auth_base.rstrip("/")],
        "scopes_supported": _advertised_scopes(),
        "bearer_methods_supported": ["header"],
    }


def _oauth_issuer() -> str:
    mode = os.getenv("MCP_AUTH_MODE", "none").strip().lower()
    if mode == "entra":
        tenant_id = _entra_tenant_id()
        if tenant_id:
            return _entra_issuer(tenant_id)
    return (
        os.getenv("MCP_OAUTH_ISSUER", "").strip()
        or os.getenv("MCP_PUBLIC_BASE_URL", "").strip()
        or os.getenv("MCP_RESOURCE_BASE_URL", "").strip()
        or "http://127.0.0.1:8767"
    )


def _authorization_server_metadata() -> dict[str, Any]:
    issuer = _oauth_issuer().rstrip("/")
    mode = os.getenv("MCP_AUTH_MODE", "none").strip().lower()
    if mode == "entra":
        tenant_id = _entra_tenant_id()
        authority = _entra_authority(tenant_id).rstrip("/") if tenant_id else issuer
        return {
            "issuer": issuer,
            "authorization_endpoint": f"{authority}/oauth2/v2.0/authorize",
            "token_endpoint": f"{authority}/oauth2/v2.0/token",
            "jwks_uri": _entra_jwks_uri(tenant_id),
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "token_endpoint_auth_methods_supported": ["client_secret_post", "client_secret_basic"],
            "code_challenge_methods_supported": ["S256"],
            "scopes_supported": _advertised_scopes(),
        }
    return {
        "issuer": issuer,
        "authorization_endpoint": f"{issuer}/authorize",
        "token_endpoint": f"{issuer}/token",
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post"],
        "code_challenge_methods_supported": ["S256"],
        "scopes_supported": _advertised_scopes(),
    }


@mcp.custom_route("/.well-known/oauth-protected-resource", methods=["GET"], include_in_schema=False)
@mcp.custom_route("/.well-known/oauth-protected-resource/", methods=["GET"], include_in_schema=False)
@mcp.custom_route("/.well-known/oauth-protected-resource/mcp", methods=["GET"], include_in_schema=False)
@mcp.custom_route(
    "/.well-known/oauth-protected-resource/terminal-mcp/mcp",
    methods=["GET"],
    include_in_schema=False,
)
async def oauth_protected_resource_root(request: Request) -> JSONResponse:
    return JSONResponse(_resource_metadata())


@mcp.custom_route("/.well-known/oauth-authorization-server", methods=["GET"], include_in_schema=False)
@mcp.custom_route(
    "/.well-known/oauth-authorization-server/terminal-mcp",
    methods=["GET"],
    include_in_schema=False,
)
async def oauth_authorization_server_prefixed(request: Request) -> JSONResponse:
    return JSONResponse(_authorization_server_metadata())


@mcp.tool(output_schema=CommandResult.model_json_schema())
async def run_command(
    ctx: Context,
    command: str = Field(description="Shell command to run using bash -lc."),
    cwd: str = Field(default="/root", description="Working directory for the command."),
    timeout_seconds: int = Field(
        default=DEFAULT_TIMEOUT,
        description=f"Timeout in seconds. Maximum configured value is {MAX_TIMEOUT}.",
    ),
) -> CommandResult:
    """Run a terminal command on this server and return stdout, stderr, and exit code."""
    if not command or not command.strip():
        raise ValueError("command is required")

    claims = _validate_entra_claims(ctx)
    timeout = max(1, min(int(timeout_seconds), MAX_TIMEOUT))
    workdir = Path(cwd).expanduser()
    if not workdir.exists() or not workdir.is_dir():
        raise ValueError(f"cwd does not exist or is not a directory: {cwd}")

    started = time.monotonic()
    stdout, stderr = _Output(), _Output()
    # Preserve the process handle even if cancellation races with startup.
    start = asyncio.create_task(_start_command(command, workdir, stdout, stderr))
    finished = False
    try:
        proc, tasks = await asyncio.shield(start)
        done, pending = await asyncio.wait(tasks, timeout=timeout, return_when=asyncio.FIRST_EXCEPTION)
        for task in done:
            task.result()
        finished = not pending
    finally:
        if not finished:
            cleanup = asyncio.create_task(_stop_command(start))
            # Repeated cancellations must not interrupt escalation or reaping.
            cancelled = None
            while not cleanup.done():
                try:
                    await asyncio.shield(cleanup)
                except asyncio.CancelledError as exc:
                    cancelled = exc
            if cancelled is not None:
                raise cancelled

    duration_ms = int((time.monotonic() - started) * 1000)
    stdout_text, stdout_truncated = stdout.result()
    stderr_text, stderr_truncated = stderr.result()
    result = CommandResult(
        command=command,
        cwd=str(workdir),
        exit_code=proc.returncode if proc.returncode is not None else -1,
        stdout=stdout_text,
        stderr=stderr_text,
        timed_out=not finished,
        duration_ms=duration_ms,
        hostname=socket.gethostname(),
        truncated=stdout_truncated or stderr_truncated,
    )

    _audit(
        {
            "ts": int(time.time()),
            "command": command,
            "cwd": str(workdir),
            "timeout_seconds": timeout,
            "exit_code": result.exit_code,
            "timed_out": result.timed_out,
            "duration_ms": duration_ms,
            "stdout_bytes": stdout.total,
            "stderr_bytes": stderr.total,
            "auth": _safe_auth_audit(ctx, claims),
        }
    )
    return result


if __name__ == "__main__":
    host = os.getenv("MCP_HOST", "127.0.0.1")
    port = int(os.getenv("MCP_PORT", "8765"))
    transport = os.getenv("MCP_TRANSPORT", "sse")
    logger.info("starting MCP server on %s:%s using %s transport", host, port, transport)
    mcp.run(transport=transport, host=host, port=port)
