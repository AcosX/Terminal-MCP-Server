# Terminal MCP Server

Terminal MCP Server 提供一个 MCP 工具：`run_command`。它会在服务器上执行
Shell 命令，并返回 stdout、stderr、退出码、耗时、是否超时以及输出是否被截断。

我个人将它用于ChatGPT，这样ChatGPT也像Codex一样获得本地系统的访问权限了。

这个服务能力很强，也很危险。如果服务以 root 身份运行，MCP 客户端就拥有 root
Shell 能力。生产环境中请务必放在 HTTPS 后面，启用 OAuth/OIDC 认证，限制哪些用户
可以获得命令执行权限，并定期审计日志。

## 功能

- Streamable HTTP MCP 传输。
- 使用 `bash -lc` 实现 `run_command` 工具。
- 支持通过任意发布 JWKS 的 OAuth/OIDC 服务验证 JWT access token。
- 可选支持直接验证 Microsoft Entra ID token。
- 提供 bearer token 和内存 OAuth 模式，方便本地测试。
- 提供 OAuth protected-resource metadata，方便 ChatGPT 和其他 MCP 客户端发现认证信息。
- JSON Lines 审计日志，记录命令、结果元数据、来源 IP、session ID 和非敏感 token claims。

## 效果
![](example.png)

## 推荐架构

建议在这个 MCP 服务器前使用真实的 OAuth/OIDC 授权服务器：

```text
MCP client -> Terminal MCP Server
              |
              validates JWT access token
              |
              OAuth/OIDC authorization server
```

授权服务器负责：

- 使用你自己的身份源认证用户；
- 判断哪些用户可以获得命令执行 scope；
- 签发包含稳定 issuer、audience 和 scope 的 JWT access token；
- 暴露 JWKS 端点。

MCP 服务器只验证 token。ChatGPT 或其他 MCP 客户端使用的 OAuth client secret 不需要
放在这个资源服务器里。

## 快速开始

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
set -a
. ./.env
set +a
python server.py
```

默认 MCP 端点：

```text
http://127.0.0.1:8767/mcp
```

生产环境请在服务前配置 HTTPS，并将 `MCP_RESOURCE_BASE_URL` 设置为公网地址，例如：

```text
MCP_RESOURCE_BASE_URL=https://mcp.example.com
```

对外暴露的 MCP resource 将是：

```text
https://mcp.example.com/mcp
```

## 配置

通用配置：

```text
MCP_HOST=127.0.0.1
MCP_PORT=8767
MCP_TRANSPORT=streamable-http
MCP_COMMAND_TIMEOUT=30
MCP_COMMAND_MAX_TIMEOUT=120
MCP_MAX_OUTPUT_BYTES=131072
MCP_AUDIT_LOG=/var/log/terminal-mcp/audit.log
```

推荐的 JWT 模式：

```text
MCP_AUTH_MODE=jwt
MCP_JWKS_URI=https://auth.example.com/jwks
MCP_JWT_ISSUER=https://auth.example.com
MCP_JWT_AUDIENCE=https://mcp.example.com/mcp
MCP_JWT_ALGORITHM=RS256
MCP_REQUIRED_SCOPES=terminal.run
MCP_ADVERTISED_SCOPES=terminal.run
MCP_OAUTH_ISSUER=https://auth.example.com
MCP_RESOURCE_BASE_URL=https://mcp.example.com
```

access token 必须包含所需 scope。不同 OAuth/OIDC 服务可能使用 `scp`、`scope`，
或 FastMCP JWT verifier 支持的兼容 claim。

## OAuth 发现端点

服务会暴露：

```text
/.well-known/oauth-protected-resource
/.well-known/oauth-protected-resource/mcp
/.well-known/oauth-authorization-server
```

`MCP_OAUTH_ISSUER` 控制 MCP 客户端看到的授权服务器 issuer。对于通用 OAuth/OIDC
服务，这通常就是你的认证服务公网 origin。

## ChatGPT Connector 配置

在 ChatGPT 创建连接器时可以填写：

```text
Server URL: https://mcp.example.com/mcp
OAuth client ID: <你的授权服务器里的 client id>
OAuth client secret: <你的授权服务器里的 client secret>
Authorization URL: https://auth.example.com/authorize
Token URL: https://auth.example.com/token
Scope: terminal.run
```

如果 ChatGPT 在 OAuth 流程中发送 `resource` 参数，请让 `MCP_JWT_AUDIENCE` 与授权服务器
为该 resource 签发的 access token audience 保持一致，通常是完整 MCP resource URL：

```text
MCP_JWT_AUDIENCE=https://mcp.example.com/mcp
```

## Microsoft Entra ID 直连模式

你也可以让 MCP 服务器直接验证 Entra ID token：

```text
MCP_AUTH_MODE=entra
MCP_ENTRA_TENANT_ID=<tenant-id>
MCP_ENTRA_AUDIENCE=api://<api-application-client-id>
MCP_REQUIRED_SCOPES=terminal.run
MCP_ENTRA_ALLOWED_OIDS=<allowed-user-object-id>[,<another-object-id>]
```

通常需要两个应用注册：

```text
1. API app：暴露 terminal.run delegated scope。
2. Client app：配置 MCP 客户端的 redirect URI 和 client secret。
```

`MCP_ENTRA_ALLOWED_OIDS` 是可选项，但强烈建议配置。配置后，只有这些 Entra 用户
object ID 可以调用 `run_command`。

## 本地测试模式

Bearer token 模式：

```text
MCP_AUTH_MODE=bearer
MCP_BEARER_TOKEN=<random token>
```

开发用内存 OAuth 模式：

```text
MCP_AUTH_MODE=memory_oauth
MCP_PUBLIC_BASE_URL=https://mcp.example.com
MCP_RESOURCE_BASE_URL=https://mcp.example.com
MCP_OAUTH_CLIENT_ID=terminal-mcp
MCP_OAUTH_CLIENT_SECRET=<random secret>
MCP_OAUTH_REDIRECT_URIS=https://chatgpt.com/connector/oauth/<connector-id>
```

不要在生产环境使用 `memory_oauth`。它的 token 和 client registration 都保存在内存中，
服务重启后会丢失。

## systemd

示例 unit 文件：

```text
examples/terminal-mcp.service
```

典型目录结构：

```text
/opt/terminal-mcp/server.py
/opt/terminal-mcp/.venv
/etc/terminal-mcp/env
```

安装并启动：

```bash
sudo cp examples/terminal-mcp.service /etc/systemd/system/terminal-mcp.service
sudo systemctl daemon-reload
sudo systemctl enable --now terminal-mcp.service
```

## 审计日志

命令调用会以 JSON Lines 形式追加到 `MCP_AUDIT_LOG`。审计记录包含命令元数据和非敏感
认证上下文，不会记录 access token。

## 安全建议

- 尽量使用满足需求的最低 Linux 权限运行服务。
- 在授权服务器中严格限制 `terminal.run` 的签发对象。
- 在服务前放置 HTTPS、WAF 或反向代理。
- client secret 应保存在 OAuth client 或授权服务器侧，不要放在这个 MCP 资源服务器里。
- 定期轮换密钥并审查审计日志。
