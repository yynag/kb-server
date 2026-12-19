# kb — 通用知识库基座

`kb` 提供 MCP 知识库检索服务（Streamable HTTP）及本地 embedding 服务（TEI）。本文仅说明安装与启动。

## 1. 获取预构建二进制

从 GitHub Releases 下载对应平台的资产（由 `.github/workflows/build.yml` 构建）：

| 平台 | 资产名 |
|---|---|
| Linux amd64 | `kb-linux-amd64` |
| Linux arm64 | `kb-linux-arm64` |
| macOS amd64 | `kb-darwin-amd64` |
| macOS arm64 | `kb-darwin-arm64` |
| Windows amd64 | `kb-windows-amd64.exe` |

以 Linux amd64 为例，放到项目的 `bin/kb` 并添加可执行权限：

```bash
mkdir -p bin
mv kb-linux-amd64 bin/kb
chmod +x bin/kb
```

`bin/` 会在运行时只读挂载到容器 `/app`，容器实际执行 `/app/kb serve`。镜像内不含 Go 工具链，也不在 Docker 内编译；`bin` 目录位置可用 `KB_BIN_DIR` 修改。容器需要 Linux 二进制（`kb-windows-amd64.exe` 供 Windows 本机直接运行）。

## 2. 配置 `.env`

```bash
cp .env.example .env
```

按需编辑 `.env`（留空即使用默认值）：

| 变量 | 说明 | 默认值 |
|---|---|---|
| `KB_ADMIN_TOKEN` | 管理录入 API（`/admin/v1/...`）的 Bearer Token；留空则禁用该 API | 空 |
| `KB_MCP_TOKEN` | MCP 端点（`/mcp`）的 Token；留空则回退 `KB_ADMIN_TOKEN`，两者皆空则禁用 `/mcp` | 空 |
| `KB_BIN_DIR` | 宿主机预构建二进制目录，只读挂载到 `/app` | `./bin` |
| `QDRANT_URL` | Compose 内 Qdrant 地址 | `http://qdrant:6333` |
| `QDRANT_COLLECTION` | 查询的 Qdrant collection | `kb` |
| `QDRANT_API_KEY` | Qdrant API key（启用鉴权时填写） | 空 |
| `EMBEDDING_URL` | embedding 服务地址 | `http://embedding:80` |
| `EMBEDDING_MODEL` | embedding 模型名 | `BAAI/bge-m3` |
| `KB_MODELS_VOLUME` | TEI 模型缓存命名卷名（可指向已有缓存卷复用） | `kb_models` |

## 3. 启动

Compose 会一并启动 Qdrant（宿主端口 `9024`，gRPC 仅 `127.0.0.1:6334`）、`kb` 与 embedding；Qdrant 复用现有命名卷 `qdrant_storage` / `qdrant_snapshots`。在项目根目录执行：

```bash
docker compose up -d
```

将启动 `kb`（宿主端口 `9025`，SQLite 数据保存在命名卷 `kb_data:/data`）、`qdrant`（宿主端口 `9024`）与 `embedding`（TEI，GPU 预留，内部端口 80，并仅供宿主机录入通过 `127.0.0.1:9030` 访问）。首次启动 embedding 会把模型下载到 `kb_models` 卷，就绪需数分钟。

## 4. 验证

- 健康检查：`http://127.0.0.1:9025/healthz`
- MCP 端点（Streamable HTTP）：`http://127.0.0.1:9025/mcp`（需 `Authorization: Bearer <KB_MCP_TOKEN>` 或 `?token=<KB_MCP_TOKEN>`；`KB_MCP_TOKEN` 未设时用 `KB_ADMIN_TOKEN`）
- 管理录入 API：`http://127.0.0.1:9025/admin/v1/...`（需 `Authorization: Bearer <KB_ADMIN_TOKEN>`）

```bash
curl http://127.0.0.1:9025/healthz
```

## 5. 本地构建与测试（可选）

需要 Go 1.25+：

```bash
mkdir -p bin
go build -o bin/kb .
go test ./...
```

`go build -o bin/kb .` 的产物可直接被 Compose 的 `./bin:/app` 挂载使用。
