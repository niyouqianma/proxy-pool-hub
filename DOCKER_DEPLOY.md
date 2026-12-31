# Docker 部署说明（双网卡 / 多架构）

本项目提供 **GHCR 多架构成品镜像**（推荐，内置 `mihomo v1.19.35` 与 `pyyaml`）以及 **源码构建 / 零构建挂载**（缺失 `mihomo` 时自动下载兜底）两种部署方式。

## 方式 A：拉取 GHCR 成品镜像（推荐）

镜像支持 `linux/amd64`（使用 `amd64-compatible`，兼容无 AVX2 的老款 x86 CPU）与 `linux/arm64`：

- `ghcr.io/niyouqianma/proxy-pool-hub:latest`
- `ghcr.io/niyouqianma/proxy-pool-hub:0.2.4`

当前仓库与 GHCR 镜像均已设为 **Public**，无需登录即可直接拉取镜像。

然后使用仓库里的 `docker-compose.yml`（请将示例 IP 改为你实际空闲 IP）启动：

```bash
docker compose pull
docker compose up -d
```

升级只需：

```bash
docker compose pull && docker compose up -d
```

> **数据持久化**：只需挂载 `./data:/app/data:rw`（保存 SQLite 数据库、自动导出、Mihomo 配置与可选二进制）。如希望在宿主机直接改 `sources.toml`，请先放一份 `sources.toml` 文件再取消 `docker-compose.yml` 中对应挂载行的注释。

---

## 方式 B：本地源码构建或零构建挂载

### B1. 本地构建（自动内置 `mihomo` + `pyyaml`）

```bash
cd /path/to/proxy-pool-hub
docker build -t proxy-pool-hub:local .
```

### B2. 零构建挂载（`python:3.11-slim` + `entrypoint.sh`）

将 `docker-compose.yml` 切换为注释中「方式 B」的配置：启动时会自动检查并安装 `pyyaml` 到 `/app/data/pydeps`，若 `/usr/local/bin/mihomo` 和 `/app/data/bin/mihomo` 均不存在，会尝试从官方 Release 自动下载对应架构的 `mihomo`（可通过 `RPP_AUTO_DOWNLOAD_MIHOMO=0` 关闭）。

> 若目标机器无法直连 GitHub 下载 `mihomo`，可手动将对应平台二进制放入 `./data/bin/mihomo` 并执行 `chmod +x ./data/bin/mihomo`。

---

## 双网卡架构说明（绕过路由器透明代理）

若宿主机所在路由器开启了透明代理（如 Nikki / OpenClash），推荐使用双网卡架构避免节点探测双跳：

- **`docker_lan_net`（macvlan）**：固定 IP `<LAN_IP>`（全部外网出站与代理探测走此 IP，方便路由器按源 IP 设为直连）
- **`proxy_internal`（internal bridge）**：固定 IP `<INTERNAL_IP>`（无默认网关，不影响出站路由；供 NAS 宿主机与同网桥业务容器直连）

### 各端访问地址

- **局域网电脑 / 其他 macvlan 容器**：
  - 网页工作台：`http://<LAN_IP>:8765`
  - 代理网关：`http://<LAN_IP>:18080` ~ `18087`（同时支持 `http://` 与 `socks5://`）
- **NAS 宿主机 / 已加入 `proxy_internal` 的 bridge 容器**：
  - 网页工作台：`http://<INTERNAL_IP>:8765` 或 `http://residential-proxy-pool:8765`
  - 代理网关：`http://<INTERNAL_IP>:18080` ~ `18087` 或 `http://residential-proxy-pool:18080` ~ `18087`

*(提示：网关卡片会动态探测容器网卡并同时展示「局域网 / 内网 / 容器名」三行复制按钮，不会复制成 `0.0.0.0`。)*

### 环境变量

| 变量名 | 默认值 | 说明 |
|---|---|---|
| `RPP_HOST` | `0.0.0.0` | Web 管理端监听地址 |
| `RPP_PORT` | `8765` | Web 管理端端口 |
| `RPP_GATEWAY_LISTEN_HOST` | 沿用网关配置 | Docker 中建议设为 `0.0.0.0` |
| `RPP_AUTO_DOWNLOAD_MIHOMO` | `1` | 缺失 `mihomo` 时是否自动从官方 Release 下载（`0` 关闭） |
| `RPP_MIHOMO_VERSION` | `v1.19.35` | 自动下载时使用的 `mihomo` 版本 |
| `RPP_LAN_IP` / `RPP_INTERNAL_IP` / `RPP_CONTAINER_NAME` | 自动探测 | 可选：显式覆盖卡片显示的三类复制地址 |

### 确认 IP 空闲

部署前建议检查静态 IP 未被占用且避开路由器 DHCP 池：

```bash
docker network inspect docker_lan_net proxy_internal | grep -E "Name|IPv4Address"
ping -c 1 -W 1 <LAN_IP>
```
