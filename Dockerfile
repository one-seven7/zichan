# syntax=docker/dockerfile:1
# zichan 资产收集平台 - 单阶段构建（Go 交叉编译 + 完整运行时工具链）。
#
# 镜像内自带并预装：
#   - subfinder / naabu / httpx（projectdiscovery 官方 Linux amd64 版，落 /usr/local/bin）
#   - OneForAll（/opt/OneForAll，requirements.txt 已装好，PATH 暴露 oneforall 入口）
#   - Python3 + pip（OneForAll 运行时）、ca-certificates、tzdata
# 程序自身的「外部工具在线下载」「在线更新」功能在容器内同样可用（按 linux_amd64 平台下载）。
#
# 构建：  docker build -t zichan .
# 运行：  docker run -d --name zichan -p 9447:9447 -v zichan_data:/app/data zichan
# 或用 compose：docker compose up -d
FROM golang:1.26-bookworm AS build

WORKDIR /src
# 国内环境走 goproxy.cn（proxy.golang.org 在国内不可达会卡死 go mod download）。
ENV GOPROXY=https://goproxy.cn,direct
# 先拷依赖清单利用构建缓存，再拷源码。
COPY go.mod go.sum ./
RUN go mod download
COPY . .
# CGO_ENABLED=0：纯 Go（modernc.org/sqlite 无 cgo），产物静态、镜像无需 gcc；
# -trimpath -ldflags=-s -w：去除路径信息与符号表，减小体积。
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
    go build -trimpath -ldflags="-s -w" -o /out/zichan ./cmd/zichan

FROM debian:bookworm-slim

# ca-certificates：外部 API（GitHub/测绘平台）HTTPS 必需；
# tzdata + TZ：日志与调度时间用本地时区（默认 Asia/Shanghai）；
# curl/unzip：程序内「工具在线下载」的 zip 解压依赖 unzip，curl 供手动调试；
# nmap 供后续指纹识别增强（当前版本以 banner 抓取兜底，装上即自动激活）。
RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates tzdata curl unzip python3 python3-pip nmap \
    && rm -rf /var/lib/apt/lists/*

ENV TZ=Asia/Shanghai \
    PYTHONUNBUFFERED=1

# ---- 预装 projectdiscovery 三件套（Linux amd64）----
# 版本与 internal/tools 兜底地址保持一致；官方 zip 内二进制无扩展名。
ARG SUBFINDER_VER=2.17.0
ARG NAABU_VER=2.8.0
ARG HTTPX_VER=1.13.1
RUN set -eux; \
    for spec in \
        "subfinder projectdiscovery/subfinder ${SUBFINDER_VER}" \
        "naabu projectdiscovery/naabu ${NAABU_VER}" \
        "httpx projectdiscovery/httpx ${HTTPX_VER}"; do \
        set -- $spec; \
        name=$1; repo=$2; ver=$3; \
        url="https://github.com/${repo}/releases/download/v${ver}/${name}_${ver}_linux_amd64.zip"; \
        curl -fsSL "$url" -o "/tmp/${name}.zip" \
        || curl -fsSL "https://gh-proxy.com/${url}" -o "/tmp/${name}.zip"; \
        unzip -o "/tmp/${name}.zip" -d "/tmp/${name}" >/dev/null; \
        install -m 0755 "/tmp/${name}/${name}" /usr/local/bin/"${name}"; \
        rm -rf "/tmp/${name}" "/tmp/${name}.zip"; \
    done; \
    subfinder -version >/dev/null && naabu -version >/dev/null && httpx -version >/dev/null

# ---- 预装 OneForAll（Python 源码 + 依赖）----
# 程序的 PATH 检测（oneforall / oneforall.py）会自动发现并启用它。
ARG ONEFORALL_VER=master
RUN set -eux; \
    url="https://github.com/shmilylty/OneForAll/archive/refs/heads/${ONEFORALL_VER}.zip"; \
    curl -fsSL "$url" -o /tmp/ofa.zip || curl -fsSL "https://gh-proxy.com/${url}" -o /tmp/ofa.zip; \
    unzip -q /tmp/ofa.zip -d /opt; rm /tmp/ofa.zip; \
    mv /opt/OneForAll-${ONEFORALL_VER} /opt/OneForAll; \
    python3 -m pip install --no-cache-dir --break-system-packages -r /opt/OneForAll/requirements.txt \
    || python3 -m pip install --no-cache-dir --break-system-packages -i https://pypi.tuna.tsinghua.edu.cn/simple -r /opt/OneForAll/requirements.txt; \
    printf '#!/bin/sh\nexec python3 /opt/OneForAll/oneforall.py "$@"\n' > /usr/local/bin/oneforall; \
    chmod 0755 /usr/local/bin/oneforall

WORKDIR /app

# 二进制与前端静态资源（go:embed）合一；数据目录单独挂卷持久化。
COPY --from=build /out/zichan /app/zichan
RUN chmod 0755 /app/zichan && mkdir -p /app/data /app/logs

# 容器内默认监听 0.0.0.0:9447（config.Load 对非 Windows 环境的默认处理，
# 也可用 ZICHAN_HOST/ZICHAN_PORT 覆盖）。
ENV ZICHAN_HOST=0.0.0.0 \
    ZICHAN_PORT=9447

EXPOSE 9447

VOLUME ["/app/data"]

# naabu SYN 扫描需要 NET_RAW/NET_ADMIN；compose 里也声明了对应能力。
# 不加能力也能跑：naabu 自动降级 TCP 连接扫描（程序传 -sct）。
ENTRYPOINT ["/app/zichan"]
