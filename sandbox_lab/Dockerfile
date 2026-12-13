# Dockerfile — MCP Security Sandbox Lab
# 建置獨立沙盒映像（不含正式專案秘密，不修改正式 Gateway）。
FROM python:3.12-slim

WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    MCP_GUARD_MODE=on \
    SANDBOX_GATEWAY_PORT=9101 \
    SANDBOX_LLM_PORT=9102

RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && pip install --no-cache-dir pyyaml

# 僅複製沙盒目錄（不含正式專案秘密檔案或資料）
COPY . /app/sandbox_lab
WORKDIR /app/sandbox_lab

# 以非 root 使用者執行（容器啟動時再由 docker-compose user 指定）
RUN useradd -m -u 1000 sandbox 2>/dev/null || true

CMD ["python3", "controller/sandbox_controller.py"]
