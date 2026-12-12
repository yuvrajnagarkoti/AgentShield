FROM python:3.12-slim
COPY --from=ghcr.io/astral-sh/uv:latest /uv /usr/local/bin/uv
WORKDIR /app/backend
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy PYTHONUNBUFFERED=1
COPY pyproject.toml uv.lock ./
RUN uv sync --frozen --no-dev --no-install-project
COPY . .
RUN uv sync --frozen --no-dev
EXPOSE 8000
# seed only when the database is empty, then serve
CMD ["sh", "-c", "uv run python -m agentshield.seed --if-empty && uv run uvicorn agentshield.api.app:app --host 0.0.0.0 --port 8000"]
