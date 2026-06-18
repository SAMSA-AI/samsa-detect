# samsa-detect: public AI-content detection API (Samsa EU AI Act Article 50).
# Standalone image; does NOT depend on daku-main. Build context is samsa-detect/.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

ENV APP_HOME=/app
RUN mkdir -p $APP_HOME
WORKDIR $APP_HOME

# Minimal system deps. No ffmpeg/libpq: this scaffold is stateless and does no
# media processing (detection logic lands in E5.2).
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    && rm -rf /var/lib/apt/lists/*

RUN pip install --no-cache-dir uv

# Copy lockfiles first to leverage Docker layer caching.
COPY pyproject.toml uv.lock ./

ENV UV_PROJECT_ENVIRONMENT=/app/.venv
RUN uv sync --frozen --no-dev

ENV PATH="/app/.venv/bin:$PATH"

# Copy application code and launch script.
COPY app ./app
COPY start.sh /start.sh
RUN chmod +x /start.sh

# Non-root runtime.
RUN useradd -m appuser
USER appuser

EXPOSE 8080

CMD ["/start.sh"]
