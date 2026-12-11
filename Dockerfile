FROM python:3.12-slim AS runtime

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

RUN addgroup --system artf && adduser --system --ingroup artf artf

COPY pyproject.toml README.md ./
COPY arif ./arif
RUN pip install .

COPY scripts ./scripts
RUN mkdir -p /app/runs && chown -R artf:artf /app

USER artf

ENTRYPOINT ["python", "-m", "arif.cli"]
CMD ["run", "--campaign", "demo", "--target", "mock", "--max-nodes", "200", "--out", "/app/runs"]
