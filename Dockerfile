# Pinned to the multi-architecture manifest so builds are reproducible.
# Dependabot keeps the tag and digest current.
FROM python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7 AS runtime

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONHASHSEED=0 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

LABEL org.opencontainers.image.title="ARTF" \
      org.opencontainers.image.description="Automated Red-Team Fuzzer for safety classifiers" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.source="https://github.com/ajaybe-ops/artf"

WORKDIR /app

RUN addgroup --system artf && adduser --system --ingroup artf artf

COPY pyproject.toml README.md LICENSE NOTICE ./
COPY arif ./arif
RUN pip install .

COPY scripts ./scripts
RUN mkdir -p /app/runs && chown -R artf:artf /app

USER artf

ENTRYPOINT ["python", "-m", "arif.cli"]
CMD ["run", "--campaign", "demo", "--target", "mock", "--max-nodes", "200", "--out", "/app/runs"]
