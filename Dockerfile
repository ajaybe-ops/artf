# Pinned to the multi-architecture manifest so builds are reproducible.
# Dependabot keeps the tag and digest current.
FROM python:3.15-slim@sha256:b70a7fb3e60ceaf202ec9643be7d05cfddd334840ec58c54cda64242d743e41d AS runtime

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
