# Aftershock with Semgrep and the dashboard, ready to run.
#
#   docker build -t aftershock .
#   docker run --rm -v aftershock-data:/data -e ANTHROPIC_API_KEY aftershock hunt GHSA-xxxx-xxxx-xxxx
#   docker run --rm -v aftershock-data:/data -v "$PWD:/src:ro" aftershock scan /src
#   docker run --rm -it -v aftershock-data:/data aftershock user add alice
#   docker run --rm -p 8000:8000 -v aftershock-data:/data aftershock serve --host 0.0.0.0
#
# Data (database, rules, caches) lives in /data. The container runs as an unprivileged user.

# Base image pinned by digest: rebuilds use exactly the image that was reviewed.
ARG PYTHON_IMAGE=python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016

FROM ${PYTHON_IMAGE} AS build
WORKDIR /build
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN python -m pip install --no-cache-dir --quiet build==1.2.2.post1 \
 && python -m build --wheel --outdir /dist

FROM ${PYTHON_IMAGE}
LABEL org.opencontainers.image.title="Aftershock" \
      org.opencontainers.image.description="Turn one security fix into validated Semgrep rules and hunt for variants of the same bug." \
      org.opencontainers.image.source="https://github.com/Mohith-c7/Aftershock" \
      org.opencontainers.image.licenses="Apache-2.0"
# git: scans and validation check out repositories.
RUN apt-get update \
 && apt-get install -y --no-install-recommends git ca-certificates \
 && rm -rf /var/lib/apt/lists/*
COPY --from=build /dist /tmp/dist
# Semgrep pinned to the version the GitHub Action uses, so results match.
RUN python -m pip install --no-cache-dir --quiet "$(ls /tmp/dist/*.whl)[web]" "semgrep==1.186.0" \
 && rm -rf /tmp/dist \
 && useradd --create-home --uid 10001 aftershock \
 && mkdir /data && chown aftershock /data
USER aftershock
ENV AFTERSHOCK_HOME=/data \
    PYTHONUNBUFFERED=1 \
    SEMGREP_SEND_METRICS=off \
    SEMGREP_ENABLE_VERSION_CHECK=0
WORKDIR /data
VOLUME ["/data"]
EXPOSE 8000
ENTRYPOINT ["aftershock"]
CMD ["--help"]
