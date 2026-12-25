# syntax=docker/dockerfile:1.7
# ALA container image: non-root, no shell needed at runtime, read-only root filesystem friendly.
#   docker build -t ala:1.0.1 .
#   docker build --build-arg EXTRAS=postgres -t ala:1.0.1-slim .
#   docker build --build-arg EXTRAS=ml,kafka,postgres,cloud -t ala:1.0.1-lgbm .   # adds LightGBM
ARG PYTHON=3.11

FROM python:${PYTHON}-slim AS build
WORKDIR /src
RUN pip install --no-cache-dir --upgrade pip build
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN python -m build --wheel --outdir /dist

FROM python:${PYTHON}-slim AS runtime
# kafka: scale-out bus · postgres: shared store · cloud: Claude API client
# ml (LightGBM) is opt-in: ALA trains with scikit-learn, and lightgbm 4.7.0 has an unfixed advisory (docs/security.md)
ARG EXTRAS=kafka,postgres,cloud
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    VIRTUAL_ENV=/opt/ala \
    PATH=/opt/ala/bin:$PATH \
    ALA_CONFIG=/etc/ala/ala.yaml
# libgomp1 is the OpenMP runtime LightGBM needs; nothing else is installed
RUN apt-get update \
 && apt-get install -y --no-install-recommends libgomp1 \
 && rm -rf /var/lib/apt/lists/* \
 && groupadd --system --gid 10001 ala \
 && useradd --system --uid 10001 --gid ala --home-dir /var/lib/ala --shell /usr/sbin/nologin ala \
 && mkdir -p /var/lib/ala /etc/ala \
 && chown ala:ala /var/lib/ala
COPY --from=build /dist/*.whl /tmp/
RUN python -m venv /opt/ala \
 && pip install --upgrade pip \
 && pip install "$(ls /tmp/*.whl)[${EXTRAS}]" \
 && rm -f /tmp/*.whl
USER 10001:10001
WORKDIR /var/lib/ala
VOLUME ["/var/lib/ala"]
EXPOSE 8443
# plain http first: asked for https, a server without TLS logs "Invalid HTTP request received" every time
HEALTHCHECK --interval=30s --timeout=5s --start-period=60s --retries=3 CMD ["python", "-c", "import ssl,sys,urllib.request as u\nfor url in ('http://127.0.0.1:8443/api/v1/health','https://127.0.0.1:8443/api/v1/health'):\n    try:\n        u.urlopen(url, timeout=4, context=ssl._create_unverified_context() if url[4]=='s' else None); sys.exit(0)\n    except Exception: pass\nsys.exit(1)"]
ENTRYPOINT ["ala"]
CMD ["serve", "--host", "0.0.0.0", "--port", "8443"]
