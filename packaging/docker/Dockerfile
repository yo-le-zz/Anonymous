# docker build -f packaging/docker/Dockerfile -t anonymous-server .
FROM rust:1.91-slim-trixie AS rust

FROM python:3.12-slim-trixie AS builder
COPY --from=rust /usr/local/cargo /usr/local/cargo
COPY --from=rust /usr/local/rustup /usr/local/rustup
ENV CARGO_HOME=/usr/local/cargo RUSTUP_HOME=/usr/local/rustup PATH=/usr/local/cargo/bin:$PATH
RUN apt-get update && apt-get install -y --no-install-recommends build-essential cmake clang libclang-dev libffi-dev \
    && pip install --no-cache-dir "uv>=0.11,<1"
WORKDIR /build
COPY pyproject.toml uv.lock README.md ./
COPY rust ./rust
COPY src ./src
RUN uv export --frozen --no-dev --no-emit-project -o /build/requirements.txt \
    && uv build --wheel -o /build/dist \
    && pip wheel --no-cache-dir --require-hashes -r /build/requirements.txt -w /build/wheels

FROM python:3.12-slim-trixie
RUN groupadd --system anonymous \
    && useradd --system --gid anonymous --home-dir /data --shell /usr/sbin/nologin anonymous
COPY --from=builder /build/requirements.txt /build/dist/*.whl /tmp/
# Dépendances précompilées dans l'étape précédente : certaines architectures
# n'ont pas de paquet prêt à l'emploi et l'image finale n'a pas de compilateur.
COPY --from=builder /build/wheels /tmp/wheels
RUN pip install --no-cache-dir --no-index --no-deps /tmp/wheels/*.whl /tmp/*.whl \
    && rm -rf /tmp/* \
    && mkdir -p /data/files \
    && chown -R anonymous:anonymous /data
COPY packaging/server.toml /app/server.toml.example
COPY --chmod=0755 packaging/docker/docker-entrypoint.sh /app/docker-entrypoint.sh

VOLUME ["/data"]
EXPOSE 8000
ENV ANONYMOUS_SERVER_CONFIG=/data/server.toml PYTHONUNBUFFERED=1
USER anonymous
WORKDIR /data
ENTRYPOINT ["/app/docker-entrypoint.sh"]
CMD ["anonymous-server"]
