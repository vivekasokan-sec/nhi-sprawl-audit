# linux/amd64 manifest for python:3.12-slim, confirmed 2026-12-15.
# The multi-arch index digest is sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016.
FROM python:3.12-slim@sha256:4a68d3169325c47e1bafbb86425220f03fbdff6f079a419e8d39407183288217

WORKDIR /src
COPY requirements-dev.lock pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip install --no-cache-dir --require-hashes -r requirements-dev.lock \
    && pip install --no-cache-dir --no-deps . \
    && groupadd --system --gid 10001 nhi \
    && useradd --system --uid 10001 --gid nhi --create-home --home-dir /home/nhi --shell /usr/sbin/nologin nhi \
    && mkdir /work \
    && chown nhi:nhi /work
WORKDIR /work
USER nhi
ENTRYPOINT ["nhi-sprawl-audit"]
