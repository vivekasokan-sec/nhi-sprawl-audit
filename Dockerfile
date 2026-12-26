# linux/amd64 manifest for python:3.12-slim, confirmed 2026-12-15.
# The multi-arch index digest is sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016.
FROM python:3.15-slim@sha256:b70a7fb3e60ceaf202ec9643be7d05cfddd334840ec58c54cda64242d743e41d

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
