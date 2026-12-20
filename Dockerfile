# The only place that says which Python the image has. Every stage below follows it.
FROM python:3.15.2-slim-trixie@sha256:08a4c22c92b79ec821a7ad49768480039ee5b7accac3955228e75366e30abc8e AS python

# OSV-SCALIBR publishes no binaries, so it is built here. The module's checksum is checked against
# Go's public checksum database.
FROM golang:1.27.4-trixie@sha256:0265811751813d84b20ece57dc7af6c2f9832595c5e8dc3d138f05aca9f9bf28 AS scalibr
ENV CGO_ENABLED=0 GOTOOLCHAIN=local GOFLAGS=-trimpath
RUN go install -ldflags="-s -w" github.com/google/osv-scalibr/binary/scalibr@v0.5.4
RUN cp /go/pkg/mod/github.com/google/osv-scalibr@*/LICENSE /LICENSE

FROM ghcr.io/astral-sh/uv:0.13.13@sha256:b22461f453ec935bce4a4c3f81f6a0b108868936a28d19ba268187a561bb27af AS uv

FROM python AS build
COPY --from=uv /uv /usr/local/bin/uv
ENV UV_PROJECT_ENVIRONMENT=/opt/krino UV_PYTHON=/usr/local/bin/python3 UV_PYTHON_DOWNLOADS=never \
    UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_NO_CACHE=1
WORKDIR /build
COPY pyproject.toml uv.lock ./
COPY src src
RUN uv sync --frozen --no-dev --no-editable

# The tests, on the same Python and OSV-SCALIBR as the image.
FROM build AS test
COPY --from=scalibr /go/bin/scalibr /usr/local/bin/scalibr
RUN uv sync --frozen --no-editable
COPY tests tests
ENV KRINO_REQUIRE_SCALIBR=1
CMD ["/opt/krino/bin/pytest", "-p", "no:cacheprovider"]

FROM python
COPY --from=scalibr /go/bin/scalibr /usr/local/bin/scalibr
COPY --from=build /opt/krino /opt/krino
COPY --from=scalibr /LICENSE /usr/share/licenses/osv-scalibr/LICENSE
COPY LICENSE /usr/share/licenses/krino-dependency-scanner/LICENSE
COPY --chmod=755 bin/krino-dependency-scanner /usr/local/bin/krino-dependency-scanner
# There is no entrypoint, since GitLab runs a job's script in a shell. It runs as root, since GitHub
# and GitLab own the checkout as different users.
CMD ["krino-dependency-scanner"]
ARG VERSION=dev REVISION=unknown
LABEL org.opencontainers.image.title="Krino dependency scanner" \
      org.opencontainers.image.source="https://github.com/krino-sec/dependency-scanner" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.version="$VERSION" \
      org.opencontainers.image.revision="$REVISION"
