# OSV-SCALIBR publishes no binaries, so it is built here. The module's checksum is checked against
# Go's public checksum database.
FROM golang:1.27.4-trixie@sha256:0265811751813d84b20ece57dc7af6c2f9832595c5e8dc3d138f05aca9f9bf28 AS scalibr
ENV CGO_ENABLED=0 GOTOOLCHAIN=local GOFLAGS=-trimpath
RUN go install -ldflags="-s -w" github.com/google/osv-scalibr/binary/scalibr@v0.5.4

FROM python:3.14.10-slim-trixie@sha256:f57c4c23b985d95deea5bc5249e2f9c8a512b4cc9d5d3fd31900cbd2f5f0a604
COPY --from=scalibr /go/bin/scalibr /usr/local/bin/scalibr
COPY src/krino_dependency_scanner /usr/local/lib/python3.14/site-packages/krino_dependency_scanner
COPY --chmod=755 bin/krino-dependency-scanner /usr/local/bin/krino-dependency-scanner
RUN python -m compileall -q /usr/local/lib/python3.14/site-packages/krino_dependency_scanner
# There is no entrypoint, since GitLab runs a job's script in a shell. It runs as root, since GitHub
# and GitLab own the checkout as different users.
CMD ["krino-dependency-scanner"]
