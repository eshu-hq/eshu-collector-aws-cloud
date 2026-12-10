# Standalone AWS Cloud collector image: pure-Go binary plus manifest and
# fixture, built reproducibly with -trimpath. Module path is github.com/eshu-hq/eshu-collector-aws-cloud; keep the
# COPY roots when this directory becomes a new repository root.
FROM golang:1.26.12-alpine@sha256:e48d0fb2a2d1aa6959b08cc4424ac6ec0f166af3812b6beec13b56dfc401c674 AS build
RUN apk add --no-cache ca-certificates
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
# EKS nodes are linux/amd64; pin GOARCH so builds on any host (e.g. arm64
# dev boxes) produce a runnable binary. An unpinned build shipped an arm64
# image that failed with "exec format error" on ops-qa (#8852).
RUN CGO_ENABLED=0 GOARCH=amd64 go build -trimpath -ldflags='-s -w' -o /out/collector ./cmd/collector

# Base digests: Go base (1.26.12) resolved 2026-12-10 against the registry index digest
# (multi-arch; the builder selects amd64); distroless pin from 2026-09-17 is
# unchanged and still resolves. Re-pin with scripts/pin-digest.sh flow when
# bumping either base, and keep the Go base in sync with go.mod.
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=build /out/collector /usr/local/bin/collector
COPY manifest.yaml /etc/collector/manifest.yaml
COPY testdata/complete.json /var/lib/collector/complete.json
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/collector", "--sdk-stdio"]
