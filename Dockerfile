FROM golang:1.26-alpine AS builder
WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY cmd ./cmd
COPY internal ./internal
COPY scenarios ./scenarios

ARG VERSION=0.3.0
ARG COMMIT=docker
ARG BUILD_DATE=unknown
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath \
    -ldflags="-s -w -X github.com/luminariadev/ancalagon/internal/schema.Version=${VERSION} -X github.com/luminariadev/ancalagon/internal/schema.Commit=${COMMIT} -X github.com/luminariadev/ancalagon/internal/schema.BuildDate=${BUILD_DATE}" \
    -o /out/ancalagon ./cmd/ancalagon

FROM gcr.io/distroless/static-debian12:nonroot
WORKDIR /workspace
COPY --from=builder /out/ancalagon /usr/local/bin/ancalagon
EXPOSE 18792
USER 65532:65532
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 CMD ["/usr/local/bin/ancalagon", "version"]
ENTRYPOINT ["/usr/local/bin/ancalagon"]
CMD ["--help"]
