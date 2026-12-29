# syntax=docker/dockerfile:1.10

FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine AS builder

WORKDIR /src

RUN apk add --no-cache ca-certificates tzdata

COPY go.mod go.sum* ./
RUN if [ -f go.sum ]; then go mod download; fi

COPY cmd/ ./cmd/
COPY db/ ./db/
COPY internal/ ./internal/

ARG TARGETOS=linux
ARG TARGETARCH=amd64
ARG VERSION=dev
ARG COMMIT=none
ARG BUILD_DATE=unknown

RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath \
    -ldflags="-s -w \
      -X github.com/living-metal/bronze/internal/buildinfo.Version=${VERSION} \
      -X github.com/living-metal/bronze/internal/buildinfo.Commit=${COMMIT} \
      -X github.com/living-metal/bronze/internal/buildinfo.BuildDate=${BUILD_DATE}" \
    -o /out/bronze ./cmd/bronze

FROM gcr.io/distroless/static-debian12:nonroot

LABEL org.opencontainers.image.title="Bronze" \
      org.opencontainers.image.description="Self-hosted financial webhook hub with receipt and delivery history" \
      org.opencontainers.image.source="https://github.com/living-metal/bronze" \
      org.opencontainers.image.url="https://livingmetal.dev/bronze" \
      org.opencontainers.image.licenses="MIT"

COPY --from=builder /out/bronze /usr/local/bin/bronze

USER nonroot:nonroot
ENTRYPOINT ["/usr/local/bin/bronze"]
CMD ["version"]
