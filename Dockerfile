FROM --platform=$BUILDPLATFORM golang:1.26-bookworm AS build
RUN apt-get update && apt-get install -y --no-install-recommends libcap2-bin \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd/ ./cmd/
COPY internal/ ./internal/
ARG TARGETOS
ARG TARGETARCH
ARG VERSION=dev
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" -o /out/ ./cmd/blind-compassd ./cmd/blind-compassctl
# Retain the one permitted capability across exec as the unprivileged user.
RUN setcap cap_net_bind_service=ep /out/blind-compassd \
    && mkdir -p /data/blind-compass

FROM gcr.io/distroless/static-debian12
ARG VERSION=dev
LABEL org.opencontainers.image.title="Blind Compass" \
      org.opencontainers.image.vendor="IKELOS" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.source="https://github.com/ikelos-group/BLIND-COMPASS"
COPY --from=build /out/blind-compassd /out/blind-compassctl /usr/local/bin/
COPY --from=build --chown=65532:65532 /data/ /var/lib/
COPY LICENSE THIRD_PARTY_NOTICES.md /usr/share/doc/blind-compass/
COPY notices/ /usr/share/doc/blind-compass/notices/
WORKDIR /var/lib/blind-compass
VOLUME ["/var/lib/blind-compass"]
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/blind-compassd"]
