# syntax=docker/dockerfile:1
FROM golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod go.sum* ./
COPY . .
# Checks every module against go.sum before building.
RUN go mod tidy && go mod verify
# Upload folder owned by the image's unprivileged user (uid 65532); the named
# volume mounted there starts with this ownership.
RUN mkdir -p /out-data/uploads
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/api ./cmd/api \
 && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/gateway ./cmd/gateway \
 && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/auditverify ./cmd/auditverify

# Distroless: no shell, no package manager, runs as an unprivileged user.
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/ /usr/local/bin/
COPY --from=build --chown=65532:65532 /out-data/ /data/
USER nonroot:nonroot
ENTRYPOINT ["/usr/local/bin/api"]
