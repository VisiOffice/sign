# syntax=docker/dockerfile:1

# 1. The web app: web/dist, embedded into the binary by package web.
FROM node:22-bookworm-slim AS web
WORKDIR /src/web
# pnpm at the version package.json pins (packageManager).
RUN corepack enable
COPY web/package.json web/pnpm-lock.yaml ./
RUN corepack install && pnpm install --frozen-lockfile
COPY web/ ./
RUN pnpm build && test -f dist/index.html

# 2. One static binary with the web app inside.
FROM golang:1.27-bookworm AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
COPY --from=web /src/web/dist ./web/dist
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X github.com/VisiOffice/sign/internal/server.Version=${VERSION}" -o /out/visisign ./cmd/visisign
# /data holds the SQLite database (data/visisign.db) and disk storage (data/files), owned by
# the unprivileged user. Built-in defaults are relative to the working directory, /.
RUN mkdir -p /out/data/files

# 3. Nothing else: the binary, CA certificates (SMTP, S3, OIDC over TLS) and /data.
FROM scratch
WORKDIR /
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=build /out/visisign /visisign
COPY --from=build --chown=65532:65532 /out/data /data
VOLUME /data
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/visisign"]
CMD ["serve"]
