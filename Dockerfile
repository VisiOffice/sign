# syntax=docker/dockerfile:1
FROM golang:1.27-bookworm AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X github.com/VisiOffice/sign/internal/server.Version=${VERSION}" -o /out/visisign ./cmd/visisign
# /data holds the SQLite database (data/visisign.db) and disk storage (data/files), owned by
# the unprivileged user. Built-in defaults are relative to the working directory, /.
RUN mkdir -p /out/data/files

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
