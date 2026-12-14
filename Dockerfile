# syntax=docker/dockerfile:1
FROM golang:1.27-bookworm AS build
WORKDIR /src
COPY go.mod ./
RUN go mod download
COPY . .
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X github.com/VisiOffice/sign/internal/server.Version=${VERSION}" -o /out/visisign ./cmd/visisign

FROM scratch
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=build /out/visisign /visisign
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/visisign"]
CMD ["serve"]
