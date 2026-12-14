# VisiSign

Open-source e-signing. Send a PDF, people sign it from an emailed link with no account, and everyone
gets the signed PDF with a completion certificate and a tamper-evident audit trail.

- One Go binary and one container: API, signing pages and web app.
- SQLite or Postgres. Files on local disk, S3-compatible storage, or VisiOffice Drive.
- Sign in with built-in accounts (passkeys, emailed links) or any OIDC provider.
- Stamps fields without rewriting the original PDF. Optional PAdES seals protect both the signed PDF and the completion certificate.

**Status: pre-alpha.** Being built in the open. Not ready for real documents yet.
A hosted copy will run at https://sign.visioffice.app.

## Build

```sh
mise install          # or install Go 1.27
go test ./...
go run ./cmd/visisign serve
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the design.

## License

[AGPL-3.0](LICENSE). Contributions are accepted under the same licence with a Developer Certificate
of Origin sign-off; see [CONTRIBUTING.md](CONTRIBUTING.md).
