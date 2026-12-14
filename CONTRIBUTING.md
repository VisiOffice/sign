# Contributing

Thanks for helping. VisiSign is AGPL-3.0; by contributing you agree your work is released under
the same licence.

## Sign off every commit (DCO)

We use the [Developer Certificate of Origin](https://developercertificate.org/) instead of a
contributor licence agreement. Add a `Signed-off-by` line to each commit to certify that you wrote
the change or otherwise have the right to submit it:

```sh
git commit -s -m "Describe the change"
```

## Before opening a pull request

```sh
gofmt -l .        # prints nothing
go vet ./...
go test ./...
```

Read `AGENTS.md` (conventions and invariants) and `docs/ARCHITECTURE.md` first. Security issues:
see `SECURITY.md`, not the issue tracker.
