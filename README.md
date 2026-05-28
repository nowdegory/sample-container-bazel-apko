# hello — sample container image for scanner assessment

A minimal container image built with **Bazel**, containing a small **Go** binary on a **Wolfi** base built with **apko**. The image is intentionally simple so the artifacts (OCI layout, Docker tarball, CycloneDX SBOM) can be fed to container vulnerability scanners (Trivy, Grype, …) to assess how well they detect and report the components it ships.

## What's in the image

- **Base** (`base/apko.yaml`): Wolfi packages
  - `wolfi-baselayout`
  - `ca-certificates-bundle`
  - `tzdata`
- **Application**: `cmd/hello`, a Go binary (linux/amd64, `pure` + `static`) that prints one JSON log line:
  - `github.com/google/uuid` (direct)
  - `github.com/sirupsen/logrus` (direct)
  - `golang.org/x/sys` (indirect, via logrus)

Both sets of components are reflected in the generated SBOM, so a scanner that consumes the SBOM (or scans the image directly) should report all six components plus any matching advisories.

## Repo layout

```
.
├── MODULE.bazel              # bzlmod: rules_go, gazelle, rules_oci, rules_apko, rules_pkg
├── BUILD.bazel               # //:image (OCI layout), //:load (docker tarball), //:sbom
├── base/
│   ├── apko.yaml             # Wolfi base image config
│   ├── apko.lock.json        # resolved apk versions + hashes
│   └── BUILD.bazel           # //base:base apko_image
├── cmd/hello/
│   ├── main.go               # the sample app
│   └── BUILD.bazel           # //cmd/hello:hello go_binary
├── tools/
│   └── sbom_from_apko_lock.py  # apko.lock.json + go.mod/go.sum → CycloneDX 1.6
├── go.mod / go.sum
└── Makefile
```

## Build

```sh
make image     # bazel build //:image          → bazel-bin/image/  (OCI layout dir)
make tarball   # bazel build //:load --output_groups=+tarball
               #                                  → bazel-bin/load/tarball.tar (docker load -i)
make load      # bazel run //:load              → loads hello:latest into Docker daemon
                                                  and re-tags it as $(REGISTRY)/$(REPOSITORY):$(TAG)
make run       # docker run --rm $(REGISTRY)/$(REPOSITORY):$(TAG)
make all       # image + sbom
make help      # list all targets
```

## SBOM

```sh
make sbom
```

Produces two files:

- `bazel-bin/sbom.cdx.json` — **CycloneDX 1.6** JSON. Built entirely with Bazel: a Python `genrule` reads `base/apko.lock.json`, `go.mod`, and `go.sum` and emits one document covering apk packages (with SHA-256 of the apk payload) and Go modules (with `pkg:golang/...` purls and `h1:` hashes as properties). Deterministic — no timestamps, serial number derived from a hash of the inputs.
- `bazel-bin/sbom.syft.json` — same components in Syft's native JSON format, produced via `syft convert`. Useful as input to Grype.

## Scanning

```sh
make trivyscan   # trivy image $(REGISTRY)/$(REPOSITORY):$(TAG)
make grypescan   # grype sbom:bazel-bin/sbom.syft.json
```

Both targets require the respective CLI to be installed and on `$PATH`. `trivyscan` scans the loaded Docker image; `grypescan` consumes the Syft-format SBOM (Grype's preferred input).

## Publishing for testing

The image is tagged for [ttl.sh](https://ttl.sh), a free anonymous container registry that auto-expires images. Defaults:

| Variable     | Default                                  |
| ------------ | ---------------------------------------- |
| `REGISTRY`   | `ttl.sh`                                 |
| `REPOSITORY` | `88a687e2-bd93-4837-8550-02c4f52677ff/hello` |
| `TAG`        | `1h`                                     |

Override per-invocation:

```sh
make push REGISTRY=ghcr.io REPOSITORY=me/hello TAG=v0.1
```

## Notes / caveats

- Pinned to **linux/amd64** throughout — `apko_image(architecture = "amd64")` and `go_binary(goarch = "amd64")`. On Apple Silicon, Docker Desktop emulates it; scanners don't care.
- The Bazel target `//:image` produces an **OCI layout directory**, not a tarball — that's why `make tarball` exists to materialise the docker-format `.tar` via `--output_groups=+tarball` on `//:load`.
- The SBOM script reads `go.mod`/`go.sum` rather than the binary's `BuildInfo`. After `go mod tidy` they should be identical; if you want a tighter binding, swap in `go version -m`.
- The Python `genrule` uses the host `python3`, so the SBOM build is **not fully hermetic**. Wire up `rules_python` if hermeticity matters for your assessment.
