# Contributing guidelines

If you would like to contribute code to Ghostunnel you can do so through GitHub
by forking the repository and sending a pull request.

When submitting code, please make efforts to follow existing conventions and
style in order to keep the code as readable as possible. Please also make sure
all tests pass by running `go tool mage test:all`, and format your code with `go fmt`.

## Go Toolchain Setup

This project requires the Go version specified in `go.mod`. If the default `go`
on PATH is older, Go tries to [download the required toolchain](https://go.dev/doc/toolchain)
and fails if it cannot.

**Cloud development environments:** Some environments (such as Claude Code on
the web) install multiple Go versions side-by-side under `/usr/local/`. The
default `/usr/local/go/` may be older than what this project requires. Check
for a matching version (e.g. `/usr/local/go<VERSION>/bin/go`) and prepend it
to your PATH:

```bash
# Find available Go versions
ls /usr/local/go*/bin/go

# Use the version that matches go.mod (check with: grep '^go ' go.mod)
export PATH="/usr/local/go<VERSION>/bin:$PATH"
go version
```

Mage is available as a Go tool dependency (no separate install needed):

```bash
go tool mage -l   # list all targets
```

## Build & Test Commands

This project uses [mage](https://magefile.org) as the build system (defined in `magefile.go`).
Invoke it via `go tool mage` (not a standalone `mage` binary):

```bash
go tool mage go:build              # Build binary
go tool mage go:lint               # Run golangci-lint (config: .golangci.yml)
go tool mage test:all              # Unit + integration tests with merged coverage
go tool mage test:unit             # Go unit tests only
go tool mage test:race             # Go unit tests under the race detector
go tool mage test:integration      # Python integration tests only
go tool mage test:docker           # Full suite in Docker (includes PKCS#11/SoftHSM)
go tool mage test:keys             # Generate test certificates in test-keys/
go tool mage test:bench            # Go microbenchmarks with allocation stats
go tool mage go:man                # Generate the man page (ghostunnel.1) from the built binary
go tool mage website:manpages      # Regenerate docs/reference/manpage-*.md for Linux and macOS (needs pandoc)
go tool mage website:manpage       # Regenerate only this platform's page, natively (what CI checks)
go tool mage docker:build          # Build Docker images
go tool mage sbom:generate PATH    # Generate SPDX/CycloneDX SBOMs for a binary or dist/ dir (needs syft)
go tool mage -l                    # List all available targets
```

### Running a Single Test

```bash
go test -v -run TestName ./...                   # Single Go unit test
go test -v ./auth/...                            # All tests in a package
go tool mage test:single test-server-pem-rsa     # Single integration test (via mage)
cd tests && python3 test-server-pem-rsa.py       # Single integration test (directly)
```

### Linting

The project uses golangci-lint with configuration in `.golangci.yml`:

```bash
go tool mage go:lint
```

golangci-lint is declared in a separate Go module under `tools/` (not in the
main `go.mod`) so that its large dependency graph cannot conflict with
ghostunnel's own dependencies. The lint target builds it from that module
into `tools/bin/` and runs it from the repository root. To bump golangci-lint:

```bash
cd tools && go get -tool github.com/golangci/golangci-lint/v2/cmd/golangci-lint@latest && go mod tidy
```

### Benchmarks

To run benchmarks, use the test:bench target in mage on your branch and on
the commit it is based on, then compare with
[benchstat](https://pkg.go.dev/golang.org/x/perf/cmd/benchstat):

```bash
go tool mage test:bench > /tmp/bench-head.txt        # on your branch
git checkout <base-commit>
go tool mage test:bench > /tmp/bench-base.txt        # on the base
benchstat /tmp/bench-base.txt /tmp/bench-head.txt
```

### Man Pages

The man page is generated from the binary (`ghostunnel --help-man`) using the
troff template in `doc.go`; `go tool mage go:man` writes it to `ghostunnel.1`.
The website pages under `docs/reference/` are produced from it with pandoc and
are checked in. After changing a flag or `doc.go`, run
`go tool mage website:manpages` and commit the result. It works on Linux and
macOS (not Windows, whose binary lacks `--syslog` and has `--eventlog`): the
host's page is generated natively, and for the other platform the binary
documents that platform's flags from the `platformFeatures` table in `doc.go`
(set `GHOSTUNNEL_MANPAGE_GOOS` to use it by hand).

CI (`lint.yml`) regenerates each page natively on its own platform, without
the table, and fails if it differs from the checked-in file. So a stale page,
or a `platformFeatures` table that no longer matches the real builds, both
fail CI. **If you add a flag that only exists on some platforms or builds,
register it in `init()` in `main.go` and update `platformFeatures`**; see the
comments there. CI pins the pandoc version; use the same version locally if
the output differs.

### Viewing Coverage

```bash
go tool cover -html coverage/all.profile
```

## Integration Tests

Ghostunnel relies heavily on integration tests written in Python that
run checks on a live instance. If you are adding new features or changing
existing behavior, please add/update the integration tests in the `tests/`
directory accordingly. The tests use the `tests/common.py` helper module
(certificate issuing and inspection helpers live in `tests/crypto.py` and are
re-exported by `common`). ML-DSA certificates, keys and keystores are checked
in under `tests/testdata/mldsa/`; `copy_mldsa_fixtures()` copies them into a
test's working directory.

### Prerequisites

1. **Go** at the version specified in `go.mod` on PATH (see "Go Toolchain Setup" above).
2. **Python 3** with packages used by the test harness (typically already available).
3. The **`openssl`** command-line tool on PATH (the tests issue their own
   throwaway certificates). `keytool` is optional; tests that need it skip
   themselves without it.

### Running Integration Tests

```bash
go tool mage test:integration                              # all integration tests
go tool mage test:single test-server-pem-rsa               # single test by name
GHOSTUNNEL_TEST_PARALLEL=4 go tool mage test:integration   # control parallelism
```

Integration tests run in parallel by default (up to `NumCPU`, capped at 16; one at a time on Windows).
Set `GHOSTUNNEL_TEST_PARALLEL` to control the number of concurrent tests (may exceed the default cap).

The integration test runner first builds a coverage-instrumented binary with
`go build -cover -tags coverage`. Each Python test starts that binary with
`GOCOVERDIR` pointing at a per-run directory; the `coverage` build tag (see
`coverage_enabled.go`) flushes counters on exit so data survives
signal-triggered shutdowns. After the run, `go tool covdata textfmt` converts
the binary coverage data to a text profile, which is then merged with the
unit-test profile.

## Architecture Overview

### Key Packages

- **main** (`main.go`): CLI flags, server/client mode dispatch, signal handling
- **certloader**: Certificate abstraction (`TLSConfigSource` interface) supporting PEM, PKCS#12, JCEKS, PKCS#11, SPIFFE, ACME, macOS/Windows keychain — with hot-reload
- **auth**: Access control via X.509 cert fields (CN, OU, DNS/URI/IP SAN)
- **proxy**: Connection forwarding, connection limits (semaphore), PROXY protocol v2
- **policy**: OPA integration for declarative access control
- **socket**: TCP/UNIX socket binding, systemd/launchd socket activation
- **wildcard**: Glob-style URI pattern matching
- **certstore**: Platform-specific keychain (macOS/Windows)
- **Conditional compilation**: Platform-specific features use build tags (e.g., `pkcs11_enabled.go`/`pkcs11_disabled.go`, `landlock_linux.go`/`landlock_other.go`)

## Logging and Error Message Conventions

### Log messages

- Use lowercase (proper nouns such as Windows and SPIFFE are excepted).
- No trailing `\n` in messages, as `log.Logger` appends one automatically.
- Severity prefixes: only `error:`, `warning:`, or `note:`; message text after prefix stays lowercase.
- Format error values with `%v`, not `%s`. This applies only to logging; `fmt.Errorf` should use `%w`.

### Returned errors

- Lowercase, no trailing punctuation.
- Never embed the word "error" in the message text (e.g. `"unable to open file"`, not `"error opening file"`).
- Preferred verb style: **"unable to X"** — avoid "failed to X", "could not X", "couldn't X".
- Wrap causes with `%w`; quote paths, names, and user input with `%q`.
- Use `errors.New` when there is nothing to format.
- Use sentinel error variables (`var ErrFoo = ...`) for errors that are repeated or compared with `errors.Is`.
- Bare gerund context wraps are acceptable: `fmt.Errorf("reading alias: %w", err)` is idiomatic Go and does not need to be rewritten as `"unable to read alias: %w"`.

### Fatal startup errors

Fatal startup errors are reported once, by `main()`, not logged at each failure site.

### Fixed log strings

The following substrings appear in Python integration tests and **must not be reworded** without updating the corresponding tests in lockstep:

- `"opening pipe"`, `"closed pipe"`, `"error during copy"`, `"error on dial"`, `"error on TLS handshake"`, `"listening"`, `"reloading"`
