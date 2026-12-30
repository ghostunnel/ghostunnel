//go:build mage

package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"text/template"
	"time"

	"github.com/magefile/mage/mg"
	"github.com/magefile/mage/sh"
	"golang.org/x/mod/semver"
	"software.sslmate.com/src/go-pkcs12"
)

type Go mg.Namespace
type Apple mg.Namespace
type Git mg.Namespace
type Test mg.Namespace
type Docker mg.Namespace
type Website mg.Namespace
type Github mg.Namespace
type Sbom mg.Namespace

var Default = Go.Build

// runSilent executes a command without echoing it to stdout, to avoid
// leaking sensitive arguments (passwords, secrets) in CI logs.
func runSilent(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

// printf prints the given format and args if verbose mode is enabled.
func printf(format string, args ...interface{}) {
	if mg.Verbose() {
		fmt.Printf(format, args...)
	}
}

// runCommands executes a list of commands, stopping on the first error.
// Checks the context for cancellation before running each command.
func runCommands(ctx context.Context, cmds [][]string) error {
	for _, cmd := range cmds {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("context cancelled: %w", err)
		}
		if err := sh.Run(cmd[0], cmd[1:]...); err != nil {
			return err
		}
	}
	return nil
}

// Builds builds the Ghostunnel binary.
func (Go) Build(ctx context.Context) error {
	version := os.Getenv("VERSION")
	if version == "" {
		version = getVersion()
	}

	return sh.Run("go", "build", "-ldflags", fmt.Sprintf("-X main.version=%s", version), "-o", "ghostunnel", ".")
}

// Lint runs golangci-lint on the codebase.
//
// golangci-lint is declared in its own module (tools/go.mod) rather than
// as a tool dependency of the main module, so that its large dependency
// graph is kept separate from ghostunnel's and cannot conflict with it.
// We build the binary from that module and run it from the repo root.
func (Go) Lint(ctx context.Context) error {
	bin := filepath.Join("tools", "bin", "golangci-lint")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	if err := sh.Run("go", "-C", "tools", "build", "-o", filepath.Join("bin", filepath.Base(bin)),
		"github.com/golangci/golangci-lint/v2/cmd/golangci-lint"); err != nil {
		return fmt.Errorf("failed to build golangci-lint: %w", err)
	}

	cmd := exec.CommandContext(ctx, bin, "run")
	output, err := cmd.CombinedOutput()
	if err != nil {
		os.Stdout.Write(output)
		return err
	}
	return nil
}

// Man page files written by go:man and website:manpages. Both are build
// artifacts (see .gitignore); the checked-in output is the Markdown under
// docs/reference/.
const (
	manPageFile      = "ghostunnel.1"
	linuxManPageFile = "ghostunnel-linux.1"
)

// Man generates the Ghostunnel man page (ghostunnel.1) from the built binary.
func (Go) Man(ctx context.Context) error {
	mg.CtxDeps(ctx, Go.Build)

	output, err := sh.Output("./ghostunnel", "--help-man")
	if err != nil {
		return fmt.Errorf("failed to generate man page: %w", err)
	}
	if err := os.WriteFile(manPageFile, []byte(output+"\n"), 0644); err != nil {
		return fmt.Errorf("failed to write %s: %w", manPageFile, err)
	}
	return nil
}

// Manpage generates docs/reference/manpage-<os>.md for the current platform
// by converting the man page (see go:man) to Markdown with pandoc, with Hugo
// front matter prepended for the website. CI checks that the checked-in
// Markdown matches what this target produces, so re-run it after changing
// flags or the man page template in doc.go.
func (Website) Manpage(ctx context.Context) error {
	mg.CtxDeps(ctx, Go.Man)
	return writeManpageMarkdown(runtime.GOOS, manPageFile)
}

// Manpages regenerates the man page Markdown for every documented platform.
// The current platform is generated natively (see website:manpage); the Linux
// page is generated in a Docker container when not running on Linux. The
// macOS page can only be generated on macOS, since it depends on the flags
// compiled into the macOS binary.
func (Website) Manpages(ctx context.Context) error {
	mg.CtxDeps(ctx, Website.Manpage)
	if runtime.GOOS == "linux" {
		return nil
	}
	if runtime.GOOS != "darwin" {
		printf("note: the macOS man page can only be regenerated on macOS\n")
	}

	if _, err := exec.LookPath("docker"); err != nil {
		return fmt.Errorf("docker is required to generate the Linux man page on %s: %w", runtime.GOOS, err)
	}
	goVersion, err := goModVersion()
	if err != nil {
		return err
	}
	modCache, err := sh.Output("go", "env", "GOMODCACHE")
	if err != nil {
		return fmt.Errorf("failed to determine GOMODCACHE: %w", err)
	}
	cwd, err := os.Getwd()
	if err != nil {
		return err
	}

	// Build inside the container (the host cannot run a Linux binary) and
	// print the man page to stdout. The source tree is mounted read-only;
	// -buildvcs=false avoids git refusing to read a checkout owned by a
	// different user, at the cost of the date in the man page header, which
	// is not part of the Markdown output anyway.
	script := fmt.Sprintf("go build -buildvcs=false -ldflags '-X main.version=%s' -o /tmp/ghostunnel . && /tmp/ghostunnel --help-man", getVersion())
	output, err := sh.Output("docker", "run", "--rm",
		"-v", cwd+":/src:ro",
		"-v", strings.TrimSpace(modCache)+":/go/pkg/mod",
		"-w", "/src",
		"golang:"+goVersion,
		"sh", "-c", script)
	if err != nil {
		return fmt.Errorf("failed to generate Linux man page in Docker: %w", err)
	}
	if err := os.WriteFile(linuxManPageFile, []byte(output+"\n"), 0644); err != nil {
		return fmt.Errorf("failed to write %s: %w", linuxManPageFile, err)
	}
	return writeManpageMarkdown("linux", linuxManPageFile)
}

// goModVersion returns the Go version declared in go.mod (e.g. "1.27.5"),
// used to pick a matching golang Docker image.
func goModVersion() (string, error) {
	data, err := os.ReadFile("go.mod")
	if err != nil {
		return "", fmt.Errorf("failed to read go.mod: %w", err)
	}
	for _, line := range strings.Split(string(data), "\n") {
		if v, ok := strings.CutPrefix(line, "go "); ok {
			return strings.TrimSpace(v), nil
		}
	}
	return "", errors.New("no go directive found in go.mod")
}

// writeManpageMarkdown converts the given man page to Markdown with pandoc and
// writes it to docs/reference/manpage-<goos>.md with Hugo front matter.
func writeManpageMarkdown(goos, manFile string) error {
	if _, err := exec.LookPath("pandoc"); err != nil {
		return fmt.Errorf("pandoc is required to convert the man page to Markdown (e.g. brew install pandoc): %w", err)
	}
	pandocOutput, err := sh.Output("pandoc", "-f", "man", "-t", "gfm", manFile)
	if err != nil {
		return fmt.Errorf("failed to convert man page to markdown: %w", err)
	}

	// Platform-specific titles, weights, and aliases for Hugo front matter
	manPageMeta := map[string]struct {
		title  string
		weight int
		alias  string
	}{
		"darwin": {title: "Man Page (macOS)", weight: 20, alias: "/docs/manpage-darwin/"},
		"linux":  {title: "Man Page (Linux)", weight: 10, alias: "/docs/manpage-linux/"},
	}

	meta, ok := manPageMeta[goos]
	if !ok {
		meta.title = fmt.Sprintf("Man Page (%s)", goos)
		meta.weight = 30
		meta.alias = fmt.Sprintf("/docs/manpage-%s/", goos)
	}

	var buf bytes.Buffer
	fmt.Fprintf(&buf, "---\n")
	fmt.Fprintf(&buf, "title: %s\n", meta.title)
	fmt.Fprintf(&buf, "description: Complete command-line reference with all flags, modes, and examples.\n")
	fmt.Fprintf(&buf, "weight: %d\n", meta.weight)
	fmt.Fprintf(&buf, "aliases:\n")
	fmt.Fprintf(&buf, "  - %s\n", meta.alias)
	fmt.Fprintf(&buf, "---\n\n")
	fmt.Fprintf(&buf, "> This man page was generated from the %s binary. Some flags may differ on other platforms.\n\n", meta.title[len("Man Page ("):len(meta.title)-1])
	buf.WriteString(addFlagAnchors(pandocOutput))
	buf.WriteString("\n")

	manpageMD := fmt.Sprintf("docs/reference/manpage-%s.md", goos)
	if err := os.WriteFile(manpageMD, buf.Bytes(), 0644); err != nil {
		return fmt.Errorf("failed to write %s: %w", manpageMD, err)
	}
	return nil
}

// flagEntryRe matches the first line of a flag entry in the Markdown that
// pandoc produces from the man page's .TP entries, e.g. **`--keystore`**=*PATH*.
var flagEntryRe = regexp.MustCompile("^\\*\\*`(--[a-z0-9-]+)`\\*\\*")

// addFlagAnchors gives every flag entry in the man page Markdown an HTML
// anchor so that other pages can deep-link to a flag: #--keystore for a
// global flag, #server--listen for a flag of the server command. (Hugo only
// generates ids for headings, and the flags are deliberately not headings.)
// Only the OPTIONS and COMMANDS sections hold flag entries; elsewhere a line
// may merely begin with a reference to a flag.
func addFlagAnchors(md string) string {
	lines := strings.Split(md, "\n")
	inFlagSection := false
	scope := ""
	for i, line := range lines {
		switch {
		case strings.HasPrefix(line, "# "):
			section := strings.TrimSpace(line[2:])
			inFlagSection = section == "OPTIONS" || section == "COMMANDS"
			scope = ""
		case strings.HasPrefix(line, "## "):
			scope = ""
			if fields := strings.Fields(line[3:]); len(fields) > 0 {
				scope = fields[0]
			}
		case inFlagSection:
			if m := flagEntryRe.FindStringSubmatch(line); m != nil {
				lines[i] = fmt.Sprintf(`<a id="%s%s"></a>%s`, scope, m[1], line)
			}
		}
	}
	return strings.Join(lines, "\n")
}

// Codesign signs a macOS binary using the codesign tool. The binary argument
// specifies which file to sign. Requires macOS. If CODESIGN_CERTIFICATE is
// set, a temporary keychain is created, the certificate is imported, and the
// keychain is cleaned up after signing.
//
// Environment variables:
//   - CODESIGN_IDENTITY: Signing identity (required, e.g. "Developer ID Application: Name (TEAMID)")
//   - CODESIGN_CERTIFICATE: Base64-encoded .p12 certificate to import into a temporary keychain (optional, for CI)
//   - CODESIGN_CERTIFICATE_PASSWORD: Password for the .p12 certificate (required if CODESIGN_CERTIFICATE is set)
func (Apple) Codesign(ctx context.Context, binary string) error {
	if runtime.GOOS != "darwin" {
		return errors.New("codesigning is only supported on macOS")
	}

	identity := os.Getenv("CODESIGN_IDENTITY")
	if identity == "" {
		return errors.New("CODESIGN_IDENTITY must be set")
	}

	certData := os.Getenv("CODESIGN_CERTIFICATE")
	if certData != "" {
		cleanup, err := setupCodesignKeychain(certData)
		if err != nil {
			return err
		}
		defer cleanup()
	}

	printf("Signing binary %s with identity %s\n", binary, identity)

	if err := sh.Run("codesign", "--force", "--options", "runtime", "--sign", identity, binary); err != nil {
		return fmt.Errorf("codesign %s failed: %w", binary, err)
	}

	if err := sh.Run("codesign", "--verify", "--verbose", binary); err != nil {
		return fmt.Errorf("codesign verification of %s failed: %w", binary, err)
	}

	printf("Binary %s signed and verified successfully\n", binary)
	return nil
}

// Notarize submits a signed macOS binary to Apple's notary service. Requires
// macOS. If NOTARIZE_KEY is set, the .p8 key is written to a temp file and
// cleaned up after notarization.
//
// The binary is zipped for submission and the zip is removed afterward.
// Note: stapling only works for .app, .pkg, and .dmg — for bare binaries the
// notarization is registered with Apple but cannot be stapled. The staple step
// is attempted but a failure is not treated as an error.
//
// Environment variables:
//   - NOTARIZE_ISSUER_ID: App Store Connect API issuer ID (required)
//   - NOTARIZE_KEY_ID: App Store Connect API key ID (required)
//   - NOTARIZE_KEY: Base64-encoded .p8 private key (optional, for CI; if not set, key must already exist)
func (Apple) Notarize(ctx context.Context, binary string) error {
	if runtime.GOOS != "darwin" {
		return errors.New("notarization is only supported on macOS")
	}

	issuerID := os.Getenv("NOTARIZE_ISSUER_ID")
	keyID := os.Getenv("NOTARIZE_KEY_ID")
	if issuerID == "" || keyID == "" {
		return errors.New("NOTARIZE_ISSUER_ID and NOTARIZE_KEY_ID must be set")
	}

	// If NOTARIZE_KEY is set, write the .p8 key to a temp file for notarytool
	keyPath, err := setupNotarizeKey(keyID)
	if err != nil {
		return err
	}
	if keyPath != "" {
		defer os.Remove(keyPath)
	}

	// Create zip for submission
	zipPath := binary + ".zip"
	if err := sh.Run("ditto", "-c", "-k", "--sequesterRsrc", binary, zipPath); err != nil {
		return fmt.Errorf("failed to create zip for %s: %w", binary, err)
	}

	printf("Submitting %s for notarization...\n", binary)

	submitArgs := []string{"notarytool", "submit", zipPath,
		"--issuer", issuerID,
		"--key-id", keyID,
	}
	if keyPath != "" {
		submitArgs = append(submitArgs, "--key", keyPath)
	}
	submitArgs = append(submitArgs, "--wait")

	err = sh.Run("xcrun", submitArgs...)
	os.Remove(zipPath)
	if err != nil {
		return fmt.Errorf("notarization of %s failed: %w", binary, err)
	}

	// Attempt to staple — this only works for .app/.pkg/.dmg, not bare binaries
	if err := sh.Run("xcrun", "stapler", "staple", binary); err != nil {
		printf("Stapling skipped for %s (not supported for bare binaries): %v\n", binary, err)
	}

	printf("Notarization of %s completed successfully\n", binary)
	return nil
}

// Publish creates a draft prerelease for the given tag and uploads
// binaries (and their SBOMs, if present) to Github. Every file in dist/
// matching ghostunnel-* is attached, so SBOMs written by sbom:generate
// into dist/ are picked up automatically.
//
// Required environment:
//   - GITHUB_TOKEN: token used by gh to authenticate
//
// Optional environment:
//   - GITHUB_REF, GITHUB_SHA: included in release notes for traceability
func (Github) Publish(ctx context.Context, tag string) error {
	tag = strings.TrimPrefix(tag, "refs/tags/")
	if tag == "" {
		return errors.New("github:publish requires a tag argument")
	}
	if os.Getenv("GITHUB_TOKEN") == "" {
		return errors.New("GITHUB_TOKEN must be set")
	}

	assets, err := filepath.Glob("dist/ghostunnel-*")
	if err != nil {
		return fmt.Errorf("failed to glob dist/: %w", err)
	}
	if len(assets) == 0 {
		return errors.New("no release assets found in dist/")
	}
	sort.Strings(assets)

	ref := os.Getenv("GITHUB_REF")
	if ref == "" {
		ref = "refs/tags/" + tag
	}
	notes := fmt.Sprintf("Release Build (from %s", ref)
	if sha := os.Getenv("GITHUB_SHA"); sha != "" {
		notes += "/" + sha
	}
	notes += ")"

	args := []string{
		"release", "create", tag,
		"--draft",
		"--prerelease",
		"--title", "Release Build (Draft)",
		"--notes", notes,
	}
	args = append(args, assets...)

	printf("Creating draft release %s with %d asset(s)\n", tag, len(assets))
	return sh.Run("gh", args...)
}

// Generate creates SBOMs (software bills of materials) for release binaries
// using syft. PATH may be a single binary or a directory; for a directory,
// every regular file matching ghostunnel-* that is not already an SBOM is
// processed. For each binary BIN, writes BIN.spdx.json (SPDX 2.3 JSON) and
// BIN.cdx.json (CycloneDX JSON) next to it.
//
// Requires syft on PATH (https://github.com/anchore/syft, e.g. `brew install syft`).
//
// Optional environment:
//   - VERSION: recorded as the source version in the SBOM (defaults to git describe)
func (Sbom) Generate(ctx context.Context, path string) error {
	if _, err := exec.LookPath("syft"); err != nil {
		return fmt.Errorf("syft not usable; install it from https://github.com/anchore/syft (e.g. brew install syft): %w", err)
	}

	binaries, err := sbomTargets(path)
	if err != nil {
		return err
	}

	for _, binary := range binaries {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("context cancelled: %w", err)
		}
		if err := generateSbom(binary); err != nil {
			return err
		}
	}
	return nil
}

// sbomTargets returns the list of binaries to generate SBOMs for. If path is
// a regular file it is returned as-is; if it is a directory, all regular
// files matching ghostunnel-* that are not SBOM files are returned, sorted.
func sbomTargets(path string) ([]string, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("failed to stat %s: %w", path, err)
	}
	if !info.IsDir() {
		return []string{path}, nil
	}

	matches, err := filepath.Glob(filepath.Join(path, "ghostunnel-*"))
	if err != nil {
		return nil, fmt.Errorf("failed to glob %s: %w", path, err)
	}

	var binaries []string
	for _, match := range matches {
		if isSbomFile(match) || isManPage(match) {
			continue
		}
		fi, err := os.Stat(match)
		if err != nil || !fi.Mode().IsRegular() {
			continue
		}
		binaries = append(binaries, match)
	}
	if len(binaries) == 0 {
		return nil, fmt.Errorf("no binaries matching ghostunnel-* found in %s", path)
	}
	sort.Strings(binaries)
	return binaries, nil
}

// isSbomFile reports whether name is an SBOM produced by sbom:generate.
func isSbomFile(name string) bool {
	return strings.HasSuffix(name, ".spdx.json") || strings.HasSuffix(name, ".cdx.json")
}

// isManPage reports whether a release asset is a man page (e.g.
// ghostunnel-linux.1) rather than a binary.
func isManPage(name string) bool {
	return strings.HasSuffix(name, ".1")
}

// generateSbom runs syft on a single binary, writing SPDX and CycloneDX
// documents next to it, and then sanity-checks the SPDX output.
func generateSbom(binary string) error {
	version := os.Getenv("VERSION")
	if version == "" {
		version = getVersion()
	}

	spdxOut := binary + ".spdx.json"
	cdxOut := binary + ".cdx.json"

	printf("Generating SBOM for %s\n", binary)
	env := map[string]string{
		// Avoid network calls and log noise from syft's self-update check.
		"SYFT_CHECK_FOR_APP_UPDATE": "false",
	}
	err := sh.RunWith(env, "syft", "scan", "file:"+binary,
		"--source-name", "ghostunnel",
		"--source-version", version,
		"-o", "spdx-json="+spdxOut,
		"-o", "cyclonedx-json="+cdxOut,
	)
	if err != nil {
		return fmt.Errorf("syft failed for %s: %w", binary, err)
	}

	return verifySbom(spdxOut)
}

// verifySbom sanity-checks a generated SPDX document. It must list the
// ghostunnel main module and the Go standard library; their presence proves
// that syft actually read the Go build info embedded in the binary.
func verifySbom(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("failed to read %s: %w", path, err)
	}

	var doc struct {
		Packages []struct {
			Name        string `json:"name"`
			VersionInfo string `json:"versionInfo"`
		} `json:"packages"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return fmt.Errorf("failed to parse %s: %w", path, err)
	}

	found := map[string]string{}
	for _, pkg := range doc.Packages {
		found[pkg.Name] = pkg.VersionInfo
	}
	for _, want := range []string{"github.com/ghostunnel/ghostunnel", "stdlib"} {
		if _, ok := found[want]; !ok {
			return fmt.Errorf("%s: SBOM does not list package %q; syft may not have read the Go build info", path, want)
		}
	}

	printf("Verified %s (%d packages, ghostunnel %s, %s)\n",
		path, len(doc.Packages), found["github.com/ghostunnel/ghostunnel"], found["stdlib"])
	return nil
}

// setupCodesignKeychain creates a temporary keychain, imports the signing
// certificate, and configures the keychain search list. Returns a cleanup
// function that removes the temporary keychain and restores the original
// search list.
func setupCodesignKeychain(certBase64 string) (func(), error) {
	password := os.Getenv("CODESIGN_CERTIFICATE_PASSWORD")
	if password == "" {
		return nil, errors.New("CODESIGN_CERTIFICATE_PASSWORD must be set when CODESIGN_CERTIFICATE is set")
	}

	// Decode certificate
	certBytes, err := base64.StdEncoding.DecodeString(certBase64)
	if err != nil {
		return nil, fmt.Errorf("failed to decode CODESIGN_CERTIFICATE: %w", err)
	}

	// Write certificate to temp file
	certFile, err := os.CreateTemp("", "codesign-*.p12")
	if err != nil {
		return nil, fmt.Errorf("failed to create temp file: %w", err)
	}
	if _, err := certFile.Write(certBytes); err != nil {
		os.Remove(certFile.Name())
		return nil, fmt.Errorf("failed to write certificate: %w", err)
	}
	certFile.Close()

	// Generate random keychain password
	keychainPassBytes := make([]byte, 32)
	if _, err := rand.Read(keychainPassBytes); err != nil {
		os.Remove(certFile.Name())
		return nil, fmt.Errorf("failed to generate keychain password: %w", err)
	}
	keychainPassword := base64.StdEncoding.EncodeToString(keychainPassBytes)

	keychainPath := "ghostunnel-signing.keychain-db"

	// Save original keychain search list
	originalKeychains, err := sh.Output("security", "list-keychains", "-d", "user")
	if err != nil {
		os.Remove(certFile.Name())
		return nil, fmt.Errorf("failed to list keychains: %w", err)
	}

	cleanup := func() {
		// Restore original keychain search list
		restoreArgs := []string{"list-keychains", "-d", "user", "-s"}
		restoreArgs = append(restoreArgs, parseKeychainPaths(originalKeychains)...)
		sh.Run("security", restoreArgs...)
		sh.Run("security", "delete-keychain", keychainPath)
		os.Remove(certFile.Name())
	}

	// Create temporary keychain (suppress command echo to avoid leaking keychain password)
	if err := runSilent("security", "create-keychain", "-p", keychainPassword, keychainPath); err != nil {
		cleanup()
		return nil, fmt.Errorf("failed to create keychain: %w", err)
	}

	// Set keychain settings (no auto-lock)
	if err := sh.Run("security", "set-keychain-settings", keychainPath); err != nil {
		cleanup()
		return nil, fmt.Errorf("failed to set keychain settings: %w", err)
	}

	// Unlock keychain (suppress command echo to avoid leaking keychain password)
	if err := runSilent("security", "unlock-keychain", "-p", keychainPassword, keychainPath); err != nil {
		cleanup()
		return nil, fmt.Errorf("failed to unlock keychain: %w", err)
	}

	// Import certificate into keychain (suppress command echo to avoid leaking certificate password)
	if err := runSilent("security", "import", certFile.Name(), "-k", keychainPath, "-f", "pkcs12", "-P", password, "-T", "/usr/bin/codesign"); err != nil {
		cleanup()
		return nil, fmt.Errorf("failed to import certificate: %w", err)
	}

	// Set key partition list to allow codesign access (suppress command echo to avoid leaking keychain password)
	if err := runSilent("security", "set-key-partition-list", "-S", "apple-tool:,apple:,codesign:", "-s", "-k", keychainPassword, keychainPath); err != nil {
		cleanup()
		return nil, fmt.Errorf("failed to set key partition list: %w", err)
	}

	// Add temporary keychain to search list (prepend to existing)
	keychainArgs := []string{"list-keychains", "-d", "user", "-s", keychainPath}
	keychainArgs = append(keychainArgs, parseKeychainPaths(originalKeychains)...)
	if err := sh.Run("security", keychainArgs...); err != nil {
		cleanup()
		return nil, fmt.Errorf("failed to update keychain search list: %w", err)
	}

	return cleanup, nil
}

// setupNotarizeKey writes the NOTARIZE_KEY env var (base64-encoded .p8) to a
// temp file and returns its path. Returns an empty path if NOTARIZE_KEY is not
// set (assumes the key file is already available locally).
func setupNotarizeKey(keyID string) (string, error) {
	keyData := os.Getenv("NOTARIZE_KEY")
	if keyData == "" {
		return "", nil
	}

	keyBytes, err := base64.StdEncoding.DecodeString(keyData)
	if err != nil {
		return "", fmt.Errorf("failed to decode NOTARIZE_KEY: %w", err)
	}

	homeDir, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("failed to get home directory: %w", err)
	}

	keyDir := filepath.Join(homeDir, "private_keys")
	if err := os.MkdirAll(keyDir, 0700); err != nil {
		return "", fmt.Errorf("failed to create private_keys directory: %w", err)
	}

	keyPath := filepath.Join(keyDir, fmt.Sprintf("AuthKey_%s.p8", keyID))
	if err := os.WriteFile(keyPath, keyBytes, 0600); err != nil {
		return "", fmt.Errorf("failed to write API key: %w", err)
	}

	return keyPath, nil
}

// parseKeychainPaths parses the output of `security list-keychains` into
// a list of unquoted keychain paths.
func parseKeychainPaths(output string) []string {
	var paths []string
	for _, line := range strings.Split(output, "\n") {
		kc := strings.TrimSpace(strings.Trim(strings.TrimSpace(line), "\""))
		if kc != "" {
			paths = append(paths, kc)
		}
	}
	return paths
}

// Clean removes build artifacts.
func (Git) Clean(ctx context.Context) error {
	return sh.Run("git", "clean", "-Xdf")
}

// pythonCmd returns the Python interpreter command for the current platform.
// On Windows, Python is typically installed as "python" rather than "python3".
func pythonCmd() string {
	if runtime.GOOS == "windows" {
		return "python"
	}
	return "python3"
}

// coveredPackages is the list of packages to instrument for coverage.
// Used consistently across unit and integration tests so that coverage
// blocks are compatible when merged.
var coveredPackages = ".,./auth,./certloader,./certloader/jceks,./certstore,./metrics,./policy,./proxy,./wildcard,./socket"

// cleanCoverage removes stale coverage data from previous runs and
// recreates the coverage subdirectories. Used as a mage dep so that mage's
// built-in deduplication ensures it runs exactly once per invocation,
// even when Unit and Integration are triggered in parallel by Test.All.
func cleanCoverage() error {
	if err := os.RemoveAll("coverage"); err != nil {
		return fmt.Errorf("failed to remove coverage directory: %w", err)
	}
	for _, sub := range []string{"unit", "integration"} {
		if err := os.MkdirAll(filepath.Join("coverage", sub), 0755); err != nil {
			return fmt.Errorf("failed to create coverage/%s: %w", sub, err)
		}
	}
	return nil
}

// build builds a coverage-instrumented binary using go build -cover.
// Unlike go test -c, this produces a normal binary that writes coverage
// data to GOCOVERDIR on exit (including signal-triggered exits).
func (Test) build() error {
	output := "ghostunnel.cover"
	if runtime.GOOS == "windows" {
		output += ".exe"
	}
	return sh.Run("go", "build", "-cover", "-covermode=count", "-coverpkg", coveredPackages, "-tags", "coverage", "-o", output, ".")
}

// All runs both unit and integration tests, then merges coverage.
func (Test) All(ctx context.Context) error {
	mg.CtxDeps(ctx, Test.Unit, Test.Integration)
	mg.CtxDeps(ctx, Test.Coverage)
	return nil
}

// Bench runs the Go microbenchmarks (no unit tests) with allocation stats.
// Use it to capture before/after numbers for performance work; redirect the
// output to a file and compare runs with benchstat. Run with higher -count and
// -cpu via `go test` directly when you need statistically stable comparisons,
// e.g.:
//
//	go test -run '^$' -bench . -benchmem -count=10 -cpu=1,4,8 ./proxy/... ./certloader/...
func (Test) Bench(ctx context.Context) error {
	printf("Running benchmarks...\n")
	return sh.RunV("go", "test", "-run", "^$", "-bench", ".", "-benchmem", "-count", "6", "./...")
}

// Unit runs the unit tests.
func (Test) Unit(ctx context.Context) error {
	mg.Deps(cleanCoverage)
	printf("Running unit tests...\n")

	return sh.Run("go", "test", "-v", "-covermode=count", "-coverpkg", coveredPackages, "-coverprofile=coverage/unit.profile", "./...")
}

// Race runs the unit tests under the race detector. This is a separate target
// (and CI step) because -race is incompatible with the -covermode=count
// instrumentation Test.Unit uses. Several tests (cached TLS configs, timer
// CAS loops, runtime-collector registration) exist specifically to be run
// under -race, so CI must run both.
func (Test) Race(ctx context.Context) error {
	printf("Running unit tests with the race detector...\n")
	return sh.RunV("go", "test", "-race", "./...")
}

// Integration runs the integration tests in parallel.
// Set GHOSTUNNEL_TEST_PARALLEL to control concurrency (default: NumCPU, max 16).
func (Test) Integration(ctx context.Context) error {
	mg.CtxDeps(ctx, Test.build)
	mg.Deps(cleanCoverage)

	// Run integration tests
	testFiles, err := filepath.Glob("tests/test-*.py")
	if err != nil || len(testFiles) == 0 {
		return fmt.Errorf("failed to find test files: %w", err)
	}

	// Determine parallelism. On Windows, default to 1 because without
	// SO_REUSEPORT we can't keep port reservation sockets open, so parallel
	// tests risk ephemeral port collisions.
	parallel := runtime.NumCPU()
	if parallel > 16 {
		parallel = 16
	}
	if runtime.GOOS == "windows" {
		parallel = 1
	}
	if envVal := os.Getenv("GHOSTUNNEL_TEST_PARALLEL"); envVal != "" {
		if n, err := strconv.Atoi(envVal); err == nil && n > 0 {
			parallel = n
		}
	}

	printf("Running %d integration tests with parallelism=%d...\n", len(testFiles), parallel)

	type testResult struct {
		name     string
		stdout   []byte
		stderr   []byte
		err      error
		duration time.Duration
	}

	// Channel-based semaphore for limiting concurrency
	sem := make(chan struct{}, parallel)
	results := make(chan testResult, len(testFiles))

	// Launch all tests as goroutines
	for _, testFile := range testFiles {
		go func() {
			// Check for context cancellation before acquiring semaphore
			select {
			case <-ctx.Done():
				results <- testResult{
					name: strings.TrimSuffix(filepath.Base(testFile), ".py"),
					err:  ctx.Err(),
				}
				return
			case sem <- struct{}{}: // acquire
			}
			defer func() { <-sem }() // release

			testName := strings.TrimSuffix(filepath.Base(testFile), ".py")
			printf("=== RUN   %s\n", testName)

			start := time.Now()
			testFileName := filepath.Base(testFile)
			cmd := exec.CommandContext(ctx, pythonCmd(), testFileName)
			cmd.Dir = "tests"

			var stdout, stderr bytes.Buffer
			cmd.Stdout = &stdout
			cmd.Stderr = &stderr

			err := cmd.Run()
			duration := time.Since(start)

			results <- testResult{
				name:     testName,
				stdout:   stdout.Bytes(),
				stderr:   stderr.Bytes(),
				err:      err,
				duration: duration,
			}
		}()
	}

	// Collect results
	var failed []testResult
	for i := 0; i < len(testFiles); i++ {
		r := <-results
		if r.err == nil {
			printf("--- PASS: %s (%.2fs)\n", r.name, r.duration.Seconds())
		} else if exitErr, ok := r.err.(*exec.ExitError); ok && exitErr.ExitCode() == 2 {
			reason := strings.SplitN(strings.TrimSpace(string(r.stderr)), "\n", 2)[0]
			printf("--- SKIP: %s (%.2fs) (%s)\n", r.name, r.duration.Seconds(), reason)
		} else {
			fmt.Printf("--- FAIL: %s (%.2fs)\n", r.name, r.duration.Seconds())
			failed = append(failed, r)
		}
	}

	// Report failures
	if len(failed) > 0 {
		fmt.Printf("\n--- FAILURES ---\n")
		for _, r := range failed {
			fmt.Printf("\n--- FAIL: %s (%.2fs)\n", r.name, r.duration.Seconds())
			fmt.Printf("--- stdout ---\n")
			os.Stdout.Write(r.stdout)
			fmt.Printf("--- stderr ---\n")
			os.Stdout.Write(r.stderr)
		}
		return fmt.Errorf("%d integration test(s) failed", len(failed))
	}

	return nil
}

// Single runs a single integration test by name.
// The test name can be specified with or without the "test-" prefix and ".py" suffix.
// Examples:
//
//	mage test:single test-server-listen-port-conflict
//	mage test:single server-listen-port-conflict
//	mage test:single test-server-listen-port-conflict.py
func (Test) Single(ctx context.Context, name string) error {
	mg.CtxDeps(ctx, Test.build)
	mg.Deps(cleanCoverage)

	// Normalize the test name
	name = strings.TrimSuffix(name, ".py")
	if !strings.HasPrefix(name, "test-") {
		name = "test-" + name
	}

	// Check that the test file exists
	testPath := filepath.Join("tests", name+".py")
	if _, err := os.Stat(testPath); err != nil {
		return fmt.Errorf("integration test file not found: %s", testPath)
	}

	// Run the test
	printf("=== RUN   %s\n", name)
	start := time.Now()

	cmd := exec.CommandContext(ctx, pythonCmd(), name+".py")
	cmd.Dir = "tests"

	var stdout, stderr bytes.Buffer
	if mg.Verbose() {
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
	} else {
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
	}

	err := cmd.Run()
	elapsed := time.Since(start).Seconds()

	if err == nil {
		printf("--- PASS: %s (%.2fs)\n", name, elapsed)
		return nil
	}

	// On failure, show captured output if not already streaming
	if !mg.Verbose() {
		fmt.Printf("--- stdout ---\n")
		os.Stdout.Write(stdout.Bytes())
		fmt.Printf("--- stderr ---\n")
		os.Stdout.Write(stderr.Bytes())
	}
	fmt.Printf("--- FAIL: %s (%.2fs)\n", name, elapsed)
	if exitError, ok := err.(*exec.ExitError); ok {
		return fmt.Errorf("integration test %s failed with exit code %d", name, exitError.ExitCode())
	}
	return fmt.Errorf("integration test %s failed: %w", name, err)
}

// Coverage merges coverage data from unit and integration tests into
// a single text profile. Integration tests use GOCOVERDIR (binary format),
// which is converted to text with go tool covdata. Unit tests produce a
// text profile directly. The two text profiles are then merged.
func (Test) Coverage(ctx context.Context) error {
	mg.CtxDeps(ctx, Test.Unit, Test.Integration)

	// Convert integration GOCOVERDIR binary data to a text profile.
	// Each test invocation writes to its own pod subdirectory under
	// coverage/integration (see tests/common.py) to avoid a covmeta write
	// race across parallel processes. covdata takes a comma-separated list
	// of pod directories, so enumerate them here.
	pods, err := filepath.Glob("coverage/integration/*")
	if err != nil {
		return fmt.Errorf("failed to enumerate coverage pods: %w", err)
	}
	inputs := "coverage/integration"
	if len(pods) > 0 {
		inputs = strings.Join(pods, ",")
	}
	if err := sh.Run("go", "tool", "covdata", "textfmt",
		"-i="+inputs,
		"-o=coverage/integration.profile",
	); err != nil {
		return fmt.Errorf("failed to convert integration coverage to text: %w", err)
	}

	// Merge unit and integration text profiles.
	return mergeProfiles(
		[]string{"coverage/unit.profile", "coverage/integration.profile"},
		"coverage/all.profile",
	)
}

// coverageExcludedPatterns lists basename glob patterns whose blocks are
// dropped during coverage merging.
var coverageExcludedPatterns = []string{
	"test_helpers_*.go",
}

// isCoverageExcluded reports whether a coverage block key (e.g.
// "github.com/ghostunnel/ghostunnel/certstore/test_helpers_darwin.go:10.1,12.2")
// belongs to a file that should be excluded from coverage reports.
func isCoverageExcluded(key string) bool {
	file, _, found := strings.CutLast(key, ":")
	if !found {
		return false
	}
	base := filepath.Base(file)
	for _, pat := range coverageExcludedPatterns {
		if ok, _ := filepath.Match(pat, base); ok {
			return true
		}
	}
	return false
}

// mergeProfiles merges multiple Go coverage text profiles into one.
// For blocks that appear in multiple profiles, hit counts are summed.
// Blocks from files matching coverageExcluded are dropped — these are
// test-only helpers that have to live in non-_test.go files (cgo is not
// allowed in _test.go) and would otherwise skew package coverage.
func mergeProfiles(inputs []string, output string) error {
	type block struct {
		stmts int
		count int
	}

	mode := ""
	blocks := map[string]*block{} // key = "file:startline.col,endline.col"

	for _, input := range inputs {
		data, err := os.ReadFile(input)
		if err != nil {
			return fmt.Errorf("failed to read %s: %w", input, err)
		}
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			if strings.HasPrefix(line, "mode:") {
				if mode == "" {
					mode = strings.TrimSpace(strings.TrimPrefix(line, "mode:"))
				}
				continue
			}
			// Format: "pkg/file.go:start,end stmts count"
			rest, countStr, found := strings.CutLast(line, " ")
			if !found {
				continue
			}
			key, stmtsStr, found := strings.CutLast(rest, " ")
			if !found {
				continue
			}

			if isCoverageExcluded(key) {
				continue
			}

			count, err := strconv.Atoi(countStr)
			if err != nil {
				continue
			}
			stmts, err := strconv.Atoi(stmtsStr)
			if err != nil {
				continue
			}

			if b, ok := blocks[key]; ok {
				b.count += count
			} else {
				blocks[key] = &block{stmts: stmts, count: count}
			}
		}
	}

	if mode == "" {
		mode = "count"
	}

	// Sort keys for deterministic output
	keys := make([]string, 0, len(blocks))
	for k := range blocks {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var buf bytes.Buffer
	fmt.Fprintf(&buf, "mode: %s\n", mode)
	for _, key := range keys {
		b := blocks[key]
		fmt.Fprintf(&buf, "%s %d %d\n", key, b.stmts, b.count)
	}

	return os.WriteFile(output, buf.Bytes(), 0644)
}

// Keys generates test certificates and keys for development/testing purposes.
// These should NOT be used in production. The keys are generated in the test-keys directory.
//
// Two hierarchies with the same shape are written, each a root CA (CN=root,
// pathlen 0) with a server and a client leaf (EKU serverAuth/clientAuth; SANs
// 127.0.0.1, ::1, localhost and spiffe://ghostunnel/<name>), one with RSA-2048
// keys and one with ML-DSA-65 keys under a "-mldsa" suffix:
//
//	test-keys/root[-mldsa]-{key,cert,combined}.pem, test-keys/cacert[-mldsa].pem
//	test-keys/{server,client}[-mldsa]-{key,cert,combined,pkcs8}.pem
//	test-keys/{server,client}[-mldsa]-keystore.p12 (empty password)
//
// Private keys are unencrypted PKCS#8 ("PRIVATE KEY"); -pkcs8.pem is the same
// key again under the name the SoftHSM import and the PKCS#11 docs use. ML-DSA
// keys use the seed-only encoding, the one crypto/x509 reads and writes.
func (Test) Keys(context.Context) error {
	if err := os.MkdirAll("test-keys", 0755); err != nil {
		return err
	}
	hierarchies := []struct {
		suffix   string
		generate func() (crypto.Signer, error)
	}{
		{"", func() (crypto.Signer, error) { return rsa.GenerateKey(rand.Reader, 2048) }},
		{"-mldsa", func() (crypto.Signer, error) { return mldsa.GenerateKey(mldsa.MLDSA65()) }},
	}
	for _, h := range hierarchies {
		if err := generateTestKeyHierarchy(h.suffix, h.generate); err != nil {
			return fmt.Errorf("generating test keys with suffix %q: %w", h.suffix, err)
		}
	}
	printf("Test keys generated successfully in test-keys/ directory\n")
	return nil
}

// generateTestKeyHierarchy writes one root/server/client hierarchy (see
// Test.Keys) whose keys come from generate, under the given file name suffix.
func generateTestKeyHierarchy(suffix string, generate func() (crypto.Signer, error)) error {
	now := time.Now()
	notAfter := now.AddDate(0, 0, 5000)

	rootKey, err := generate()
	if err != nil {
		return err
	}
	rootTmpl := &x509.Certificate{
		SerialNumber:          testKeySerial(),
		Subject:               pkix.Name{CommonName: "root"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, rootKey.Public(), rootKey)
	if err != nil {
		return err
	}
	root, err := x509.ParseCertificate(rootDER)
	if err != nil {
		return err
	}
	if err := writeTestKeyEntity("root"+suffix, rootDER, rootKey, nil); err != nil {
		return err
	}
	if err := os.WriteFile("test-keys/cacert"+suffix+".pem", pemBytes("CERTIFICATE", rootDER), 0644); err != nil {
		return err
	}

	for _, name := range []string{"server", "client"} {
		key, err := generate()
		if err != nil {
			return err
		}
		eku := x509.ExtKeyUsageServerAuth
		if name == "client" {
			eku = x509.ExtKeyUsageClientAuth
		}
		tmpl := &x509.Certificate{
			SerialNumber: testKeySerial(),
			Subject:      pkix.Name{CommonName: name},
			NotBefore:    now.Add(-time.Hour),
			NotAfter:     notAfter,
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{eku},
			IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback},
			DNSNames:     []string{"localhost"},
			URIs:         []*url.URL{{Scheme: "spiffe", Host: "ghostunnel", Path: "/" + name}},
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, root, key.Public(), rootKey)
		if err != nil {
			return err
		}
		if err := writeTestKeyEntity(name+suffix, der, key, root); err != nil {
			return err
		}
	}
	return nil
}

// testKeySerial returns a random 127-bit certificate serial number.
func testKeySerial() *big.Int {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		panic(err)
	}
	return serial
}

// writeTestKeyEntity writes the PEM files (and, for leaves, the PKCS#12
// keystore and the -pkcs8.pem alias) for one entity of a test key hierarchy.
// root is nil for the root itself.
func writeTestKeyEntity(name string, certDER []byte, key crypto.Signer, root *x509.Certificate) error {
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	certPEM := pemBytes("CERTIFICATE", certDER)
	keyPEM := pemBytes("PRIVATE KEY", keyDER)
	prefix := "test-keys/" + name
	files := map[string][]byte{
		prefix + "-cert.pem":     certPEM,
		prefix + "-key.pem":      keyPEM,
		prefix + "-combined.pem": append(append([]byte{}, certPEM...), keyPEM...),
	}
	if root != nil {
		cert, err := x509.ParseCertificate(certDER)
		if err != nil {
			return err
		}
		p12, err := pkcs12.Modern.Encode(key, cert, []*x509.Certificate{root}, "")
		if err != nil {
			return err
		}
		files[prefix+"-keystore.p12"] = p12
		files[prefix+"-pkcs8.pem"] = keyPEM
	}
	for path, data := range files {
		// Anything holding the private key is for the owner only, as the
		// openssl-generated files were; certificates are world-readable.
		mode := os.FileMode(0600)
		if strings.HasSuffix(path, "-cert.pem") {
			mode = 0644
		}
		if err := os.WriteFile(path, data, mode); err != nil {
			return err
		}
	}
	return nil
}

func pemBytes(blockType string, der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: der})
}

// SoftHSMImport initializes a SoftHSM token and imports the test server key.
// Automatically generates test keys if they don't exist (via Test.Keys dependency).
// Environment variables can be used to configure SoftHSM:
//   - GHOSTUNNEL_TEST_PKCS11_LABEL: Token label (default: "ghostunnel-pkcs11-test")
//   - GHOSTUNNEL_TEST_PKCS11_PIN: Token PIN (default: "1234")
//   - SOFTHSM2_CONF: SoftHSM config file path (default: "/etc/softhsm/softhsm2.conf")
func (Test) SoftHSMImport(ctx context.Context) error {
	mg.CtxDeps(ctx, Test.Keys)

	// Get configuration from environment variables
	label := os.Getenv("GHOSTUNNEL_TEST_PKCS11_LABEL")
	pin := os.Getenv("GHOSTUNNEL_TEST_PKCS11_PIN")
	if label == "" || pin == "" {
		return errors.New("GHOSTUNNEL_TEST_PKCS11_LABEL and GHOSTUNNEL_TEST_PKCS11_PIN must be set")
	}

	printf("Initializing SoftHSM token with label: %s\n", label)

	// Initialize and import into SoftHSM token
	softhsmCommands := [][]string{
		{"softhsm2-util", "--init-token", "--slot", "0", "--label", label, "--so-pin", pin, "--pin", pin},
		{"softhsm2-util", "--id", "01", "--token", label, "--label", label, "--so-pin", pin, "--pin", pin, "--import", "test-keys/server-pkcs8.pem"},
	}
	if err := runCommands(ctx, softhsmCommands); err != nil {
		return fmt.Errorf("failed to configure SoftHSM: %w", err)
	}

	printf("SoftHSM token initialized and key imported successfully\n")
	return nil
}

// Docker builds and runs tests in a Docker container.
// Output is streamed in real-time as the container runs.
func (Test) Docker(ctx context.Context) error {
	args := []string{"buildx", "build", "-t", "ghostunnel/ghostunnel-test", "-f", "Dockerfile-test"}
	if !mg.Verbose() {
		args = append(args, "--quiet")
	}
	args = append(args, ".")
	if err := sh.Run("docker", args...); err != nil {
		return fmt.Errorf("failed to build test image: %w", err)
	}

	pwd, err := os.Getwd()
	if err != nil {
		return fmt.Errorf("failed to get current directory: %w", err)
	}

	containerName := fmt.Sprintf("ghostunnel-test-%d", os.Getpid())
	args = []string{"run", "--rm", "--name", containerName, "-v", fmt.Sprintf("%s:/go/src/github.com/ghostunnel/ghostunnel", pwd), "ghostunnel/ghostunnel-test", "--"}
	if mg.Verbose() {
		args = append(args, "-v")
	}
	args = append(args, "test:softhsmimport", "test:all")

	defer func() {
		exec.Command("docker", "rm", "-f", containerName).Run()
	}()

	cmd := exec.CommandContext(ctx, "docker", args...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

// Build builds and tags all Docker containers.
// Uses docker buildx for multi-platform builds. Does not push images.
func (Docker) Build(ctx context.Context) error {
	return buildDocker(ctx, false)
}

// Push builds and publishes all Docker containers to Docker Hub.
// Uses docker buildx for multi-platform builds and pushes images.
func (Docker) Push(ctx context.Context) error {
	return buildDocker(ctx, true)
}

// buildDocker builds and tags all Docker containers, optionally pushing them to Docker Hub.
func buildDocker(ctx context.Context, push bool) error {
	baseTags, err := getDockerTags()
	if err != nil {
		return err
	}

	builds := map[string][]string{}
	for _, baseTag := range baseTags {
		builds["Dockerfile-alpine"] = append(builds["Dockerfile-alpine"],
			fmt.Sprintf("ghostunnel/ghostunnel:%s", baseTag),
			fmt.Sprintf("ghostunnel/ghostunnel:%s-alpine", baseTag),
		)
		builds["Dockerfile-debian"] = append(builds["Dockerfile-debian"],
			fmt.Sprintf("ghostunnel/ghostunnel:%s-debian", baseTag),
		)
		builds["Dockerfile-distroless"] = append(builds["Dockerfile-distroless"],
			fmt.Sprintf("ghostunnel/ghostunnel:%s-distroless", baseTag),
		)
	}

	for dockerfile, tags := range builds {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("context cancelled: %w", err)
		}
		if err := buildDockerImage(dockerfile, tags, push); err != nil {
			return fmt.Errorf("failed to build image: %w", err)
		}
	}

	return nil
}

// buildDockerImage builds a Docker image using buildx with the given Dockerfile, tags, and platforms.
// If push is true, it will push the image to the registry.
func buildDockerImage(dockerfile string, tags []string, push bool) error {
	args := []string{"buildx", "build", "-f", dockerfile}

	platforms := os.Getenv("DOCKER_PLATFORMS")
	if platforms != "" {
		args = append(args, "--platform", platforms)
	}
	for _, tag := range tags {
		args = append(args, "-t", tag)
	}
	if !mg.Verbose() {
		args = append(args, "--quiet")
	}
	// Attach an SBOM attestation (SPDX, generated by BuildKit's built-in syft
	// scanner) to the image index, next to the provenance attestation buildx
	// already adds by default when pushing. Attestations need a builder with
	// the docker-container driver (or the containerd image store), which the
	// plain docker driver rejects outright, so non-push builds only ask for
	// one when DOCKER_SBOM is set. CI sets it to exercise this path on every
	// pull request, rather than first finding out during a release.
	if push || os.Getenv("DOCKER_SBOM") != "" {
		args = append(args, "--sbom=true")
	}
	if push {
		args = append(args, "--push")
	}

	// Add build context & run
	args = append(args, ".")
	return sh.Run("docker", args...)
}

// getVersion gets the version from git describe.
func getVersion() string {
	output, err := sh.Output("git", "describe", "--always", "--dirty")
	if err != nil {
		return "unknown"
	}
	return strings.TrimSpace(output)
}

// getDockerTags determines the Docker tags to use based on git state.
// For release tags (refs/tags/v*), returns both the version tag and "latest".
// Pre-release tags (e.g. v1.2.3-rc.1) get only the version tag, so that
// "latest" always points to the most recent final release.
// For master branch, returns "master". For local non-master branches, returns
// the most recent git tag.
func getDockerTags() ([]string, error) {
	// Check if we're on a tag (for GitHub Actions when triggered by tag push)
	// In GitHub Actions, GITHUB_REF will be set, but locally we check git
	githubRef := os.Getenv("GITHUB_REF")
	if githubRef != "" {
		// GitHub Actions: refs/heads/master or refs/tags/v1.2.3
		if strings.HasPrefix(githubRef, "refs/heads/master") {
			return []string{"master"}, nil
		}
		if strings.HasPrefix(githubRef, "refs/tags/") {
			tag := strings.TrimPrefix(githubRef, "refs/tags/")
			if semver.Prerelease(tag) != "" {
				return []string{tag}, nil
			}
			return []string{tag, "latest"}, nil
		}
	}

	// Check current branch
	branch, err := sh.Output("git", "rev-parse", "--abbrev-ref", "HEAD")
	if err != nil {
		return nil, fmt.Errorf("failed to determine git ref: %w", err)
	}
	if strings.TrimSpace(branch) == "master" {
		return []string{"master"}, nil
	}

	// Not on master, get the most recent tag
	tag, err := sh.Output("git", "describe", "--tags", "--abbrev=0")
	if err != nil {
		return nil, fmt.Errorf("failed to get git tag: %w", err)
	}

	return []string{strings.TrimSpace(tag)}, nil
}

// emailAliases maps email addresses to canonical contributor names.
// This merges commits from the same person who used different email addresses.
var emailAliases = map[string]string{
	"cs@squareup.com":                        "Cedric Staub",
	"css@css.bio":                            "Cedric Staub",
	"cs@css.bio":                             "Cedric Staub",
	"csstaub@users.noreply.github.com":       "Cedric Staub",
	"cedric@staub.dev":                       "Cedric Staub",
	"alok@squareup.com":                      "Alok Menghrajani",
	"alok.menghrajani@gmail.com":             "Alok Menghrajani",
	"mmc@squareup.com":                       "Matthew McPherrin",
	"github@mcpherrin.ca":                    "Matthew McPherrin",
	"git@mcpherrin.ca":                       "Matthew McPherrin",
	"mattm@letsencrypt.org":                  "Matthew McPherrin",
	"amartinezfayo@users.noreply.github.com": "Agustín Martínez Fayó",
	"amartinezfayo@gmail.com":                "Agustín Martínez Fayó",
	"ewdurbin@gmail.com":                     "Ernest W. Durbin III",
	"charlie@squareup.com":                   "Charlie Sanders",
	"sanderscharlie@gmail.com":               "Charlie Sanders",
	"andrew.harding@hpe.com":                 "Andrew Harding",
	"azdagron@gmail.com":                     "Andrew Harding",
}

// botNames is the set of git author names to exclude from the contributors list.
var botNames = map[string]bool{
	"dependabot[bot]":         true,
	"dependabot-preview[bot]": true,
	"copilot-swe-agent[bot]":  true,
	"Claude":                  true,
}

type contributor struct {
	Name    string
	Display string
	Commits int
	First   string
	Last    string
}

// githubContributorLogins fetches the GitHub API to build a mapping from
// git author names to GitHub usernames. It returns two maps: nameToLogin
// (from git author name to GitHub login, resolved via commit lookups) and
// emailToLogin (from noreply email patterns to GitHub login). Returns empty
// maps (not an error) if the API is unavailable.
func githubContributorLogins(repo string) (nameToLogin, emailToLogin map[string]string) {
	nameToLogin = map[string]string{}
	emailToLogin = map[string]string{}

	// Use GITHUB_TOKEN for authenticated requests if available (higher rate limit)
	token := os.Getenv("GITHUB_TOKEN")
	apiGet := func(url string) (*http.Response, error) {
		req, err := http.NewRequest("GET", url, nil)
		if err != nil {
			return nil, err
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		return http.DefaultClient.Do(req)
	}

	// Fetch contributors list
	resp, err := apiGet(fmt.Sprintf("https://api.github.com/repos/%s/contributors?per_page=100", repo))
	if err != nil || resp.StatusCode != 200 {
		return nameToLogin, emailToLogin
	}
	defer resp.Body.Close()

	var contributors []struct {
		Login string `json:"login"`
		ID    int    `json:"id"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&contributors); err != nil {
		return nameToLogin, emailToLogin
	}

	// Build noreply email → login map (works without extra API calls)
	for _, c := range contributors {
		if strings.HasSuffix(c.Login, "[bot]") {
			continue
		}
		emailToLogin[fmt.Sprintf("%s@users.noreply.github.com", c.Login)] = c.Login
		emailToLogin[fmt.Sprintf("%d+%s@users.noreply.github.com", c.ID, c.Login)] = c.Login
	}

	// For each contributor, fetch one commit to discover their git author name.
	// Stops early if rate-limited.
	for _, c := range contributors {
		if strings.HasSuffix(c.Login, "[bot]") {
			continue
		}
		commitResp, err := apiGet(fmt.Sprintf(
			"https://api.github.com/repos/%s/commits?author=%s&per_page=1", repo, c.Login))
		if err != nil {
			continue
		}
		if commitResp.StatusCode == 403 || commitResp.StatusCode == 429 {
			commitResp.Body.Close()
			printf("Warning: GitHub API rate limit reached, resolved %d of %d contributors\n",
				len(nameToLogin), len(contributors))
			break
		}
		if commitResp.StatusCode != 200 {
			commitResp.Body.Close()
			continue
		}
		var commits []struct {
			Commit struct {
				Author struct {
					Name string `json:"name"`
				} `json:"author"`
			} `json:"commit"`
		}
		if err := json.NewDecoder(commitResp.Body).Decode(&commits); err == nil && len(commits) > 0 {
			gitName := commits[0].Commit.Author.Name
			nameToLogin[gitName] = c.Login
		}
		commitResp.Body.Close()
	}

	printf("Resolved %d GitHub profile links from API\n", len(nameToLogin))
	return nameToLogin, emailToLogin
}

// Contrib generates the contributors page from git history.
// The output is written to website/content/contributors.md.
func (Website) Contrib(ctx context.Context) error {
	printf("Generating contributors page from git history...\n")

	// Get all commits in a single pass: name<tab>email<tab>date
	output, err := sh.Output("git", "log", "--format=%aN\t%aE\t%ai", "--all")
	if err != nil {
		return fmt.Errorf("failed to read git log: %w", err)
	}

	// Count commits per canonical name, track emails and date range
	type info struct {
		commits int
		emails  map[string]bool
		first   string
		last    string
	}
	contributors := map[string]*info{}

	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, "\t", 3)
		if len(parts) != 3 {
			continue
		}
		name, email, date := parts[0], parts[1], parts[2]
		if len(date) >= 10 {
			date = date[:10]
		}

		if botNames[name] {
			continue
		}

		canonical := name
		if alias, ok := emailAliases[email]; ok {
			canonical = alias
		}

		c, ok := contributors[canonical]
		if !ok {
			c = &info{emails: map[string]bool{}, first: date, last: date}
			contributors[canonical] = c
		}
		c.commits++
		c.emails[email] = true
		if date < c.first {
			c.first = date
		}
		if date > c.last {
			c.last = date
		}
	}

	// Fetch GitHub username mappings from API
	nameLogins, emailLogins := githubContributorLogins("ghostunnel/ghostunnel")

	// Build sorted list
	var list []contributor
	for name, c := range contributors {
		display := name
		// Try to link to GitHub profile: check API name mapping, then email mapping,
		// then fall back to parsing noreply emails from git log
		if login, ok := nameLogins[name]; ok {
			display = fmt.Sprintf("[%s](https://github.com/%s)", name, login)
		} else {
			for email := range c.emails {
				if login, ok := emailLogins[email]; ok {
					display = fmt.Sprintf("[%s](https://github.com/%s)", name, login)
					break
				}
				if strings.HasSuffix(email, "@users.noreply.github.com") {
					user := strings.SplitN(email, "@", 2)[0]
					if idx := strings.Index(user, "+"); idx >= 0 {
						user = user[idx+1:]
					}
					display = fmt.Sprintf("[%s](https://github.com/%s)", name, user)
					break
				}
			}
		}
		list = append(list, contributor{
			Name:    name,
			Display: display,
			Commits: c.commits,
			First:   c.first,
			Last:    c.last,
		})
	}
	sort.Slice(list, func(i, j int) bool {
		return list[i].Commits > list[j].Commits
	})

	// Compute total commits
	totalCommits := 0
	for _, c := range list {
		totalCommits += c.Commits
	}

	// Render template from docs/contributors.md.tmpl
	tmplBytes, err := os.ReadFile("docs/contributors.md.tmpl")
	if err != nil {
		return fmt.Errorf("failed to read template: %w", err)
	}
	tmpl := template.Must(template.New("contributors").Parse(string(tmplBytes)))

	if err := os.MkdirAll("website/content", 0755); err != nil {
		return fmt.Errorf("failed to create directory: %w", err)
	}

	f, err := os.Create("website/content/contributors.md")
	if err != nil {
		return fmt.Errorf("failed to create contributors.md: %w", err)
	}
	defer f.Close()

	data := struct {
		Contributors []contributor
		Total        int
		Commits      int
		Generated    string
	}{list, len(list), totalCommits, time.Now().UTC().Format("January 2, 2006 15:04 UTC")}

	if err := tmpl.Execute(f, data); err != nil {
		return fmt.Errorf("failed to render template: %w", err)
	}

	printf("Generated contributors page: %d contributors, %d commits\n", len(list), totalCommits)
	return nil
}

// The website carries one copy of the documentation per minor release, and
// one for the upcoming release while it is being worked on:
//
//   - The latest stable release is built from docs/ in the working tree and
//     served at /docs/. It is also reachable at /vX.Y/docs/, through redirects,
//     so that a link to a specific version keeps working after the next
//     release.
//   - Every older minor release, from the first one with a website, is built
//     from docs/ as of its newest patch release tag and served at /vX.Y/docs/.
//   - The upcoming release, if any documentation or release candidate exists
//     for it, is built from docs/ in the working tree with unreleased
//     documentation included and served at /vX.Y/docs/.
//
// Documentation for unreleased features is kept out of the latest version by
// declaring the release that ships it. A page declares `since: v1.12.0` in its
// front matter; an individual paragraph uses the `since` shortcode (see
// website/layouts/shortcodes/since.html). Both are compared against the newest
// release notes in releases/.
const (
	docsDir     = "docs"
	releasesDir = "releases"

	// hugoConfigFiles are passed to Hugo as a single --config argument for the
	// main site, with later files overriding earlier ones. The overlays are
	// generated by Website.Build and are not checked in.
	hugoOverlayConfig = "hugo.generated.json"
	hugoConfigFiles   = "hugo.toml," + hugoOverlayConfig

	// websitePublicDir is where Hugo writes the site.
	websitePublicDir = "website/public"

	// docsVersionsDir holds the documentation of older releases, extracted
	// from their tags. It is not checked in.
	docsVersionsDir = "website/.versions"

	// docsPreviewEnv builds the main site with unreleased documentation
	// included, for reviewing it locally.
	docsPreviewEnv = "GHOSTUNNEL_DOCS_PREVIEW"

	// websiteBindEnv names the interface the Hugo dev server listens on. It is
	// unset by default, so the server is reachable from this machine only; set
	// it to 0.0.0.0 to open the site to other devices on the network.
	websiteBindEnv = "GHOSTUNNEL_WEBSITE_BIND"
)

// Kinds of documentation version, see docsVersion.
const (
	docsLatest   = "latest"
	docsArchived = "archived"
	docsNext     = "next"
)

// docsVersion is one version of the documentation on the website. The
// exported fields are passed to the templates as site parameters.
type docsVersion struct {
	Slug  string `json:"slug"`  // URL path segment, e.g. "v1.11"
	Label string `json:"label"` // shown in the version picker
	Kind  string `json:"kind"`  // docsLatest, docsArchived or docsNext
	// Base is the URL path the version's site is served under: its docs are
	// at Base + "docs/".
	Base string `json:"base"`
	// Release is the newest release of the version, or for the upcoming
	// version the release it is being prepared for.
	Release string `json:"release"`
	// Candidate is set for the upcoming version once a release candidate
	// has been published for it.
	Candidate bool `json:"candidate"`
	// Pages lists the version's documentation pages, as paths relative to
	// Base + "docs/" such as "networking/metrics/", so that the version picker
	// links to the same page in another version only where it exists.
	Pages []string `json:"pages"`

	docs            string // directory holding the docs/ tree to build from
	releasedThrough int    // releasedThrough site param, for the since shortcode
	hidden          []string
}

// releaseVersions returns the versions with release notes in releases/,
// release candidates included, sorted oldest first. Release notes are named
// after their tag.
func releaseVersions() ([]string, error) {
	entries, err := os.ReadDir(releasesDir)
	if err != nil {
		return nil, fmt.Errorf("unable to read %q: %w", releasesDir, err)
	}

	var versions []string
	for _, entry := range entries {
		version := strings.TrimSuffix(entry.Name(), ".md")
		if semver.IsValid(version) {
			versions = append(versions, version)
		}
	}
	semver.Sort(versions)
	return versions, nil
}

// latestRelease returns the newest version with release notes in releases/,
// ignoring release candidates.
func latestRelease() (string, error) {
	versions, err := releaseVersions()
	if err != nil {
		return "", err
	}

	latest := ""
	for _, version := range versions {
		if semver.Prerelease(version) == "" {
			latest = version
		}
	}
	if latest == "" {
		return "", fmt.Errorf("no release notes found in %q", releasesDir)
	}
	return latest, nil
}

// versionKey turns a version tag into a sortable integer, so that templates
// can compare versions without reimplementing semver. Keep this in sync with
// website/layouts/partials/version-key.html.
func versionKey(version string) int {
	var major, minor, patch int
	fmt.Sscanf(strings.TrimPrefix(semver.Canonical(version), "v"), "%d.%d.%d", &major, &minor, &patch)
	return major*1000000 + minor*1000 + patch
}

// docsSince returns the version declared in a page's `since` front matter
// field, or an empty string if the page does not declare one.
func docsSince(path string) (string, error) {
	contents, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("unable to read %q: %w", path, err)
	}

	lines := strings.Split(string(contents), "\n")
	if len(lines) == 0 || strings.TrimSpace(lines[0]) != "---" {
		return "", nil
	}

	for _, line := range lines[1:] {
		if strings.TrimSpace(line) == "---" {
			break
		}
		value, found := strings.CutPrefix(line, "since:")
		if !found {
			continue
		}
		return strings.Trim(strings.TrimSpace(value), `"'`), nil
	}

	return "", nil
}

// sinceShortcode matches the opening tag of the `since` shortcode.
var sinceShortcode = regexp.MustCompile(`{{%\s*since\s+"([^"]+)"\s*%}}`)

// docsPage is a documentation page in a docs/ tree.
type docsPage struct {
	path  string // relative to the docs/ tree, e.g. networking/metrics.md
	url   string // relative to the docs URL, e.g. networking/metrics/
	since string // `since` front matter, if any
}

// docsPages returns the documentation pages in the docs/ tree under root, and
// the newest version any of them, or any paragraph in them, is gated on.
func docsPages(root string) ([]docsPage, string, error) {
	var pages []docsPage
	newest := ""
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() && entry.Name() == "spiffe-workload-api-demo" {
			return filepath.SkipDir
		}
		if entry.IsDir() || filepath.Ext(path) != ".md" {
			return nil
		}

		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)

		since, err := docsSince(path)
		if err != nil {
			return err
		}
		if since != "" && !semver.IsValid(since) {
			return fmt.Errorf("%s: invalid since version %q, want a release tag such as v1.12.0", path, since)
		}

		contents, err := os.ReadFile(path)
		if err != nil {
			return fmt.Errorf("unable to read %q: %w", path, err)
		}
		gates := []string{since}
		for _, match := range sinceShortcode.FindAllStringSubmatch(string(contents), -1) {
			gates = append(gates, match[1])
		}
		for _, gate := range gates {
			if semver.IsValid(gate) && (newest == "" || semver.Compare(gate, newest) > 0) {
				newest = gate
			}
		}

		// Hugo's default URL for a page: the path without extension, with a
		// section's _index.md standing for the section itself.
		url := strings.ToLower(strings.TrimSuffix(rel, ".md"))
		url = strings.TrimSuffix(strings.TrimSuffix(url, "_index"), "/")
		if url != "" {
			url += "/"
		}

		pages = append(pages, docsPage{path: rel, url: url, since: since})
		return nil
	})
	if err != nil {
		return nil, "", err
	}

	sort.Slice(pages, func(i, j int) bool { return pages[i].path < pages[j].path })
	return pages, newest, nil
}

// minorVersion returns the vMAJOR.MINOR prefix of a version tag.
func minorVersion(version string) string {
	return semver.MajorMinor(version)
}

// docsVersions works out the versions of the documentation to build, newest
// first. Older releases are extracted from their tags into docsVersionsDir.
func docsVersions() ([]*docsVersion, error) {
	releases, err := releaseVersions()
	if err != nil {
		return nil, err
	}
	latest, err := latestRelease()
	if err != nil {
		return nil, err
	}

	pages, newestGate, err := docsPages(docsDir)
	if err != nil {
		return nil, err
	}

	var versions []*docsVersion

	// The upcoming release: the newest release candidate or documented
	// feature that is newer than the latest release.
	next := ""
	for _, version := range append(releases, newestGate) {
		if semver.IsValid(version) && semver.Compare(version, latest) > 0 && (next == "" || semver.Compare(version, next) > 0) {
			next = version
		}
	}
	if next != "" {
		// A release candidate is published for the release it precedes.
		next = strings.TrimSuffix(next, semver.Prerelease(next))
		slug := minorVersion(next)
		if slug == minorVersion(latest) {
			slug = "next"
		}
		candidate := false
		for _, version := range releases {
			if semver.Prerelease(version) != "" && strings.TrimSuffix(version, semver.Prerelease(version)) == next {
				candidate = true
			}
		}
		label := slug + " (unreleased)"
		if candidate {
			label = slug + " (release candidate)"
		}
		v := &docsVersion{
			Slug: slug, Label: label, Kind: docsNext, Base: "/" + slug + "/", Release: next, Candidate: candidate,
			docs: docsDir, releasedThrough: versionKey("v999.0.0"),
		}
		for _, page := range pages {
			v.Pages = append(v.Pages, page.url)
		}
		versions = append(versions, v)
	}

	// The latest release, from the working tree with unreleased pages hidden.
	v := &docsVersion{
		Slug: minorVersion(latest), Label: minorVersion(latest) + " (latest)", Kind: docsLatest, Base: "/", Release: latest,
		docs: docsDir, releasedThrough: versionKey(latest),
	}
	for _, page := range pages {
		if page.since != "" && semver.Compare(page.since, latest) > 0 {
			v.hidden = append(v.hidden, docsDir+"/"+page.path)
			continue
		}
		v.Pages = append(v.Pages, page.url)
	}
	versions = append(versions, v)

	// Older minor releases, from the tag of their newest patch release.
	newestPatch := map[string]string{}
	for _, version := range releases {
		if semver.Prerelease(version) == "" && semver.Compare(minorVersion(version), minorVersion(latest)) < 0 {
			newestPatch[minorVersion(version)] = version
		}
	}
	minors := make([]string, 0, len(newestPatch))
	for minor := range newestPatch {
		minors = append(minors, minor)
	}
	semver.Sort(minors)
	for i := len(minors) - 1; i >= 0; i-- {
		tag := newestPatch[minors[i]]
		if err := exec.Command("git", "rev-parse", "--verify", "--quiet", tag+"^{commit}").Run(); err != nil {
			return nil, fmt.Errorf("unable to find tag %q for its documentation (fetch tags with 'git fetch --tags'): %w", tag, err)
		}
		if err := exec.Command("git", "cat-file", "-e", tag+":"+docsDir+"/_index.md").Run(); err != nil {
			// Releases from before the website have no documentation to
			// build, and neither do any older ones.
			break
		}

		dir := filepath.Join(docsVersionsDir, minors[i])
		if err := extractDocs(tag, dir); err != nil {
			return nil, err
		}
		tagPages, _, err := docsPages(filepath.Join(dir, docsDir))
		if err != nil {
			return nil, err
		}

		v := &docsVersion{
			Slug: minors[i], Label: minors[i], Kind: docsArchived, Base: "/" + minors[i] + "/", Release: tag,
			docs: filepath.Join(dir, docsDir), releasedThrough: versionKey(tag),
		}
		for _, page := range tagPages {
			v.Pages = append(v.Pages, page.url)
		}
		versions = append(versions, v)
	}

	return versions, nil
}

// extractDocs writes the docs/ tree as of the given tag into dir.
func extractDocs(tag, dir string) error {
	if err := os.RemoveAll(dir); err != nil {
		return fmt.Errorf("unable to remove %q: %w", dir, err)
	}
	if err := os.MkdirAll(dir, 0755); err != nil {
		return fmt.Errorf("unable to create %q: %w", dir, err)
	}
	archive := filepath.Join(dir, "docs.tar")
	if err := sh.Run("git", "archive", "--format=tar", "-o", archive, tag, docsDir); err != nil {
		return fmt.Errorf("unable to archive docs of %q: %w", tag, err)
	}
	if err := sh.Run("tar", "-xf", archive, "-C", dir); err != nil {
		return fmt.Errorf("unable to extract docs of %q: %w", tag, err)
	}
	return os.Remove(archive)
}

// writeHugoConfig generates the Hugo config overlay for one version of the
// site and returns its file name, relative to website/.
func writeHugoConfig(v *docsVersion, versions []*docsVersion) (string, error) {
	params := map[string]any{
		"releasedThrough": v.releasedThrough,
		"docsVersion":     v,
		"docsVersions":    versions,
	}

	config := map[string]any{"params": params}
	name := hugoOverlayConfig
	if v.Kind == docsLatest {
		hidden := v.hidden
		if os.Getenv(docsPreviewEnv) != "" {
			fmt.Printf("Including unreleased documentation (%s is set)\n", docsPreviewEnv)
			hidden = nil
			params["releasedThrough"] = versionKey("v999.0.0")
		}

		patterns := make([]string, 0, len(hidden))
		for _, path := range hidden {
			fmt.Printf("Hiding %s from the %s docs: not released yet\n", path, v.Slug)
			// Hugo matches ignoreFiles against the path of the source file,
			// which for mounted directories still ends in the
			// repository-relative path.
			patterns = append(patterns, fmt.Sprintf("(^|/)%s$", regexp.QuoteMeta(path)))
		}
		config["ignoreFiles"] = patterns

		// Defined here rather than in hugo.toml, as Hugo does not merge
		// cascade lists across config files. Release notes are only listed,
		// on the releases page, and never rendered as pages of their own.
		config["cascade"] = []any{map[string]any{
			"target": map[string]any{"path": "/releases/**", "kind": "page"},
			"build":  map[string]any{"render": "never", "list": "always"},
		}}
	} else {
		// Other versions only carry the documentation: the rest of the site
		// is linked from them at the root.
		name = fmt.Sprintf("hugo.generated-%s.json", v.Slug)
		docs, err := filepath.Abs(v.docs)
		if err != nil {
			return "", err
		}
		config["baseURL"] = "https://ghostunnel.dev" + v.Base
		config["disableKinds"] = []string{"home", "taxonomy", "term", "rss", "sitemap", "robotstxt", "404"}
		config["enableGitInfo"] = false
		config["module"] = map[string]any{"mounts": []any{
			map[string]any{"source": docs, "target": "content/docs", "files": []string{"! spiffe-workload-api-demo/**", "! *.tmpl"}},
			map[string]any{"source": "static", "target": "static"},
		}}
	}

	data, err := json.MarshalIndent(config, "", "  ")
	if err != nil {
		return "", err
	}
	path := filepath.Join("website", name)
	if err := os.WriteFile(path, data, 0644); err != nil {
		return "", fmt.Errorf("unable to write %q: %w", path, err)
	}
	return name, nil
}

// writeRedirect writes a page at path, under the website output, that
// redirects to target.
func writeRedirect(path, target string) error {
	path = filepath.Join(websitePublicDir, filepath.FromSlash(path), "index.html")
	if _, err := os.Stat(path); err == nil {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return fmt.Errorf("unable to create %q: %w", filepath.Dir(path), err)
	}
	page := fmt.Sprintf(`<!doctype html><html lang=en><head><title>%[1]s</title><link rel=canonical href="%[1]s"><meta name=robots content=noindex><meta charset=utf-8><meta http-equiv=refresh content="0; url=%[1]s"></head></html>`, target)
	if err := os.WriteFile(path, []byte(page), 0644); err != nil {
		return fmt.Errorf("unable to write %q: %w", path, err)
	}
	return nil
}

// Build generates the contributors page and builds the Hugo site, with every
// version of the documentation. Requires Hugo to be installed.
func (Website) Build(ctx context.Context) error {
	mg.CtxDeps(ctx, Website.Contrib)

	versions, err := docsVersions()
	if err != nil {
		return err
	}

	// The main site goes first, as it cleans the destination directory. That
	// also removes a page which has just been hidden, rather than leaving it
	// behind from an earlier build.
	sort.SliceStable(versions, func(i, j int) bool { return versions[i].Kind == docsLatest && versions[j].Kind != docsLatest })
	var latest, next *docsVersion
	for _, v := range versions {
		name, err := writeHugoConfig(v, sortedDocsVersions(versions))
		if err != nil {
			return err
		}

		args := []string{"--source", "website", "--config", "hugo.toml," + name, "--minify"}
		switch v.Kind {
		case docsLatest:
			latest = v
			args = append(args, "--cleanDestinationDir")
		case docsNext:
			next = v
			fallthrough
		default:
			dest, err := filepath.Abs(filepath.Join(websitePublicDir, v.Slug))
			if err != nil {
				return err
			}
			args = append(args, "--destination", dest)
		}
		printf("Building %s documentation (%s)\n", v.Label, v.Release)
		if err := sh.Run("hugo", args...); err != nil {
			return err
		}
	}

	// A version's root leads to its documentation.
	for _, v := range versions {
		if err := writeRedirect(v.Slug, v.Base+"docs/"); err != nil {
			return err
		}
	}
	// Each documentation page has a stable link for its version, also for the
	// latest one, which is served at the root.
	for _, page := range latest.Pages {
		if err := writeRedirect(latest.Slug+"/docs/"+page, "/docs/"+page); err != nil {
			return err
		}
	}
	// Pages that only exist in the upcoming release are redirected to it, so
	// that links to where they will be after the release work before it.
	if next != nil {
		for _, page := range next.Pages {
			if err := writeRedirect("docs/"+page, next.Base+"docs/"+page); err != nil {
				return err
			}
		}
	}

	// The version picker links to the pages listed for each version, so make
	// sure every one of them was built.
	for _, v := range versions {
		for _, page := range v.Pages {
			path := filepath.Join(websitePublicDir, filepath.FromSlash(strings.TrimPrefix(v.Base, "/")+"docs/"+page), "index.html")
			if _, err := os.Stat(path); err != nil {
				return fmt.Errorf("%s documentation page %q was not built: %w", v.Slug, page, err)
			}
		}
	}

	printf("Built %d documentation version(s)\n", len(versions))
	return nil
}

// sortedDocsVersions returns the versions newest first, as listed in the
// version picker.
func sortedDocsVersions(versions []*docsVersion) []*docsVersion {
	sorted := append([]*docsVersion(nil), versions...)
	sort.SliceStable(sorted, func(i, j int) bool {
		return semver.Compare(sorted[i].Release, sorted[j].Release) > 0
	})
	return sorted
}

// Serve generates the contributors page, builds a Pagefind search index, and
// starts the Hugo dev server. The index is generated from the last full build
// (via Website.Build) and mounted through website/static/pagefind so search
// works in local dev; it reflects the site as of startup and won't pick up
// later edits until you restart. Requires Hugo to be installed.
//
// The server listens on localhost unless GHOSTUNNEL_WEBSITE_BIND names another
// interface, such as 0.0.0.0 to check the site from a phone on the same network.
func (Website) Serve(ctx context.Context) error {
	mg.CtxDeps(ctx, Website.Build)
	if err := sh.Run("npx", "--yes", "pagefind@1.5.2",
		"--site", "website/public",
		"--output-path", "website/static/pagefind"); err != nil {
		return err
	}
	args := []string{"server", "--source", "website", "--config", hugoConfigFiles}
	if bind := os.Getenv(websiteBindEnv); bind != "" {
		fmt.Printf("Listening on %s (%s is set)\n", bind, websiteBindEnv)
		args = append(args, "--bind", bind)
	}
	return sh.RunV("hugo", args...)
}
