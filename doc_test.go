/*-
 * Copyright 2019 Square Inc.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package main

import (
	"bytes"
	"os"
	"runtime"
	"slices"
	"strings"
	"testing"

	kingpin "github.com/alecthomas/kingpin/v2"
	"github.com/ghostunnel/ghostunnel/certloader"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func renderManPage(t *testing.T) string {
	t.Helper()
	context, err := app.ParseContext(nil)
	require.NoError(t, err)

	var buf bytes.Buffer
	app.Writer(&buf)
	defer app.Writer(os.Stdout)
	require.NoError(t, app.UsageForContextWithTemplate(context, 2, kingpin.ManPageTemplate))
	return buf.String()
}

func TestGenerateManPage(t *testing.T) {
	out := renderManPage(t)

	// Header and the sections every man page should have.
	assert.True(t, strings.HasPrefix(out, ".TH GHOSTUNNEL 1 "), "page should start with the .TH header")
	for _, section := range []string{"NAME", "SYNOPSIS", "DESCRIPTION", "OPTIONS", "COMMANDS", "SIGNALS", "EXIT STATUS"} {
		assert.Contains(t, out, ".SH \""+section+"\"")
	}

	// Flags are .TP entries in bold constant-width with escaped hyphens, and
	// show their placeholder, default and environment variable.
	assert.Contains(t, out, ".TP\n\\f[CB]\\-\\-keystore\\fR=\\fIPATH\\fR\n")
	assert.Contains(t, out, "Environment variable: \\f[CB]KEYSTORE_PATH\\fR")
	assert.Contains(t, out, "\\f[CB]\\-\\-shutdown\\-timeout\\fR=\\fIDURATION\\fR\n")
	assert.Contains(t, out, "Default: \\f[CB]5m\\fR")
	assert.Contains(t, out, ".SS \"server \\-\\-listen=ADDR \\-\\-target=ADDR [<flags>]\"")

	// Nothing may contain a bare "--": in troff a plain hyphen is a
	// typographic hyphen that groff renders as U+2010 and may break lines on.
	for i, line := range strings.Split(out, "\n") {
		assert.NotContains(t, line, "--", "line %d has an unescaped double hyphen", i+1)
	}
}

// --help-custom-man is a legacy alias of --help-man and must render the same page.
func TestGenerateManPageAlias(t *testing.T) {
	exitFunc = func(ret int) {}
	defer func() { exitFunc = os.Exit }() //nolint:forbidigo // restoring the default

	context, err := app.ParseContext(nil)
	require.NoError(t, err)

	r, w, err := os.Pipe()
	require.NoError(t, err)
	stdout := os.Stdout
	os.Stdout = w
	defer func() { os.Stdout = stdout }()

	// Drain the pipe concurrently: the page is larger than the pipe buffer
	// on some platforms (4 KB on Windows), so writing it all before reading
	// would deadlock.
	type result struct {
		data []byte
		err  error
	}
	read := make(chan result, 1)
	go func() {
		var buf bytes.Buffer
		_, err := buf.ReadFrom(r)
		read <- result{buf.Bytes(), err}
	}()

	err = generateManPage(context)
	app.Writer(stdout)
	require.NoError(t, w.Close())
	os.Stdout = stdout
	require.NoError(t, err)

	got := <-read
	require.NoError(t, got.err)
	assert.Equal(t, renderManPage(t), string(got.data))
}

// The man page for another platform is generated from platformFeatures rather
// than from the host's build, so the table must match what the host's own
// release-style build actually supports. This runs on every CI platform.
func TestPlatformFeatures(t *testing.T) {
	if !slices.Contains(manPagePlatforms, runtime.GOOS) {
		t.Skipf("no man page is generated for %s", runtime.GOOS)
	}
	if !certloader.SupportsPKCS11() {
		// The table describes the release builds, which enable cgo. A build
		// without it (CGO_ENABLED=0 or -tags nopkcs11) legitimately differs.
		// CI runs release-style builds, and also regenerates each page
		// natively, so drift in the table is still caught there.
		t.Skip("requires a cgo build with PKCS#11 support, like the release builds")
	}
	keychain, pkcs11 := platformFeatures(runtime.GOOS)
	assert.Equal(t, certloader.SupportsKeychain(), keychain, "keychain support for %s", runtime.GOOS)
	assert.Equal(t, certloader.SupportsPKCS11(), pkcs11, "PKCS#11 support for %s", runtime.GOOS)
}

func TestDocumentedGOOS(t *testing.T) {
	other := "linux"
	if runtime.GOOS == "linux" {
		other = "darwin"
	}
	t.Setenv(manPageGOOSEnv, other)

	args := os.Args
	defer func() { os.Args = args }()

	// Record exit codes instead of exiting: documentedGOOS rejects the
	// override on hosts that are not themselves documented platforms.
	exits := []int{}
	exitFunc = func(ret int) { exits = append(exits, ret) }
	defer func() { exitFunc = os.Exit }() //nolint:forbidigo // restoring the default

	os.Args = []string{"ghostunnel", "server", "--listen", "localhost:8443"}
	assert.Equal(t, runtime.GOOS, documentedGOOS(), "override must be ignored outside man page generation")
	assert.Empty(t, exits)

	for _, flag := range []string{"--help-man", "--help-custom-man"} {
		exits = exits[:0]
		os.Args = []string{"ghostunnel", flag}
		got := documentedGOOS()
		if slices.Contains(manPagePlatforms, runtime.GOOS) {
			assert.Equal(t, other, got, "%s should honor the override on %s", flag, runtime.GOOS)
			assert.Empty(t, exits)
		} else {
			assert.Equal(t, []int{2}, exits, "%s should reject the override on %s", flag, runtime.GOOS)
		}
	}

	exits = exits[:0]
	t.Setenv(manPageGOOSEnv, "plan9")
	documentedGOOS()
	assert.Equal(t, []int{2}, exits, "unsupported platforms must be rejected")
}

func TestManEscape(t *testing.T) {
	assert.Equal(t, `\-\-allow\-cn`, manEscape("--allow-cn"))
	assert.Equal(t, `C:\epath`, manEscape(`C:\path`))
	assert.Equal(t, `\&.hidden`, manEscape(".hidden"))
	assert.Equal(t, `\&'quoted`, manEscape("'quoted"))
	assert.Equal(t, "plain text", manEscape("plain text"))
}

func TestManDefault(t *testing.T) {
	a := kingpin.New("test", "")
	a.Flag("bool", "").Default("true").Bool()
	a.Flag("empty", "").Default("").String()
	a.Flag("dur", "").Default("5m").Duration()
	a.Flag("multi", "").Default("a", "b-c").Strings()

	flags := map[string]*kingpin.FlagModel{}
	for _, f := range a.Model().Flags {
		flags[f.Name] = f
	}
	assert.Empty(t, manDefault(flags["bool"]), "boolean defaults are not shown")
	assert.Empty(t, manDefault(flags["empty"]))
	assert.Equal(t, "5m", manDefault(flags["dur"]))
	assert.Equal(t, `a, b\-c`, manDefault(flags["multi"]))
}

func TestManPlaceHolder(t *testing.T) {
	a := kingpin.New("test", "")
	a.Flag("explicit", "").PlaceHolder("SOME-PATH").String()
	a.Flag("dur", "").Default("5m").Duration()
	a.Flag("num", "").Default("0").Uint32()
	a.Flag("str", "").Default("x").String()

	flags := map[string]*kingpin.FlagModel{}
	for _, f := range a.Model().Flags {
		flags[f.Name] = f
	}
	assert.Equal(t, `SOME\-PATH`, manPlaceHolder(flags["explicit"]))
	assert.Equal(t, "DURATION", manPlaceHolder(flags["dur"]))
	assert.Equal(t, "N", manPlaceHolder(flags["num"]))
	assert.Equal(t, "VALUE", manPlaceHolder(flags["str"]))
}
