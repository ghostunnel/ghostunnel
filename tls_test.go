/*-
 * Copyright 2015 Square Inc.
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

//nolint:errcheck
package main

import (
	"crypto/tls"
	"encoding/base64"
	"io"
	"log"
	"os"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ghostunnel/ghostunnel/auth"
)

var testCertificate = `
-----BEGIN CERTIFICATE-----
MIIDKDCCAhCgAwIBAgIJAPjKcAKZMSkUMA0GCSqGSIb3DQEBCwUAMCMxEjAQBgNV
BAMTCWxvY2FsaG9zdDENMAsGA1UECxMEdGVzdDAeFw0xNTEwMDcxODExNTlaFw0x
NjEwMDYxODExNTlaMCMxEjAQBgNVBAMTCWxvY2FsaG9zdDENMAsGA1UECxMEdGVz
dDCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAK4EbZf3EMb/ciW5nGlN
yrf5Pcfz3ZnjWRy1kvBriuPD6NQSZaTWTPmJnbdS/Q5FH0p/6ZjdZKXf6f7WNnAz
JwW0XK7NT3N2DrWfgQqrrVvLAYlfqgHnC7Fxqq7FCpgWjf7L8wcQXfdIYkhdsE4n
osLmCRvx7qS+wuasb6nLzBtg7b99ZvO8K/sezrDIjwzemBWA1Vovztw/vGD4J4/h
D0hiOOqFGWstwFxB9oG4d/QJ45VttLMGuiZCY+A4IyBgPCxphrEec6zf8H4u/ceQ
bB8i1IMmD1VTsq9afeVhMKuoSn2Bs3VRB6c9FpL41/ftN5mYpZCteZH+qQ/DhK/y
Dz0CAwEAAaNfMF0wDAYDVR0TBAUwAwEB/zALBgNVHQ8EBAMCAqwwHQYDVR0lBBYw
FAYIKwYBBQUHAwIGCCsGAQUFBwMBMCEGA1UdEQQaMBiHBH8AAAGHEAAAAAAAAAAA
AAAAAAAAAAEwDQYJKoZIhvcNAQELBQADggEBABuBe5cuyZy6StCYebI3FLN3CEla
/3Hreul6i5giqkF90X6M+9eERZCqSqm2whBMSF4vG+1B6GX1K6S29PUOmTDWyasW
B0WlBgRiZld3JfFBuJu6xk1a8+XwwlGOgEsggepjkrAXbjbqnUMAKOJkjFIyIPvk
5p97SYDJYiOh7MmjyXUIzyNdqpL5WiUgKPTxXL+1tNzxH1jjxfVdjaNaNcOJuu20
9tsMqDZyTm2yZWOBUXbtqlaMQHrs5Ksz5EKk5/U5KfJehKss8oba2npg/6echTJU
nkOOZ6U4eEju7H1S46qlN9ZmUmSrrjwec3H7CnvxQ0ncEyZXlEiTlbO2JQI=
-----END CERTIFICATE-----`

var testKeystore, _ = base64.StdEncoding.DecodeString(`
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
CLdyMSoQneGHAgIIAA==`)

var testKeystoreNoPrivKey, _ = base64.StdEncoding.DecodeString(`
MIIEdAIBAzCCBDoGCSqGSIb3DQEHAaCCBCsEggQnMIIEIzCCBB8GCSqGSIb3DQEH
BqCCBBAwggQMAgEAMIIEBQYJKoZIhvcNAQcBMBwGCiqGSIb3DQEMAQYwDgQIMajQ
SoGOIUACAggAgIID2BD884Z9xHNWs//HQneMjFjUhH0J6UwuNgY/tYF3Ol3OoCaq
A9wRPSryJ8/YfAFs3EHpJb+0RYDgT3sJxrHEXwJuVR0hmUzP4rfUhq6z2fvjMYbL
eHWtiEi9aL+lv8Eoczszsqp8KMlbdthskjOIwZiiOBMxTu4Zv7eku0Cwz53U1NCm
wyAFe6n7D/09pvPTURaX0FjmhYdIN+Yb1CnFDC2rHHv3LMRofmYXu6cu0IvY9uvd
Z372R15uIfDr8oyvpQKPhJjEUQ9EfrhLVekWO48LWi4/XoJH6hpnZ8VFHw7M3QIO
CKkITThRhZ5gTTFJi+4/n0q+DzIan9SnniaDeXXgS3zvL7uIm5QWZV7SWIHvnXCA
Mkho6/iDrlu4l0zeLaAiLWg+fuXmnONmX/dGA+AXtK+1wY1dMmrV+kDqBJfuICIb
oXQYxaJ3TgzJnsRXNfXXtX2WSMBfdj+668NdaUcKf/goTrOcznVpGx8Pkm6oHUQ0
r0eK6iV4ApNS9ph7cHS67RQVqbw9PidWYCqYjfasZmcZvLyyVqrSfbUJnjzQARuA
Nblsj0AWGRQIvJHcnrw5Qc3zMtiJh8GhAXCJOKLKlbsjo/aJnn+3KiVwl8BpQhmz
NLbsx8DPdcWUIAxJves8S3UyDaJA6fj4nf1KMNqLu6vpnFptiIiF9pCQcvXTHYc6
tW5nZC5KExxME+Ldkh1Hsp/1DkOsfuFhVAKZrm4F/7Pz5W6BMHteQKeTX3fl1uz0
E/IT5/8yYOan/vYSQNWCcVpc4Z1jcbVkgRtBWqCZ88kq87jvYaFi28znp1qpxGka
q8DDrDQ2ZovXp1KBvLfBzQwRigupi1wQCeKu7pX+TbuTEMkbGPZh0U2dpGm/fxrZ
Nr//yF7N5NLzPWq7qApfZ0Z6DFi+NS5kU6S405ZNHgmwQV+VC324IjuWrEX+AprH
cUSL7wJ34HMsejTaaU4AiqYrN9MdIkn+qsGrQNurzEFJ6NRyAanUwUXyuDN4Yq5m
zgyC07LU5vRRmfdjyBsiJ+QyKLFU6zkQCyCdmENQJr90U596wE9nYDEWABGMSppe
wxQ5fj7+z1alRQZu6jHIal4JH2dJlMAP+MT6Ixokou2GJjuB7qznmpdYTGh2veyj
W7Wvo/eciyujzQ72eO2sRqhzX+SeP+i669ucbYlMBA6DCO101iINxi8LzgOEguWd
KYMB/SV5VsjIOckZuBIn8mMQIAqFGIvqeCS2qovntjHZMyuAbenOFLfi+WRg1KZZ
YAnq2h6R3bmXYwpZzI/S+E/0PQDXHArbsM4XgimleOle+O2bqjAxMCEwCQYFKw4D
AhoFAAQUMdr6fwPsXl5nAlbi51zv2YJHelkECLJyvuiCk4LpAgIIAA==`)

var testKeystoreCertOnly = `
-----BEGIN CERTIFICATE-----
MIIDPjCCAiagAwIBAgIRAPdQja0pEoBqXPO5PCsSDAcwDQYJKoZIhvcNAQELBQAw
NzEVMBMGA1UEChMMY2VydC1tYW5hZ2VyMR4wHAYDVQQDExVmbHVlbnQtYml0LWZv
cndhcmQtY2EwHhcNMTkwMjE0MjMzNDM3WhcNMTkwNTE1MjMzNDM3WjA3MRUwEwYD
VQQKEwxjZXJ0LW1hbmFnZXIxHjAcBgNVBAMTFWZsdWVudC1iaXQtZm9yd2FyZC1j
YTCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAMHgh2SL8kw77Md/ILpX
0cq8MOvexi3v0uixbUUQMxL8M/3cCcmGIEopoi+GuJuLaa/DOY4c6EHKLgfHCG7M
Uf3YVksf8IXRwHcG6uK9HI7mgsyCPo/rtaYUBGnt8UpGPS8NsLKFWJcGXaclQETp
pBXlqPXHePxmYVJLt8T38IC/fTVx2IwWHTz51HYBuSQK10dvYUGFu53ckE/G7eik
eVRoHIJH9yoqxj1xP9QhFL2GswzoDEs1ketlzZgSdJa1N4bFe7R3Ghqd4spQhM5f
Uf5kmj+lYQLqBErIK3uzOfPHQ0WGoUW/EoW2twuLWZ/7ZDXSKjvMfw7ubS1FvfY2
eIkCAwEAAaNFMEMwDgYDVR0PAQH/BAQDAgKkMA8GA1UdEwEB/wQFMAMBAf8wIAYD
VR0RBBkwF4IVZmx1ZW50LWJpdC1mb3J3YXJkLWNhMA0GCSqGSIb3DQEBCwUAA4IB
AQAyY8/C8yC+5GjKtJmMZfhacIuDw32kzNnsQtLKVNNk3DLA/9yLQx3FIjOV+ON4
1zwhsQ/ZatTuWbxYqzymXE6Ti1Q+yiCjvGsz9fmQ60OwkMxxAcrAY4hd0IipPhNB
ygCDcUf65hPgOvSn+NQJY92XZAGZz9Uwppl+l/1Dda+o+v8jAXJwQo3qkLmRYHuc
uyupqf08h2KgLtfDp6XW+m/kPgjA+S7H2jXcKZk1mZqsSJ5WO1GtGUlfJyfPR8m2
6iPYjqdyz7KL/m+LjngudVruTqVmoT7mI5C+7jsS/K0+rLPhv6d2vD/zcvbjONn7
F9hYbnHTh38g/4uq2fVnW6C0
-----END CERTIFICATE-----`

var testKeystoreKeyPath = `
-----BEGIN RSA PRIVATE KEY-----
MIIEowIBAAKCAQEAweCHZIvyTDvsx38gulfRyrww697GLe/S6LFtRRAzEvwz/dwJ
yYYgSimiL4a4m4tpr8M5jhzoQcouB8cIbsxR/dhWSx/whdHAdwbq4r0cjuaCzII+
j+u1phQEae3xSkY9Lw2wsoVYlwZdpyVAROmkFeWo9cd4/GZhUku3xPfwgL99NXHY
jBYdPPnUdgG5JArXR29hQYW7ndyQT8bt6KR5VGgcgkf3KirGPXE/1CEUvYazDOgM
SzWR62XNmBJ0lrU3hsV7tHcaGp3iylCEzl9R/mSaP6VhAuoESsgre7M588dDRYah
Rb8Shba3C4tZn/tkNdIqO8x/Du5tLUW99jZ4iQIDAQABAoIBABvfedecvxLyspHj
1wKzSXgKIkZm2rsT9ZB6oakCMTWTiK4Aim+slsvSvHx0s+m421LnkEi8IzACLyfz
F2VGfqsuBQn754p1o2P5XJ+IbKimvztDplbunkjoK9JG4R+6hWVUZIjl3tynj6NO
GbVOmcaEJAxhxyUSWv+H3z20H6GCpfyyWYRbWhzmp1GeoXBb0vsOnPMgOB7pdlYZ
qoUextffEnmuEQ55DKS6G3+UUNlasnfxz/77BGqHuX8pz3p2eK8py1fbAeIth0og
4Ppj+zsB0N/YmifelzDHeQTMNE1RUGVIz195JrsDTvdHJu9R2hPpsstR2cZVPi1F
2WuEwAECgYEA0IJ6sUGesBFtUuWJu26a/iUxZvyTUyz7im6Wr9x0VmVFHUuGhQhP
0QGS3/weM5zOZe5ArIRqTAb67TySL83/SOLRR7s+KL9uS01ZazODOVHaU+ImyWz4
xB3ZI5BCH0dk1BDREkIaMYj6hlJsYvW/aPXeB1wXdO2g5UJXxd2pBAECgYEA7gje
h/+dj52JBbbHygDvuvNbYDhO3MELDIVoFoU5bgQBg3WPGywRikwKtd+7ko9Q5TPW
0LrPvtAk/kZvg6YmtnY9fsGRXM9v5DoRJ1GVB13hYvUsl3bWz+yhYh5FjBiIiQBm
h3QBve7SojmwNgN+untatm+jgxaEBWB33hVzVIkCgYEAzkxqrDpqkXWMnvowfdv/
SfjumiDIewEEl4C3YqRSDrD/4u442CLTJc3Szf4au6InrD5AivAwY6x8VIEbemTs
cebIfZpK8/IDZEnRcPl0mh/cTiZxjdVdhFyr3D38zgnLPu6sjM4OMHiAtqmSR48x
pN2uocWCB9Sc3nf3c/POKAECgYAozmZvxBdbvnL2As6fR6fRUdTRWvXSDFn7jIc6
jR46SP+FbMraqqRbJAwV/8PlLSJ+GHP0FoJ0wLQGz0ZguEQctYp3R3HHClyxMG8u
YWL9/08bKtK5KItM29ESxAPCL5aAfgwVnoKJ7/42B1O4/sJj76+uZNcQKvT5Av+p
l93MmQKBgH1glvxJzN+B2uaPND/ux4Iz+FVNxwRxOSIvDA87nMlzzCnUQZflJ2Zh
AzsLLA4Co1ouYxA7ecfQe4Y0DjeoZ2Ft5KzAsPhM1D1ztXI5gr3/6HvgJ6xdrXJu
hHV17et3tJKiSuKwz1wSwx7J5hxxPB38+GhfstzSde5LwuAFTfAn
-----END RSA PRIVATE KEY-----`

var testKeystorePassword = "password"

func TestParseTLSVersion(t *testing.T) {
	tests := []struct {
		version    string
		expected   uint16
		shouldFail bool
	}{
		{"TLS1.2", tls.VersionTLS12, false},
		{"TLS1.3", tls.VersionTLS13, false},
		{"SSL3.0", 0, true},
		{"TLS1.0", 0, true},
		{"TLS1.1", 0, true},
		{"invalid", 0, true},
		{"", 0, true},
	}

	for _, test := range tests {
		version, err := parseTLSVersion(test.version)
		if test.shouldFail {
			assert.Error(t, err, "parseTLSVersion(%s) should fail", test.version)
		} else {
			assert.NoError(t, err, "parseTLSVersion(%s) should not fail", test.version)
			assert.Equal(t, test.expected, version, "parseTLSVersion(%s) returned wrong version", test.version)
		}
	}
}

func TestBuildConfig(t *testing.T) {
	tmpKeystore, err := os.CreateTemp("", "ghostunnel-test")
	panicOnError(err)

	tmpKeystoreNoPrivKey, err := os.CreateTemp("", "ghostunnel-test")
	panicOnError(err)

	tmpKeystoreSeparateCert, err := os.CreateTemp("", "ghostunnel-test")
	panicOnError(err)

	tmpKeystoreSeparateKey, err := os.CreateTemp("", "ghostunnel-test")
	panicOnError(err)

	tmpKeystore.Write(testKeystore)
	tmpKeystoreNoPrivKey.Write(testKeystoreNoPrivKey)

	tmpKeystoreSeparateCert.Write([]byte(testKeystoreCertOnly))
	tmpKeystoreSeparateKey.Write([]byte(testKeystoreKeyPath))

	tmpKeystoreSeparateCert.Sync()
	tmpKeystoreSeparateKey.Sync()

	tmpKeystore.Sync()

	defer os.Remove(tmpKeystore.Name())
	defer os.Remove(tmpKeystoreNoPrivKey.Name())
	defer os.Remove(tmpKeystoreSeparateCert.Name())
	defer os.Remove(tmpKeystoreSeparateKey.Name())

	_, err = buildConfig(testTLSOptions("", "", false, ""))
	assert.Error(t, err, "should fail to build config with no cipher suites")

	conf, err := buildConfig(testTLSOptions("AES,CHACHA", "", false, ""))
	assert.NoError(t, err, "should be able to build TLS config")
	assert.Equal(t, uint16(tls.VersionTLS12), conf.MinVersion, "must have correct TLS min version")
	assert.Equal(t, uint16(0), conf.MaxVersion, "should not set MaxVersion when maxTLSVersion is empty")
	assert.Nil(t, conf.NextProtos, "must have empty next protos")

	conf, err = buildConfig(testTLSOptions("AES,CHACHA", "TLS1.3", false, ""))
	assert.NoError(t, err, "should be able to build TLS config")
	assert.Equal(t, uint16(tls.VersionTLS13), conf.MaxVersion, "must have correct TLS max version")

	_, err = buildConfig(testTLSOptions("AES,CHACHA", "invalid", false, ""))
	assert.Error(t, err, "should fail to build config with invalid TLS version")
	assert.Contains(t, err.Error(), "invalid max TLS version", "error should mention invalid TLS version")
	assert.Equal(t, 1, strings.Count(err.Error(), "TLS version"), "error should not repeat \"TLS version\"")
	assert.Contains(t, err.Error(), `"invalid"`, "error should quote the user-supplied version")

	conf, err = buildConfig(testTLSOptions("AES,CHACHA", "", false, "h3,h2,http/1.1"))
	assert.NoError(t, err, "should be able to build TLS config with next protos")
	assert.Equal(t, []string{"h3", "h2", "http/1.1"}, conf.NextProtos, "must have correct list of next protos")

	conf, err = buildConfig(testTLSOptions("AES,CHACHA", "", false, " h2 , http/1.1 "))
	assert.NoError(t, err, "should be able to build TLS config with padded next protos")
	assert.Equal(t, []string{"h2", "http/1.1"}, conf.NextProtos, "must trim whitespace around next protos")

	// An empty entry is worse than useless: crypto/tls rejects it on every
	// client handshake, and a server would just never negotiate it.
	_, err = buildConfig(testTLSOptions("AES,CHACHA", "", false, "h2,,http/1.1"))
	assert.Error(t, err, "should fail to build config with an empty next proto")
	assert.Contains(t, err.Error(), "--alpn", "error should mention the --alpn flag")

	_, err = buildConfig(testTLSOptions("AES,CHACHA", "", false, "h2,"))
	assert.Error(t, err, "should fail to build config with a trailing comma in next protos")

	_, err = buildConfig(testTLSOptions("AES,CHACHA", "", false, " "))
	assert.Error(t, err, "should fail to build config with a whitespace-only next proto")

	_, err = buildConfig(testTLSOptions("AES,CHACHA", "", false, strings.Repeat("x", maxALPNProtocolLength+1)))
	assert.Error(t, err, "should fail to build config with an over-long next proto")
	assert.Contains(t, err.Error(), "255 bytes", "error should mention the maximum length")

	conf, err = buildConfig(testTLSOptions("AES,CHACHA", "", false, strings.Repeat("x", maxALPNProtocolLength)))
	assert.NoError(t, err, "should be able to build TLS config with a maximum-length next proto")
	assert.Len(t, conf.NextProtos, 1, "must keep the maximum-length next proto")

	// The reserved ACME challenge protocol would make the proxy blackhole
	// every connection that negotiates it, so it must be rejected up front.
	_, err = buildConfig(testTLSOptions("AES,CHACHA", "", false, "h2,acme-tls/1"))
	assert.Error(t, err, "should fail to build config with the reserved ACME protocol")
	assert.Contains(t, err.Error(), "acme-tls/1", "error should mention the reserved protocol")

	logger := log.New(os.Stdout, "", log.LstdFlags|log.Lmicroseconds)
	cert, err := buildCertificate(nil, nil, nil, nil, tmpKeystoreSeparateCert.Name(), logger)
	assert.NotNil(t, cert, "cert with empty keystorePath should not be nil")
	assert.NoError(t, err, "empty keystorePath should not raise an error")

	cert, err = buildCertificate([]string{tmpKeystore.Name()}, nil, nil, []string{"totes invalid"}, tmpKeystoreSeparateCert.Name(), logger)
	assert.Nil(t, cert, "cert with invalid params should be nil")
	assert.Error(t, err, "should reject invalid keystore pass")

	cert, err = buildCertificate([]string{"does-not-exist"}, nil, nil, []string{testKeystorePassword}, tmpKeystoreSeparateCert.Name(), logger)
	assert.Nil(t, cert, "cert with invalid params should be nil")
	assert.Error(t, err, "should reject missing keystore (not found)")

	cert, err = buildCertificate([]string{tmpKeystoreNoPrivKey.Name()}, nil, nil, nil, tmpKeystoreSeparateCert.Name(), logger)
	assert.Nil(t, cert, "cert with invalid params should be nil")
	assert.Error(t, err, "should reject invalid keystore (no private key)")

	cert, err = buildCertificate([]string{"/dev/null"}, nil, nil, nil, tmpKeystoreSeparateCert.Name(), logger)
	assert.Nil(t, cert, "cert with invalid params should be nil")
	assert.Error(t, err, "should reject invalid keystore (empty)")

	cert, err = buildCertificate(nil, []string{tmpKeystoreSeparateCert.Name()}, []string{tmpKeystoreSeparateKey.Name()}, nil, tmpKeystoreSeparateCert.Name(), logger)
	assert.NotNil(t, cert, "cert with separate key should not be nil")
	assert.NoError(t, err, "cert with separate key should be ok")
}

func TestBuildClientConfig(t *testing.T) {
	conf, err := buildClientConfig(testTLSOptions("AES,CHACHA", "", false, ""))
	assert.NoError(t, err, "should be able to build client TLS config")
	assert.Equal(t, uint16(tls.VersionTLS12), conf.MinVersion, "must have correct TLS min version")

	conf, err = buildClientConfig(testTLSOptions("AES,CHACHA", "TLS1.2", false, ""))
	assert.NoError(t, err, "should be able to build client TLS config with max version")
	assert.Equal(t, uint16(tls.VersionTLS12), conf.MaxVersion, "must have correct max TLS version")

	_, err = buildClientConfig(testTLSOptions("INVALID", "", false, ""))
	assert.Error(t, err, "should fail to build client config with invalid cipher suite")
}

// Client mode sets no ClientSessionCache, so its connections never resume and
// VerifyPeerCertificateClient runs on every one of them. If a session cache is
// ever added, this test fails and forces a decision about what should happen to
// the verification that resumption would then skip — the server side answers
// that with certloader.BindSessionsToGeneration.
func TestClientConfigHasNoSessionCache(t *testing.T) {
	conf, err := buildClientConfig(testTLSOptions("AES,CHACHA", "", false, ""))
	assert.NoError(t, err, "should be able to build client TLS config")
	assert.Nil(t, conf.ClientSessionCache, "client config must not cache sessions")
}

func TestBuildServerConfig(t *testing.T) {
	conf, err := buildServerConfig(testTLSOptions("AES,CHACHA", "", false, ""))
	assert.NoError(t, err, "should be able to build server TLS config")
	assert.Equal(t, tls.RequireAndVerifyClientCert, conf.ClientAuth, "server config should require client cert")
}

func TestBuildCertificateKeystore(t *testing.T) {
	tmpKeystore, err := os.CreateTemp("", "ghostunnel-test")
	panicOnError(err)
	tmpKeystore.Write(testKeystore)
	tmpKeystore.Sync()
	defer os.Remove(tmpKeystore.Name())

	tmpCaBundle, err := os.CreateTemp("", "ghostunnel-test")
	panicOnError(err)
	tmpCaBundle.WriteString(testCertificate)
	tmpCaBundle.Sync()
	defer os.Remove(tmpCaBundle.Name())

	logger := log.New(os.Stdout, "", log.LstdFlags|log.Lmicroseconds)

	// Test the keystore branch
	cert, err := buildCertificate([]string{tmpKeystore.Name()}, nil, nil, []string{testKeystorePassword}, tmpCaBundle.Name(), logger)
	assert.NotNil(t, cert, "cert from keystore should not be nil")
	assert.NoError(t, err, "should load cert from keystore")
}

func TestBuildCertificateNoCert(t *testing.T) {
	tmpCaBundle, err := os.CreateTemp("", "ghostunnel-test")
	panicOnError(err)
	tmpCaBundle.WriteString(testCertificate)
	tmpCaBundle.Sync()
	defer os.Remove(tmpCaBundle.Name())

	logger := log.New(os.Stdout, "", log.LstdFlags|log.Lmicroseconds)

	// Test the no-cert fallback
	cert, err := buildCertificate(nil, nil, nil, nil, tmpCaBundle.Name(), logger)
	assert.NotNil(t, cert, "no-cert certificate should not be nil")
	assert.NoError(t, err, "no-cert should not raise an error")
}

func TestCipherSuitePreference(t *testing.T) {
	_, err := buildConfig(testTLSOptions("XYZ", "TLS1.3", false, ""))
	assert.Error(t, err, "should not be able to build TLS config with invalid cipher suite option")

	_, err = buildServerConfig(testTLSOptions("XYZ", "TLS1.3", false, ""))
	assert.Error(t, err, "should not be able to build server TLS config with invalid cipher suite option")

	_, err = buildConfig(testTLSOptions("", "TLS1.3", false, ""))
	assert.Error(t, err, "should not be able to build TLS config without cipher suite selection")

	conf, err := buildConfig(testTLSOptions("CHACHA,AES", "TLS1.3", false, ""))
	assert.NoError(t, err, "should be able to build TLS config")
	assert.Equal(t, tls.TLS_CHACHA20_POLY1305_SHA256, conf.CipherSuites[0], "expecting TLS 1.3 ChaCha20")

	conf, err = buildConfig(testTLSOptions("AES,CHACHA", "TLS1.3", false, ""))
	assert.NoError(t, err, "should be able to build TLS config")
	assert.Equal(t, tls.TLS_AES_128_GCM_SHA256, conf.CipherSuites[0], "expecting TLS 1.3 AES")

	_, err = buildConfig(testTLSOptions("AES,CHACHA,UNSAFE-AZURE", "TLS1.3", false, ""))
	assert.Error(t, err, "should not be able to build TLS config with unsafe cipher suite without flag")

	conf, err = buildConfig(testTLSOptions("UNSAFE-AZURE", "TLS1.3", true, ""))
	assert.NoError(t, err, "should be able to build TLS config")
	assert.Equal(t, tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256, conf.CipherSuites[0], "expecting AES")
}

// TestResolveCipherSuites exercises the shared helper used by both
// validateCipherSuites and buildConfig. The helper is the single source of
// truth for cipher-suite parsing/lookup, so these cases lock its behavior in.
func TestResolveCipherSuites(t *testing.T) {
	// Known safe group resolves.
	suites, err := resolveCipherSuites("AES", false)
	assert.NoError(t, err, "AES group should resolve without unsafe flag")
	assert.NotEmpty(t, suites, "AES group should yield non-empty suite list")

	// Whitespace around names is trimmed.
	suites, err = resolveCipherSuites(" AES , CHACHA ", false)
	assert.NoError(t, err, "names with surrounding whitespace should be trimmed")
	assert.NotEmpty(t, suites)

	// Unknown group is rejected.
	_, err = resolveCipherSuites("XYZ", false)
	assert.Error(t, err, "unknown group should be rejected")

	// Empty spec yields the empty-name lookup which is rejected.
	_, err = resolveCipherSuites("", false)
	assert.Error(t, err, "empty spec should be rejected")

	// Unsafe group requires the explicit allowUnsafe flag.
	_, err = resolveCipherSuites("UNSAFE-AZURE", false)
	assert.Error(t, err, "unsafe group should be rejected when allowUnsafe=false")

	suites, err = resolveCipherSuites("UNSAFE-AZURE", true)
	assert.NoError(t, err, "unsafe group should resolve when allowUnsafe=true")
	assert.Equal(t, []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256}, suites)

	// Mixing safe and unsafe names: still requires the flag.
	_, err = resolveCipherSuites("AES,UNSAFE-AZURE", false)
	assert.Error(t, err, "mixed safe+unsafe should be rejected without flag")

	suites, err = resolveCipherSuites("AES,UNSAFE-AZURE", true)
	assert.NoError(t, err, "mixed safe+unsafe should resolve with flag")
	assert.Contains(t, suites, tls.TLS_AES_128_GCM_SHA256)
	assert.Contains(t, suites, tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256)
}

// TestValidateCipherSuitesMatchesBuildConfig pins the invariant that
// validateCipherSuites and buildConfig accept/reject the exact same inputs.
// Both call resolveCipherSuites under the hood; if either ever diverges this
// test will catch it.
func TestValidateCipherSuitesMatchesBuildConfig(t *testing.T) {
	origSpec := *enabledCipherSuites
	origUnsafe := *allowUnsafeCipherSuites
	defer func() {
		*enabledCipherSuites = origSpec
		*allowUnsafeCipherSuites = origUnsafe
	}()

	cases := []struct {
		spec        string
		allowUnsafe bool
	}{
		{"AES", false},
		{"AES,CHACHA", false},
		{"XYZ", false},
		{"", false},
		{"UNSAFE-AZURE", false},
		{"UNSAFE-AZURE", true},
		{"AES,UNSAFE-AZURE", false},
		{"AES,UNSAFE-AZURE", true},
		{" AES , CHACHA ", false},
	}
	for _, tc := range cases {
		*enabledCipherSuites = tc.spec
		*allowUnsafeCipherSuites = tc.allowUnsafe

		validateErr := validateCipherSuites()
		_, buildErr := buildConfig(testTLSOptions(tc.spec, "", tc.allowUnsafe, ""))

		assert.Equal(t,
			validateErr == nil, buildErr == nil,
			"validateCipherSuites and buildConfig must agree for spec=%q allowUnsafe=%v (validateErr=%v buildErr=%v)",
			tc.spec, tc.allowUnsafe, validateErr, buildErr)
	}
}

func TestValidateALPNMatchesBuildConfig(t *testing.T) {
	origALPN := *alpn
	defer func() {
		*alpn = origALPN
	}()

	cases := []string{
		"",
		"h2",
		"h2,http/1.1",
		" h2 , http/1.1 ",
		"h2,,http/1.1",
		"h2,",
		",h2",
		" ",
		strings.Repeat("x", maxALPNProtocolLength),
		strings.Repeat("x", maxALPNProtocolLength+1),
		"acme-tls/1",
		"h2,acme-tls/1",
	}
	for _, spec := range cases {
		*alpn = spec

		validateErr := validateALPN()
		_, buildErr := buildConfig(testTLSOptions("AES,CHACHA", "", false, spec))

		assert.Equal(t,
			validateErr == nil, buildErr == nil,
			"validateALPN and buildConfig must agree for spec=%q (validateErr=%v buildErr=%v)",
			spec, validateErr, buildErr)
	}
}

func TestReload(t *testing.T) {
	tmpKeystore, err := os.CreateTemp("", "ghostunnel-test")
	panicOnError(err)

	tmpCaBundle, err := os.CreateTemp("", "ghostunnel-test")
	panicOnError(err)

	tmpCaBundle.WriteString(testCertificate)
	tmpCaBundle.WriteString("\n")
	tmpCaBundle.Sync()
	tmpKeystore.Write(testKeystore)
	tmpKeystore.Sync()

	defer os.Remove(tmpCaBundle.Name())
	defer os.Remove(tmpKeystore.Name())

	logger := log.New(os.Stdout, "", log.LstdFlags|log.Lmicroseconds)
	c, err := buildCertificate([]string{tmpKeystore.Name()}, nil, nil, []string{testKeystorePassword}, tmpCaBundle.Name(), logger)
	assert.NoError(t, err, "should be able to build certificate")

	c.Reload()
}

func TestBuildCertificateHasPKCS11WithKeystorePath(t *testing.T) {
	// Save and restore global state
	origPkcs11Module := pkcs11Module
	origKeychainIdentity := keychainIdentity
	defer func() {
		pkcs11Module = origPkcs11Module
		keychainIdentity = origKeychainIdentity
	}()

	// Set up PKCS#11 module to a non-existent path
	nonExistentModule := "/nonexistent/pkcs11-module.so"
	pkcs11Module = &nonExistentModule
	keychainIdentity = nil

	logger := log.New(os.Stdout, "", log.LstdFlags|log.Lmicroseconds)

	tmpCaBundle, err := os.CreateTemp("", "ghostunnel-test")
	panicOnError(err)
	tmpCaBundle.WriteString(testCertificate)
	tmpCaBundle.Sync()
	defer os.Remove(tmpCaBundle.Name())

	// Test PKCS#11 branch with keystorePath set (line 60-61)
	_, err = buildCertificate([]string{"keystore.p12"}, nil, nil, nil, tmpCaBundle.Name(), logger)
	assert.Error(t, err, "should fail with non-existent PKCS11 module via keystorePath")
}

// TestBuildCertificateHasPKCS11WithoutChain: a PKCS#11 module but neither
// --keystore nor --cert (e.g. a client with --disable-authentication) must be
// a clean error, not an index out of range.
func TestBuildCertificateHasPKCS11WithoutChain(t *testing.T) {
	origPkcs11Module := pkcs11Module
	origKeychainIdentity := keychainIdentity
	defer func() {
		pkcs11Module = origPkcs11Module
		keychainIdentity = origKeychainIdentity
	}()
	nonExistentModule := "/nonexistent/pkcs11-module.so"
	pkcs11Module = &nonExistentModule
	keychainIdentity = nil

	logger := log.New(io.Discard, "", 0)
	cert, err := buildCertificate(nil, nil, nil, nil, "", logger)
	assert.Nil(t, cert)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "PKCS#11 requires")
}

func TestBuildCertificateHasPKCS11WithCertPath(t *testing.T) {
	// Save and restore global state
	origPkcs11Module := pkcs11Module
	origKeychainIdentity := keychainIdentity
	defer func() {
		pkcs11Module = origPkcs11Module
		keychainIdentity = origKeychainIdentity
	}()

	// Set up PKCS#11 module to a non-existent path
	nonExistentModule := "/nonexistent/pkcs11-module.so"
	pkcs11Module = &nonExistentModule
	keychainIdentity = nil

	logger := log.New(os.Stdout, "", log.LstdFlags|log.Lmicroseconds)

	tmpCaBundle, err := os.CreateTemp("", "ghostunnel-test")
	panicOnError(err)
	tmpCaBundle.WriteString(testCertificate)
	tmpCaBundle.Sync()
	defer os.Remove(tmpCaBundle.Name())

	tmpCert, err := os.CreateTemp("", "ghostunnel-test")
	panicOnError(err)
	tmpCert.WriteString(testKeystoreCertOnly)
	tmpCert.Sync()
	defer os.Remove(tmpCert.Name())

	// Test PKCS#11 branch with certPath set (line 63)
	_, err = buildCertificate(nil, []string{tmpCert.Name()}, nil, nil, tmpCaBundle.Name(), logger)
	assert.Error(t, err, "should fail with non-existent PKCS11 module via certPath")
}

func TestBuildCertificateHasKeychainIdentityError(t *testing.T) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "windows" {
		t.Skip("keychain identity only supported on darwin/windows")
	}

	// Save and restore global state
	origPkcs11Module := pkcs11Module
	origKeychainIdentity := keychainIdentity
	origKeychainIssuer := keychainIssuer
	origKeychainRequireToken := keychainRequireToken
	defer func() {
		pkcs11Module = origPkcs11Module
		keychainIdentity = origKeychainIdentity
		keychainIssuer = origKeychainIssuer
		keychainRequireToken = origKeychainRequireToken
	}()

	// Ensure PKCS11 is disabled, enable keychain
	emptyStr := ""
	pkcs11Module = &emptyStr
	nonExistentIdentity := "nonexistent-identity-12345"
	keychainIdentity = &nonExistentIdentity
	nonExistentIssuer := "nonexistent-issuer-67890"
	keychainIssuer = &nonExistentIssuer
	falseVal := false
	keychainRequireToken = &falseVal

	logger := log.New(os.Stdout, "", log.LstdFlags|log.Lmicroseconds)

	tmpCaBundle, err := os.CreateTemp("", "ghostunnel-test")
	panicOnError(err)
	tmpCaBundle.WriteString(testCertificate)
	tmpCaBundle.Sync()
	defer os.Remove(tmpCaBundle.Name())

	// Test keychain branch (line 66-68)
	_, err = buildCertificate(nil, nil, nil, nil, tmpCaBundle.Name(), logger)
	assert.Error(t, err, "should fail with non-existent keychain identity")
}

func TestBuildConfigSystemRoots(t *testing.T) {
	if runtime.GOOS == "windows" {
		// System roots are not supported on Windows
		t.SkipNow()
		return
	}

	tmpKeystore, err := os.CreateTemp("", "ghostunnel-test")
	panicOnError(err)

	tmpKeystore.Write(testKeystore)
	tmpKeystore.Sync()

	defer os.Remove(tmpKeystore.Name())

	logger := log.New(os.Stdout, "", log.LstdFlags|log.Lmicroseconds)
	c, err := buildCertificate([]string{tmpKeystore.Name()}, nil, nil, []string{testKeystorePassword}, "", logger)
	assert.NoError(t, err, "should be able to build certificate")

	c.Reload()
}

// testTLSOptions builds tlsOptions from the positional values the older
// buildConfig signature took, keeping the existing test cases compact.
func testTLSOptions(cipherSuites, maxVersion string, allowUnsafe bool, alpn string) tlsOptions {
	return tlsOptions{
		cipherSuites:            cipherSuites,
		maxVersion:              maxVersion,
		allowUnsafeCipherSuites: allowUnsafe,
		alpn:                    alpn,
	}
}

func TestResolveTLSVersions(t *testing.T) {
	tests := []struct {
		name      string
		minV      string
		maxV      string
		requirePQ bool
		wantMin   uint16
		wantMax   uint16
		wantErr   string
	}{
		{name: "defaults", wantMin: tls.VersionTLS12},
		{name: "min 1.3", minV: "TLS1.3", wantMin: tls.VersionTLS13},
		{name: "min 1.2 max 1.2", minV: "TLS1.2", maxV: "TLS1.2", wantMin: tls.VersionTLS12, wantMax: tls.VersionTLS12},
		{name: "lowercase", minV: "tls1.3", wantMin: tls.VersionTLS13},
		{name: "require pq raises min", requirePQ: true, wantMin: tls.VersionTLS13},
		{name: "require pq with explicit min 1.2", minV: "TLS1.2", requirePQ: true, wantMin: tls.VersionTLS13},
		{name: "require pq with max 1.3", maxV: "TLS1.3", requirePQ: true, wantMin: tls.VersionTLS13, wantMax: tls.VersionTLS13},
		{name: "max below min", minV: "TLS1.3", maxV: "TLS1.2", wantErr: "lower than --min-tls-version"},
		{name: "require pq with max 1.2", maxV: "TLS1.2", requirePQ: true, wantErr: "incompatible with post-quantum-only key exchange"},
		{name: "require pq with explicit min 1.2 and max 1.2", minV: "TLS1.2", maxV: "TLS1.2", requirePQ: true, wantErr: "incompatible with post-quantum-only key exchange"},
		{name: "bad min", minV: "TLS1.1", wantErr: "invalid min TLS version"},
		{name: "bad max", maxV: "SSL3.0", wantErr: "invalid max TLS version"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			minVer, maxVer, err := resolveTLSVersions(tc.minV, tc.maxV, tc.requirePQ)
			if tc.wantErr != "" {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tc.wantErr)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.wantMin, minVer)
			assert.Equal(t, tc.wantMax, maxVer)
		})
	}
}

func TestBuildConfigMinVersionAndPQKeyExchange(t *testing.T) {
	conf, err := buildConfig(tlsOptions{cipherSuites: "AES", minVersion: "TLS1.3"})
	require.NoError(t, err)
	assert.Equal(t, uint16(tls.VersionTLS13), conf.MinVersion)
	assert.Nil(t, conf.CurvePreferences, "key exchange must be left to the Go defaults unless PQ is required")

	conf, err = buildConfig(tlsOptions{cipherSuites: "AES", requirePQKeyExchange: true})
	require.NoError(t, err)
	assert.Equal(t, uint16(tls.VersionTLS13), conf.MinVersion, "--require-pq-kex must imply TLS 1.3")
	assert.ElementsMatch(t, postQuantumKeyExchanges, conf.CurvePreferences)
	for _, c := range conf.CurvePreferences {
		assert.Contains(t, c.String(), "MLKEM", "every allowed key exchange must contain ML-KEM")
	}

	_, err = buildConfig(tlsOptions{cipherSuites: "AES", requirePQKeyExchange: true, maxVersion: "TLS1.2"})
	assert.Error(t, err, "TLS 1.2 maximum contradicts a PQ key exchange requirement")
}

func TestResolveKeyExchanges(t *testing.T) {
	cases := []struct {
		name       string
		spec       string
		requirePQ  bool
		want       []tls.CurveID
		wantPQOnly bool
		wantErr    string
	}{
		{name: "defaults", want: nil},
		{name: "require pq", requirePQ: true, want: postQuantumKeyExchanges, wantPQOnly: true},
		{name: "CNSA 2.0", spec: "SecP384r1MLKEM1024,MLKEM1024", want: []tls.CurveID{tls.SecP384r1MLKEM1024, tls.MLKEM1024}, wantPQOnly: true},
		{name: "CNSA 2.0 with require pq", spec: "SecP384r1MLKEM1024, MLKEM1024", requirePQ: true, want: []tls.CurveID{tls.SecP384r1MLKEM1024, tls.MLKEM1024}, wantPQOnly: true},
		{name: "case insensitive", spec: "x25519mlkem768", want: []tls.CurveID{tls.X25519MLKEM768}, wantPQOnly: true},
		{name: "mixed", spec: "X25519MLKEM768,X25519,CurveP256,CurveP384,CurveP521", want: []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521}},
		{name: "classical with require pq", spec: "X25519MLKEM768,X25519", requirePQ: true, wantErr: "X25519, which is not post-quantum"},
		{name: "unknown", spec: "X448", wantErr: `unknown key exchange "X448"`},
		{name: "empty entry", spec: "X25519,,CurveP256", wantErr: "empty names"},
		{name: "duplicate", spec: "X25519,x25519", wantErr: "listed twice"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, pqOnly, err := resolveKeyExchanges(tc.spec, tc.requirePQ)
			if tc.wantErr != "" {
				assert.ErrorContains(t, err, tc.wantErr)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
			assert.Equal(t, tc.wantPQOnly, pqOnly)
		})
	}
}

func TestBuildConfigKeyExchanges(t *testing.T) {
	conf, err := buildConfig(tlsOptions{cipherSuites: "AES", keyExchanges: "X25519MLKEM768,X25519"})
	require.NoError(t, err)
	assert.Equal(t, []tls.CurveID{tls.X25519MLKEM768, tls.X25519}, conf.CurvePreferences)
	assert.Equal(t, uint16(tls.VersionTLS12), conf.MinVersion, "a list with classical groups leaves TLS 1.2 enabled")

	conf, err = buildConfig(tlsOptions{cipherSuites: "AES", keyExchanges: "MLKEM1024"})
	require.NoError(t, err)
	assert.Equal(t, []tls.CurveID{tls.MLKEM1024}, conf.CurvePreferences)
	assert.Equal(t, uint16(tls.VersionTLS13), conf.MinVersion, "a post-quantum-only list implies TLS 1.3")

	_, err = buildConfig(tlsOptions{cipherSuites: "AES", keyExchanges: "X25519", requirePQKeyExchange: true})
	assert.Error(t, err)
}

// TestKeyExchangesHandshake proves a restricted list holds on the wire: a
// server limited to the CNSA 2.0 groups negotiates pure ML-KEM-1024 with a
// client that offers it (it is not in the Go defaults) and refuses a client
// with the default groups, none of which is in the list.
func TestKeyExchangesHandshake(t *testing.T) {
	serverConf, err := buildServerConfig(tlsOptions{cipherSuites: "AES", keyExchanges: "MLKEM1024"})
	require.NoError(t, err)
	serverConf.ClientAuth = tls.NoClientCert
	cert, err := tls.X509KeyPair([]byte(testKeystoreCertOnly), []byte(testKeystoreKeyPath))
	require.NoError(t, err)
	serverConf.Certificates = []tls.Certificate{cert}

	ln, err := tls.Listen("tcp", "127.0.0.1:0", serverConf)
	require.NoError(t, err)
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				if tlsConn, ok := c.(*tls.Conn); ok {
					_ = tlsConn.Handshake()
				}
				c.Close()
			}()
		}
	}()

	dial := func(curves []tls.CurveID) (tls.ConnectionState, error) {
		conn, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{
			InsecureSkipVerify: true, //nolint:gosec // G402: self-signed test certificate.
			CurvePreferences:   curves,
			MinVersion:         tls.VersionTLS12,
		})
		if err != nil {
			return tls.ConnectionState{}, err
		}
		defer conn.Close()
		return conn.ConnectionState(), nil
	}

	state, err := dial([]tls.CurveID{tls.SecP384r1MLKEM1024, tls.MLKEM1024})
	require.NoError(t, err)
	assert.Equal(t, tls.MLKEM1024, state.CurveID)

	_, err = dial(nil)
	require.Error(t, err, "the Go defaults do not include pure ML-KEM-1024")
}

// TestRequirePQKeyExchangeHandshake runs real handshakes to prove the
// restriction holds on the wire: a peer that offers an ML-KEM group gets a
// hybrid key exchange, and a peer restricted to classical groups is refused
// rather than silently downgraded.
func TestRequirePQKeyExchangeHandshake(t *testing.T) {
	serverConf, err := buildServerConfig(tlsOptions{cipherSuites: "AES", requirePQKeyExchange: true})
	require.NoError(t, err)
	serverConf.ClientAuth = tls.NoClientCert
	cert, err := tls.X509KeyPair([]byte(testKeystoreCertOnly), []byte(testKeystoreKeyPath))
	require.NoError(t, err)
	serverConf.Certificates = []tls.Certificate{cert}

	ln, err := tls.Listen("tcp", "127.0.0.1:0", serverConf)
	require.NoError(t, err)
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				tlsConn, ok := c.(*tls.Conn)
				if ok {
					_ = tlsConn.Handshake()
				}
				c.Close()
			}()
		}
	}()

	dial := func(curves []tls.CurveID) (tls.ConnectionState, error) {
		conn, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{
			InsecureSkipVerify: true, //nolint:gosec // G402: self-signed test certificate.
			CurvePreferences:   curves,
			MinVersion:         tls.VersionTLS12,
		})
		if err != nil {
			return tls.ConnectionState{}, err
		}
		defer conn.Close()
		return conn.ConnectionState(), nil
	}

	state, err := dial(nil)
	require.NoError(t, err, "a client with default (PQ-capable) groups must connect")
	assert.Equal(t, tls.X25519MLKEM768, state.CurveID)
	assert.Equal(t, uint16(tls.VersionTLS13), state.Version)

	_, err = dial([]tls.CurveID{tls.X25519, tls.CurveP256})
	require.Error(t, err, "a client offering only classical groups must be refused")
}

// TestTLSOptionsWithoutALPN checks the option set derived for the TLS peers
// that are not the tunnel target (status port, HTTPS proxy): only ALPN is
// dropped; the protocol requirements apply to them like to the tunnel.
func TestTLSOptionsWithoutALPN(t *testing.T) {
	tunnel := tlsOptions{cipherSuites: "AES", requirePQKeyExchange: true, alpn: "h2"}

	derived := tunnel.withoutALPN()
	assert.Empty(t, derived.alpn)
	assert.True(t, derived.requirePQKeyExchange, "the PQ key exchange requirement is kept")
	assert.Equal(t, tunnel.minVersion, derived.minVersion)

	conf, err := buildServerConfig(derived)
	require.NoError(t, err)
	assert.Nil(t, conf.NextProtos)
	assert.Equal(t, postQuantumKeyExchanges, conf.CurvePreferences)
	assert.Equal(t, uint16(tls.VersionTLS13), conf.MinVersion, "the implied TLS 1.3 floor is kept too")
}

// TestPostQuantumKeyExchangesMatchAuth keeps the --require-pq-kex group list
// and the auth package's notion of a post-quantum key exchange (used for the
// OPA connection input) in step.
func TestPostQuantumKeyExchangesMatchAuth(t *testing.T) {
	for _, c := range postQuantumKeyExchanges {
		assert.True(t, auth.IsPostQuantumKeyExchange(c), c.String())
	}
	for _, c := range []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521} {
		assert.False(t, auth.IsPostQuantumKeyExchange(c), c.String())
	}
}
