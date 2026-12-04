package spiffetest

import (
	"crypto"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"testing"
	"time"

	"github.com/spiffe/go-spiffe/v2/bundle/x509bundle"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/go-spiffe/v2/svid/x509svid"
	"github.com/stretchr/testify/require"
)

var (
	localhostIPs = []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback}
)

type CA struct {
	tb     testing.TB
	td     spiffeid.TrustDomain
	parent *CA
	cert   *x509.Certificate
	key    crypto.Signer
	// newKey generates the keys of this CA's certificates.
	newKey func(testing.TB) crypto.Signer
}

func ecdsaKey(tb testing.TB) crypto.Signer {
	tb.Helper()
	return NewEC256Key(tb)
}

func mldsaKey(tb testing.TB) crypto.Signer {
	tb.Helper()
	return NewMLDSA65Key(tb)
}

type CertificateOption interface {
	apply(*x509.Certificate)
}

type certificateOption func(*x509.Certificate)

func (co certificateOption) apply(c *x509.Certificate) {
	co(c)
}

func NewCA(tb testing.TB, td spiffeid.TrustDomain) *CA {
	tb.Helper()
	return newCA(tb, td, ecdsaKey)
}

// NewMLDSACA is NewCA with ML-DSA-65 keys for the CA and every SVID it issues.
func NewMLDSACA(tb testing.TB, td spiffeid.TrustDomain) *CA {
	tb.Helper()
	return newCA(tb, td, mldsaKey)
}

func newCA(tb testing.TB, td spiffeid.TrustDomain, newKey func(testing.TB) crypto.Signer) *CA {
	tb.Helper()
	cert, key := createCACertificate(tb, nil, nil, newKey(tb))
	return &CA{
		tb:     tb,
		td:     td,
		cert:   cert,
		key:    key,
		newKey: newKey,
	}
}

func (ca *CA) CreateX509SVID(id spiffeid.ID, options ...CertificateOption) *x509svid.SVID {
	cert, key := createX509SVID(ca.tb, ca.cert, ca.key, ca.newKey(ca.tb), id, options...)
	return &x509svid.SVID{
		ID:           id,
		Certificates: append([]*x509.Certificate{cert}, ca.chain(false)...),
		PrivateKey:   key,
	}
}

func (ca *CA) X509Authorities() []*x509.Certificate {
	root := ca
	for root.parent != nil {
		root = root.parent
	}
	return []*x509.Certificate{root.cert}
}

func (ca *CA) X509Bundle() *x509bundle.Bundle {
	return x509bundle.FromX509Authorities(ca.td, ca.X509Authorities())
}

func CreateCACertificate(tb testing.TB, parent *x509.Certificate, parentKey crypto.Signer, options ...CertificateOption) (*x509.Certificate, crypto.Signer) {
	tb.Helper()
	return createCACertificate(tb, parent, parentKey, NewEC256Key(tb), options...)
}

func createCACertificate(tb testing.TB, parent *x509.Certificate, parentKey, key crypto.Signer, options ...CertificateOption) (*x509.Certificate, crypto.Signer) {
	tb.Helper()
	now := time.Now()
	serial := NewSerial(tb)
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName: fmt.Sprintf("CA %x", serial),
		},
		BasicConstraintsValid: true,
		IsCA:                  true,
		NotBefore:             now,
		NotAfter:              now.Add(time.Hour),
	}

	applyOptions(tmpl, options...)

	if parent == nil {
		parent = tmpl
		parentKey = key
	}
	return CreateCertificate(tb, tmpl, parent, key.Public(), parentKey), key
}

func CreateX509Certificate(tb testing.TB, parent *x509.Certificate, parentKey crypto.Signer, options ...CertificateOption) (*x509.Certificate, crypto.Signer) {
	tb.Helper()
	return createX509Certificate(tb, parent, parentKey, NewEC256Key(tb), options...)
}

func createX509Certificate(tb testing.TB, parent *x509.Certificate, parentKey, key crypto.Signer, options ...CertificateOption) (*x509.Certificate, crypto.Signer) {
	tb.Helper()
	now := time.Now()
	serial := NewSerial(tb)
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName: fmt.Sprintf("X509-Certificate %x", serial),
		},
		NotBefore: now,
		NotAfter:  now.Add(time.Hour),
		KeyUsage:  x509.KeyUsageDigitalSignature,
	}

	applyOptions(tmpl, options...)

	return CreateCertificate(tb, tmpl, parent, key.Public(), parentKey), key
}

func CreateX509SVID(tb testing.TB, parent *x509.Certificate, parentKey crypto.Signer, id spiffeid.ID, options ...CertificateOption) (*x509.Certificate, crypto.Signer) {
	tb.Helper()
	return createX509SVID(tb, parent, parentKey, NewEC256Key(tb), id, options...)
}

func createX509SVID(tb testing.TB, parent *x509.Certificate, parentKey, key crypto.Signer, id spiffeid.ID, options ...CertificateOption) (*x509.Certificate, crypto.Signer) {
	tb.Helper()
	serial := NewSerial(tb)
	options = append(options,
		WithSerial(serial),
		WithKeyUsage(x509.KeyUsageDigitalSignature),
		WithSubject(pkix.Name{
			CommonName: fmt.Sprintf("X509-SVID %x", serial),
		}),
		WithURIs(id.URL()))

	return createX509Certificate(tb, parent, parentKey, key, options...)
}

func CreateCertificate(tb testing.TB, tmpl, parent *x509.Certificate, pub, priv any) *x509.Certificate {
	tb.Helper()
	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, priv)
	require.NoError(tb, err)
	cert, err := x509.ParseCertificate(certDER)
	require.NoError(tb, err)
	return cert
}

func CreateWebCredentials(tb testing.TB) (*x509.CertPool, *tls.Certificate) {
	tb.Helper()
	rootCert, rootKey := CreateCACertificate(tb, nil, nil)

	childCert, childKey := CreateX509Certificate(tb, rootCert, rootKey,
		WithIPAddresses(localhostIPs...))

	return NewCertPool([]*x509.Certificate{rootCert}),
		&tls.Certificate{
			Certificate: [][]byte{childCert.Raw},
			PrivateKey:  childKey,
		}
}

func NewSerial(tb testing.TB) *big.Int {
	tb.Helper()
	b := make([]byte, 8)
	_, err := rand.Read(b)
	require.NoError(tb, err)
	return new(big.Int).SetBytes(b)
}

func WithSerial(serial *big.Int) CertificateOption {
	return certificateOption(func(c *x509.Certificate) {
		c.SerialNumber = serial
	})
}

func WithKeyUsage(keyUsage x509.KeyUsage) CertificateOption {
	return certificateOption(func(c *x509.Certificate) {
		c.KeyUsage = keyUsage
	})
}

func WithIPAddresses(ips ...net.IP) CertificateOption {
	return certificateOption(func(c *x509.Certificate) {
		c.IPAddresses = ips
	})
}

func WithURIs(uris ...*url.URL) CertificateOption {
	return certificateOption(func(c *x509.Certificate) {
		c.URIs = uris
	})
}

func WithSubject(subject pkix.Name) CertificateOption {
	return certificateOption(func(c *x509.Certificate) {
		c.Subject = subject
	})
}

func applyOptions(c *x509.Certificate, options ...CertificateOption) {
	for _, opt := range options {
		opt.apply(c)
	}
}

func (ca *CA) chain(includeRoot bool) []*x509.Certificate {
	chain := []*x509.Certificate{}
	next := ca
	for next != nil {
		if includeRoot || next.parent != nil {
			chain = append(chain, next.cert)
		}
		next = next.parent
	}
	return chain
}
