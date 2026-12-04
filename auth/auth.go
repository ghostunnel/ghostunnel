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

package auth

import (
	"context"
	"crypto"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/url"
	"slices"
	"strings"
	"time"

	// pin.hash.New() panics unless the hash implementation is linked into the
	// binary. These blank imports register the SHA-2 hashes referenced by
	// supportedSPKIPinHashes (crypto/sha512 registers SHA-384 as well as SHA-512),
	// so pinning does not depend on some other package importing them first.
	_ "crypto/sha256"
	_ "crypto/sha512"

	"github.com/ghostunnel/ghostunnel/policy"
	"github.com/ghostunnel/ghostunnel/wildcard"
	"github.com/open-policy-agent/opa/v1/rego"
)

// errPrincipalNotAllowed is returned when the peer certificate does not match any
// allowed principal, or when no verified chains were presented. It is repeated
// in several code paths, so we keep it as a package-level sentinel.
var errPrincipalNotAllowed = errors.New("unauthorized: invalid principal, or principal not allowed")

// ACL represents an access control list for mutually-authenticated TLS connections.
// These options are disjunctive, if at least one attribute matches access will be granted.
type ACL struct {
	// AllowAll will allow all authenticated principals. If this option is set,
	// all other options are ignored as all principals with valid certificates
	// will be allowed no matter the subject.
	AllowAll bool

	// AllowedCNs lists common names that should be allowed access. If a principal
	// has a valid certificate with at least one of these CNs, we grant access.
	AllowedCNs []string

	// AllowedOUs lists organizational units that should be allowed access. If a
	// principal has a valid certificate with at least one of these OUs, we grant
	// access.
	AllowedOUs []string

	// AllowedDNSs lists DNS SANs that should be allowed access. If a principal
	// has a valid certificate with at least one of these DNS SANs, we grant
	// access.
	AllowedDNSs []string

	// AllowedIPs lists IP SANs that should be allowed access. If a principal
	// has a valid certificate with at least one of these IP SANs, we grant
	// access.
	AllowedIPs []net.IP

	// AllowedURIs lists URI SANs that should be allowed access. If a principal
	// has a valid certificate with at least one of these URI SANs, we grant
	// access.
	AllowedURIs []wildcard.Matcher

	// AllowOPAQuery defines a rego precompiled query, ready to be verified
	// against the client certificate. It may be combined with the other allow
	// options; access is granted if any of them matches (logical OR).
	AllowOPAQuery policy.Policy

	// OPAQueryTimeout sets the timeout for AllowOPAQuery. It has no effect
	// if AllowOPAQuery is nil.
	OPAQueryTimeout time.Duration

	// AllowedPins holds SPKI pins (see SPKIPin and ParseSPKIPins) of the expected peer's
	// SubjectPublicKeyInfo. When non-empty, verification uses out-of-band key
	// pinning (in the style of RFC 7858 section 4.2): the peer is authenticated
	// solely by requiring the leaf certificate's SPKI hash to match one of these
	// pins, and the certificate chain, validity period, and hostname are not
	// verified. Multiple pins may be supplied so that a current and a backup
	// key can both be accepted during key rotation. This is mutually exclusive
	// with all other ACL fields.
	AllowedPins []SPKIPin

	// RequirePostQuantum requires the peer to authenticate with post-quantum
	// cryptography. At least one verified chain must consist entirely of
	// certificates carrying ML-DSA public keys, with every certificate below
	// the trust anchor signed with ML-DSA; a peer whose only verified chains
	// involve an RSA, ECDSA or Ed25519 key anywhere is rejected, even if the
	// chain is otherwise valid and the subject matches an allow rule. With
	// AllowedPins (no chain validation) the requirement applies to the
	// pinned leaf's public key. It composes with the other fields: the peer
	// must satisfy this requirement and one of the allow rules.
	RequirePostQuantum bool

	// deferOPA is set by ConfigureServer/ConfigureClient: the OPA policy is
	// then evaluated by VerifyConnection{Server,Client}, which have the
	// connection state, instead of by VerifyPeerCertificate{Server,Client}.
	deferOPA bool
}

// isPostQuantumSignature reports whether alg is a post-quantum signature
// algorithm. crypto/x509 supports ML-DSA (FIPS 204) in three parameter sets.
func isPostQuantumSignature(alg x509.SignatureAlgorithm) bool {
	switch alg {
	case x509.MLDSA44, x509.MLDSA65, x509.MLDSA87:
		return true
	default:
		return false
	}
}

// verifyPostQuantumChain checks that chain (leaf first, trust anchor last)
// authenticates the leaf with post-quantum cryptography only: every public key
// in it is ML-DSA and every certificate below the anchor is signed with ML-DSA.
// The anchor's own signature is not checked, as it is not part of what
// authenticated the peer. The anchor's key is checked, because a classical
// anchor key is exactly what an attacker with a quantum computer would forge
// a chain from.
func verifyPostQuantumChain(chain []*x509.Certificate) error {
	for i, cert := range chain {
		if cert.PublicKeyAlgorithm != x509.MLDSA {
			return fmt.Errorf("unauthorized: certificate %q has a %s public key, but a post-quantum (ML-DSA) key is required", cert.Subject, cert.PublicKeyAlgorithm)
		}
		if i < len(chain)-1 && !isPostQuantumSignature(cert.SignatureAlgorithm) {
			return fmt.Errorf("unauthorized: certificate %q is signed with %s, but a post-quantum (ML-DSA) signature is required", cert.Subject, cert.SignatureAlgorithm)
		}
	}
	return nil
}

// verifyPostQuantum enforces RequirePostQuantum against the chains that
// authenticated the peer: the verified chains crypto/tls built, or, in pin
// mode (where no chain is validated and the pinned leaf's own key is the whole
// identity), the bare leaf. It is a no-op unless RequirePostQuantum is set.
// It accepts if any one chain is fully post-quantum: such a chain binds the
// leaf to a post-quantum trust anchor through post-quantum signatures alone,
// which an attacker who can break only classical algorithms cannot produce.
// The error from the first chain is returned when none qualifies, as there is
// usually exactly one chain.
func (a ACL) verifyPostQuantum(chains [][]*x509.Certificate) error {
	if !a.RequirePostQuantum {
		return nil
	}
	var firstErr error
	for _, chain := range chains {
		err := verifyPostQuantumChain(chain)
		if err == nil {
			return nil
		}
		if firstErr == nil {
			firstErr = err
		}
	}
	if firstErr == nil {
		return errPrincipalNotAllowed
	}
	return firstErr
}

// supportedSPKIPinHashes maps the algorithm name accepted in the "<algo>:<digest>"
// pin syntax to its crypto.Hash.
var supportedSPKIPinHashes = map[string]crypto.Hash{
	"sha256": crypto.SHA256,
	"sha384": crypto.SHA384,
	"sha512": crypto.SHA512,
}

// SPKIPin is a single SPKI pin: a hash algorithm and the expected digest of the
// peer's DER-encoded SubjectPublicKeyInfo. The digest is compared in constant
// time (see verifySPKIPin).
type SPKIPin struct {
	hash   crypto.Hash
	digest []byte
}

// ParseSPKIPins parses SPKI pins of the form "<algo>:<base64-digest>" (e.g.
// "sha256:..."). The algorithm prefix is required and must be one of the
// supported SHA-2 hashes. The digest must be base64-decodable and exactly
// hash.Size() bytes. Returns nil if pins is empty. Any invalid entry rejects
// the whole set, so malformed pins surface at startup rather than at
// listen/dial time.
func ParseSPKIPins(pins []string) ([]SPKIPin, error) {
	if len(pins) == 0 {
		return nil, nil
	}
	parsed := make([]SPKIPin, 0, len(pins))
	for _, p := range pins {
		pin, err := parseSPKIPin(p)
		if err != nil {
			return nil, err
		}
		parsed = append(parsed, pin)
	}
	return parsed, nil
}

func parseSPKIPin(s string) (SPKIPin, error) {
	algo, digest, ok := strings.Cut(s, ":")
	if !ok {
		return SPKIPin{}, fmt.Errorf("invalid pin %q: expected format <algo>:<base64-digest>", s)
	}
	// Accept the algorithm prefix case-insensitively (e.g. "SHA256" as well as
	// "sha256"); supportedSPKIPinHashes is keyed on the lowercase form.
	algo = strings.ToLower(algo)
	hash, ok := supportedSPKIPinHashes[algo]
	if !ok {
		return SPKIPin{}, fmt.Errorf("invalid pin %q: unsupported hash algorithm %q (supported: sha256, sha384, sha512)", s, algo)
	}
	// Any hash added to supportedSPKIPinHashes must also be linked in (see the
	// blank crypto/sha* imports above), otherwise hash.New() would panic
	// mid-handshake in verifySPKIPin. Reject here so a missing import fails
	// cleanly at flag-parse time instead.
	if !hash.Available() {
		return SPKIPin{}, fmt.Errorf("invalid pin %q: hash algorithm %q is not available in this build", s, algo)
	}
	raw, err := base64.StdEncoding.DecodeString(digest)
	if err != nil {
		return SPKIPin{}, fmt.Errorf("invalid pin %q: unable to decode base64: %w", s, err)
	}
	if len(raw) != hash.Size() {
		return SPKIPin{}, fmt.Errorf("invalid pin %q: expected %d bytes for %s, got %d", s, hash.Size(), algo, len(raw))
	}
	return SPKIPin{hash: hash, digest: raw}, nil
}

// PinningEnabled reports whether this ACL authenticates peers via SPKI pinning
// (see AllowedPins). It is the single source of truth for pin mode: when it returns
// true, the transport MUST disable normal certificate verification
// (InsecureSkipVerify on clients, RequireAnyClientCert on servers) so that
// verifySPKIPin becomes the sole authentication check, and VerifyPeerCertificate{Server,Client}
// enforce the pin. Keeping both decisions derived from this one predicate
// prevents the transport and the verifier from drifting out of sync.
func (a ACL) PinningEnabled() bool {
	return len(a.AllowedPins) > 0
}

// verifyPinned is the whole peer verification in pin mode (see PinningEnabled),
// where chain-based verification is bypassed: the presented leaf must match a
// pin and, with RequirePostQuantum, carry a post-quantum key.
func (a ACL) verifyPinned(rawCerts [][]byte) error {
	if len(rawCerts) == 0 {
		return errors.New("unauthorized: no certificate presented")
	}
	leaf, err := x509.ParseCertificate(rawCerts[0])
	if err != nil {
		return fmt.Errorf("unauthorized: unable to parse certificate: %w", err)
	}
	if err := a.verifyPostQuantum([][]*x509.Certificate{{leaf}}); err != nil {
		return err
	}
	return a.verifySPKIPin(leaf)
}

// verifySPKIPin checks whether leaf matches one of the configured SPKI pins.
// Each pin's hash is computed independently of the others, so multiple pins
// configured with different algorithms are all evaluated. The pin set is
// scanned sequentially and short-circuits on the first match; the pin set is
// operator configuration (not a secret), so only the individual digest
// comparison is constant-time (via subtle.ConstantTimeCompare).
func (a ACL) verifySPKIPin(leaf *x509.Certificate) error {
	spki := leaf.RawSubjectPublicKeyInfo
	for _, pin := range a.AllowedPins {
		h := pin.hash.New()
		h.Write(spki)
		if subtle.ConstantTimeCompare(h.Sum(nil), pin.digest) == 1 {
			return nil
		}
	}

	return errors.New("unauthorized: pin verification failed")
}

// VerifyPeerCertificateServer is an implementation of VerifyPeerCertificate
// for crypto/tls.Config for servers terminating TLS connections that will
// enforce access controls based on the given ACL. If the given ACL is empty,
// no clients will be allowed (fails closed).
//
// Used on its own, an OPA policy is evaluated here without connection
// information (input.connection is absent). ConfigureServer installs it
// together with VerifyConnectionServer so that the policy sees the connection.
func (a ACL) VerifyPeerCertificateServer(rawCerts [][]byte, verifiedChains [][]*x509.Certificate) error {
	if a.PinningEnabled() {
		return a.verifyPinned(rawCerts)
	}

	if len(verifiedChains) == 0 {
		return errPrincipalNotAllowed
	}
	if err := a.verifyPostQuantum(verifiedChains); err != nil {
		return err
	}

	cert := verifiedChains[0][0]

	// If --allow-all has been set, a valid cert is sufficient to connect.
	if a.AllowAll || a.matchesSubject(cert) {
		return nil
	}

	if a.AllowOPAQuery != nil {
		if a.deferOPA {
			// Decided by VerifyConnectionServer, which runs next in the same
			// handshake and has the connection state the policy needs.
			return nil
		}
		return a.evalOPA(cert, nil)
	}

	return errPrincipalNotAllowed
}

// VerifyPeerCertificateClient is an implementation of VerifyPeerCertificate
// for crypto/tls.Config for clients initiating TLS connections that will
// validate the server certificate based on the given ACL. If the ACL is empty,
// all servers will be allowed (this function assumes that DNS name verification
// has already taken place, and therefore fails open).
//
// Used on its own, an OPA policy is evaluated here without connection
// information (input.connection is absent). ConfigureClient installs it
// together with VerifyConnectionClient so that the policy sees the connection.
func (a ACL) VerifyPeerCertificateClient(rawCerts [][]byte, verifiedChains [][]*x509.Certificate) error {
	if a.PinningEnabled() {
		return a.verifyPinned(rawCerts)
	}

	if len(verifiedChains) == 0 {
		return errPrincipalNotAllowed
	}
	if err := a.verifyPostQuantum(verifiedChains); err != nil {
		return err
	}

	// If the ACL is empty, only hostname verification is performed. The hostname
	// verification happens in crypto/tls itself, so we can skip our checks here.
	if !a.hasSubjectRules() && a.AllowOPAQuery == nil {
		return nil
	}

	cert := verifiedChains[0][0]
	if a.matchesSubject(cert) {
		return nil
	}

	if a.AllowOPAQuery != nil {
		if a.deferOPA {
			// Decided by VerifyConnectionClient, see VerifyPeerCertificateServer.
			return nil
		}
		return a.evalOPA(cert, nil)
	}

	return errPrincipalNotAllowed
}

// ConfigureServer installs the ACL's checks on a server tls.Config. Without an
// OPA policy that is VerifyPeerCertificateServer alone. With one, the policy
// is evaluated in VerifyConnection instead, where the negotiated connection
// parameters are known and passed to it as input.connection; the certificate
// checks stay in VerifyPeerCertificate.
//
// The two callbacks are only correct together: VerifyPeerCertificate then
// leaves the OPA decision to VerifyConnection. Code that wraps or replaces
// VerifyPeerCertificate afterwards (as the SPIFFE source does) must keep
// VerifyConnection in place.
func (a ACL) ConfigureServer(config *tls.Config) {
	if a.AllowOPAQuery != nil && !a.PinningEnabled() {
		a.deferOPA = true
		config.VerifyConnection = a.VerifyConnectionServer
	} else {
		config.VerifyConnection = nil
	}
	config.VerifyPeerCertificate = a.VerifyPeerCertificateServer //nolint:gosec // G123: intentional. A resumed connection reuses the access control decision from its original full handshake; certloader.BindSessionsToGeneration bounds that by invalidating every session on reload.
}

// ConfigureClient is ConfigureServer for client configs.
func (a ACL) ConfigureClient(config *tls.Config) {
	if a.AllowOPAQuery != nil && !a.PinningEnabled() {
		a.deferOPA = true
		config.VerifyConnection = a.VerifyConnectionClient
	} else {
		config.VerifyConnection = nil
	}
	config.VerifyPeerCertificate = a.VerifyPeerCertificateClient //nolint:gosec // G123: client configs set no ClientSessionCache, so these connections never resume and the check always runs.
}

// VerifyConnectionServer is the VerifyConnection half of ConfigureServer: it
// evaluates the OPA policy, with the connection state, for a peer whose
// certificate passed VerifyPeerCertificateServer without matching a subject
// rule. A resumed connection is accepted as decided by its original full
// handshake, consistent with VerifyPeerCertificate (which crypto/tls does not
// call on resumption).
func (a ACL) VerifyConnectionServer(cs tls.ConnectionState) error {
	if a.AllowOPAQuery == nil || a.PinningEnabled() || cs.DidResume {
		return nil
	}
	if len(cs.PeerCertificates) == 0 {
		return errPrincipalNotAllowed
	}
	cert := cs.PeerCertificates[0]
	if a.AllowAll || a.matchesSubject(cert) {
		return nil
	}
	return a.evalOPA(cert, &cs)
}

// VerifyConnectionClient is the VerifyConnection half of ConfigureClient, see
// VerifyConnectionServer.
func (a ACL) VerifyConnectionClient(cs tls.ConnectionState) error {
	if a.AllowOPAQuery == nil || a.PinningEnabled() || cs.DidResume {
		return nil
	}
	if len(cs.PeerCertificates) == 0 {
		return errPrincipalNotAllowed
	}
	cert := cs.PeerCertificates[0]
	if a.matchesSubject(cert) {
		return nil
	}
	return a.evalOPA(cert, &cs)
}

// hasSubjectRules reports whether any CN/OU/DNS/IP/URI allow rule is set.
func (a ACL) hasSubjectRules() bool {
	return len(a.AllowedCNs) > 0 || len(a.AllowedOUs) > 0 || len(a.AllowedDNSs) > 0 || len(a.AllowedURIs) > 0 || len(a.AllowedIPs) > 0
}

// matchesSubject reports whether cert matches one of the CN/OU/DNS/IP/URI
// allow rules.
func (a ACL) matchesSubject(cert *x509.Certificate) bool {
	return slices.Contains(a.AllowedCNs, cert.Subject.CommonName) ||
		intersects(a.AllowedOUs, cert.Subject.OrganizationalUnit) ||
		intersects(a.AllowedDNSs, cert.DNSNames) ||
		intersectsIP(a.AllowedIPs, cert.IPAddresses) ||
		intersectsURI(a.AllowedURIs, cert.URIs)
}

// evalOPA evaluates the OPA policy for the peer certificate cert. The input
// is {"certificate": cert}, plus {"connection": ConnectionInput(*cs)} when cs
// is non-nil.
func (a ACL) evalOPA(cert *x509.Certificate, cs *tls.ConnectionState) error {
	ctx, cancel := context.WithTimeout(context.Background(), a.OPAQueryTimeout)
	defer cancel()
	input := map[string]any{
		"certificate": cert,
	}
	if cs != nil {
		input["connection"] = ConnectionInput(*cs)
	}
	results, err := a.AllowOPAQuery.Eval(ctx, rego.EvalInput(input))
	if err != nil {
		return fmt.Errorf("unauthorized: unable to evaluate policy: %w", err)
	}
	if results.Allowed() {
		return nil
	}
	return errPrincipalNotAllowed
}

// ConnectionInput describes the negotiated TLS parameters of a connection for
// an OPA policy (input.connection). Names are the ones Ghostunnel uses in its
// logs and metrics, so that a policy can, for instance, require a
// post-quantum key exchange or an ML-DSA peer certificate.
func ConnectionInput(cs tls.ConnectionState) map[string]any {
	keyExchange := "none"
	if cs.CurveID != 0 {
		keyExchange = cs.CurveID.String()
	}
	peerKey, peerSignature := "none", "none"
	if len(cs.PeerCertificates) > 0 {
		leaf := cs.PeerCertificates[0]
		peerKey = leaf.PublicKeyAlgorithm.String()
		peerSignature = leaf.SignatureAlgorithm.String()
	}
	return map[string]any{
		"version":                   tls.VersionName(cs.Version),
		"cipher_suite":              tls.CipherSuiteName(cs.CipherSuite),
		"key_exchange":              keyExchange,
		"post_quantum_key_exchange": IsPostQuantumKeyExchange(cs.CurveID),
		"alpn":                      cs.NegotiatedProtocol,
		"server_name":               cs.ServerName,
		"peer_key_algorithm":        peerKey,
		"peer_signature_algorithm":  peerSignature,
	}
}

// IsPostQuantumKeyExchange reports whether the key exchange group c provides
// post-quantum security: the ML-KEM hybrids and pure ML-KEM. Hybrids count
// because their shared secret depends on both components.
func IsPostQuantumKeyExchange(c tls.CurveID) bool {
	switch c {
	case tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024, tls.MLKEM1024:
		return true
	default:
		return false
	}
}

// Returns true if at least one item from left is also contained in right.
func intersects(left, right []string) bool {
	for _, item := range left {
		if slices.Contains(right, item) {
			return true
		}
	}
	return false
}

// Returns true if at least one item from left is also contained in right.
func intersectsIP(left, right []net.IP) bool {
	for _, l := range left {
		for _, r := range right {
			if r.Equal(l) {
				return true
			}
		}
	}
	return false
}

// Returns true if at least one item from left is also contained in right.
func intersectsURI(left []wildcard.Matcher, right []*url.URL) bool {
	if len(left) == 0 || len(right) == 0 {
		return false
	}
	serialized := make([]string, len(right))
	for i, r := range right {
		serialized[i] = r.String()
	}
	for _, l := range left {
		if slices.ContainsFunc(serialized, l.Matches) {
			return true
		}
	}
	return false
}
