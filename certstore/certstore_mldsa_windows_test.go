//go:build windows

package certstore

import (
	"crypto"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509/pkix"
	"errors"
	"strings"
	"testing"

	"software.sslmate.com/src/go-pkcs12"
)

func TestMLDSASignContext(t *testing.T) {
	for _, tc := range []struct {
		name    string
		opts    crypto.SignerOpts
		want    string
		wantErr bool
	}{
		{name: "nil options", opts: nil},
		{name: "zero hash", opts: crypto.Hash(0)},
		{name: "empty options", opts: &mldsa.Options{}},
		{name: "nil options pointer", opts: (*mldsa.Options)(nil)},
		{name: "context", opts: &mldsa.Options{Context: "ghostunnel"}, want: "ghostunnel"},
		{name: "longest context", opts: &mldsa.Options{Context: strings.Repeat("x", 255)}, want: strings.Repeat("x", 255)},
		{name: "context too long", opts: &mldsa.Options{Context: strings.Repeat("x", 256)}, wantErr: true},
		{name: "pre-hash", opts: crypto.SHA512, wantErr: true},
		{name: "external mu", opts: crypto.MLDSAMu, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := mldsaSignContext(tc.opts)
			if tc.wantErr {
				if !errors.Is(err, ErrMLDSAUnsupported) {
					t.Fatalf("mldsaSignContext() error = %v, want ErrMLDSAUnsupported", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got != tc.want {
				t.Fatalf("mldsaSignContext() = %q, want %q", got, tc.want)
			}
		})
	}
}

// A key held by a CryptoAPI provider cannot sign with ML-DSA; the signer must
// say so rather than hand the message to the digest-signing code.
func TestSignMLDSAWithoutCNGKey(t *testing.T) {
	priv, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}

	wpk := &winPrivateKey{publicKey: priv.PublicKey()}
	if _, err := wpk.Sign(rand.Reader, []byte("message"), crypto.Hash(0)); !errors.Is(err, ErrMLDSAUnsupported) {
		t.Fatalf("Sign() error = %v, want ErrMLDSAUnsupported", err)
	}
}

// TestSignerMLDSA imports ML-DSA identities into the certificate store and
// signs with them through CNG. It needs a Windows build with ML-DSA support
// (Windows 11 24H2 or Windows Server 2025 with the November 2025 update) and
// is skipped when the store refuses to import the key.
func TestSignerMLDSA(t *testing.T) {
	for _, params := range []mldsa.Parameters{mldsa.MLDSA44(), mldsa.MLDSA65(), mldsa.MLDSA87()} {
		t.Run(params.String(), func(t *testing.T) {
			priv, err := mldsa.GenerateKey(params)
			if err != nil {
				t.Fatal(err)
			}
			leaf := newIdentity(withPrivateKey(priv), withSubject(pkix.Name{
				Organization: []string{"certstore"},
				CommonName:   "leaf-" + strings.ToLower(params.String()),
			}))

			// Windows builds with ML-DSA read PBES2/AES-256 PKCS#12 files, so
			// the legacy encoding the other fixtures use is not needed here.
			pfx, err := pkcs12.Modern2023.Encode(leaf.PrivateKey, leaf.Certificate, nil, "asdf")
			if err != nil {
				t.Fatal(err)
			}

			withStore(t, func(store Store) {
				if err := store.Import(pfx, "asdf"); err != nil {
					t.Skipf("certificate store cannot import %s keys on this Windows build: %v", params, err)
				}
				defer clearFixtures()

				idents, err := store.Identities(0)
				if err != nil {
					t.Fatal(err)
				}
				var found Identity
				for _, ident := range idents {
					defer ident.Close()

					crt, err := ident.Certificate()
					if err != nil {
						t.Fatal(err)
					}
					if leaf.Certificate.Equal(crt) {
						found = ident
					}
				}
				if found == nil {
					t.Fatal("imported identity not found")
				}

				signer, err := found.Signer()
				if err != nil {
					t.Fatal(err)
				}
				pub, ok := signer.Public().(*mldsa.PublicKey)
				if !ok {
					t.Fatalf("Public() is a %T, want *mldsa.PublicKey", signer.Public())
				}
				if !pub.Equal(priv.PublicKey()) {
					t.Fatal("public key of signer does not match the imported key")
				}

				message := []byte("ghostunnel signs this with ML-DSA")

				// The way crypto/tls signs: the message itself, no hash.
				sig, err := crypto.SignMessage(signer, rand.Reader, message, crypto.Hash(0))
				if err != nil {
					t.Fatal(err)
				}
				if err := mldsa.Verify(pub, message, sig, nil); err != nil {
					t.Fatalf("signature does not verify: %v", err)
				}

				// With a context string.
				opts := &mldsa.Options{Context: "ghostunnel"}
				sig, err = signer.Sign(rand.Reader, message, opts)
				if err != nil {
					t.Fatal(err)
				}
				if err := mldsa.Verify(pub, message, sig, opts); err != nil {
					t.Fatalf("signature with context does not verify: %v", err)
				}
				if err := mldsa.Verify(pub, message, sig, nil); err == nil {
					t.Fatal("signature with context verifies without it")
				}

				// Pre-hashed variants are refused.
				if _, err := signer.Sign(rand.Reader, make([]byte, 64), crypto.SHA512); !errors.Is(err, ErrMLDSAUnsupported) {
					t.Fatalf("Sign() with a hash: error = %v, want ErrMLDSAUnsupported", err)
				}
			})
		})
	}
}
