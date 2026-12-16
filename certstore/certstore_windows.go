package certstore

/*
#cgo windows LDFLAGS: -lcrypt32 -lncrypt

#include <windows.h>
#include <wincrypt.h>
#include <ncrypt.h>

// ML-DSA signing was added to CNG in Windows 11 24H2 and Windows Server 2025.
// Toolchain headers that predate it (mingw-w64 in particular) lack the flag,
// and the padding structure is declared here under its own name so the build
// does not depend on which headers define BCRYPT_PQDSA_PADDING_INFO.
#ifndef NCRYPT_PAD_PQDSA_FLAG
#define NCRYPT_PAD_PQDSA_FLAG 0x00000020
#endif

// Same layout as BCRYPT_PQDSA_PADDING_INFO.
typedef struct {
	PUCHAR  pbCtx;
	ULONG   cbCtx;
	LPCWSTR pszPrehashAlgId;
} ghostunnel_pqdsa_padding_info;

char* errMsg(DWORD code) {
	char* lpMsgBuf;
	DWORD ret = 0;

	ret = FormatMessage(
			FORMAT_MESSAGE_ALLOCATE_BUFFER |
			FORMAT_MESSAGE_FROM_SYSTEM |
			FORMAT_MESSAGE_IGNORE_INSERTS,
			NULL,
			code,
			MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT),
			(LPTSTR) &lpMsgBuf,
			0, NULL);

	if (ret == 0) {
		return NULL;
	} else {
		return lpMsgBuf;
	}
}
*/
import "C"

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"unicode/utf16"
	"unsafe"
)

const (
	winTrue  C.WINBOOL = 1
	winFalse C.WINBOOL = 0

	// ERROR_SUCCESS
	ERROR_SUCCESS = 0x00000000

	// CRYPT_E_NOT_FOUND — Cannot find object or property.
	CRYPT_E_NOT_FOUND = 0x80092004

	// NTE_BAD_ALGID — Invalid algorithm specified.
	NTE_BAD_ALGID = 0x80090008
)

// maxMLDSAContextLength is the longest context string ML-DSA allows (FIPS 204).
const maxMLDSAContextLength = 255

// ErrMLDSAUnsupported is returned when an ML-DSA key cannot be used for
// signing, because of the key's provider or the options asked for.
var ErrMLDSAUnsupported = errors.New("unsupported ML-DSA signing operation")

// winAPIFlag specifies the flags that should be passed to
// CryptAcquireCertificatePrivateKey. This impacts whether the CryptoAPI or CNG
// API will be used.
//
// Possible values are:
//
//	0x00000000 —                                      — Only use CryptoAPI.
//	0x00010000 — CRYPT_ACQUIRE_ALLOW_NCRYPT_KEY_FLAG  — Prefer CryptoAPI.
//	0x00020000 — CRYPT_ACQUIRE_PREFER_NCRYPT_KEY_FLAG — Prefer CNG.
//	0x00040000 — CRYPT_ACQUIRE_ONLY_NCRYPT_KEY_FLAG   — Only use CNG.
var winAPIFlag C.DWORD = C.CRYPT_ACQUIRE_PREFER_NCRYPT_KEY_FLAG

// winStore is a wrapper around a C.HCERTSTORE.
type winStore struct {
	userStore   C.HCERTSTORE
	extraStores []C.HCERTSTORE
	logger      *log.Logger
}

// openStore opens the current user's personal cert store.
func openStore(logger *log.Logger) (*winStore, error) {
	storeName := unsafe.Pointer(stringToUTF16("MY"))
	defer C.free(storeName)

	userStore := C.CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0, C.CERT_SYSTEM_STORE_CURRENT_USER, storeName)
	if userStore == nil {
		return nil, lastError(fmt.Sprintf("unable to open system cert store %q", "CURRENT_USER"))
	}

	ret := &winStore{
		userStore:   userStore,
		extraStores: []C.HCERTSTORE{},
		logger:      logger,
	}

	// Additional stores to use to look for certificates in Identities().
	// The identity we want to load might be in the "current service" or "local
	// machine" stores, so we need to open those to check. The order here is
	// fixed: CURRENT_SERVICE is searched before LOCAL_MACHINE.
	for _, extra := range []struct {
		name  string
		ident C.DWORD
	}{
		{"CURRENT_SERVICE", C.CERT_SYSTEM_STORE_CURRENT_SERVICE},
		{"LOCAL_MACHINE", C.CERT_SYSTEM_STORE_LOCAL_MACHINE},
	} {
		store := C.CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0, extra.ident, storeName)
		if store == nil {
			logger.Printf("certstore: unable to open key store %q, skipping", extra.name)
			continue
		}

		ret.extraStores = append(ret.extraStores, store)
	}

	return ret, nil
}

// Identities implements the Store interface.
func (s *winStore) Identities(flags int) ([]Identity, error) {
	identities := []Identity{}
	userIdentities, err := identitiesForStore(s.userStore)
	if err != nil {
		s.logger.Printf("certstore: unable to get identities from user store: %v", err)
	} else {
		identities = append(identities, userIdentities...)
	}

	for _, extraStore := range s.extraStores {
		extraIdentities, err := identitiesForStore(extraStore)
		if err != nil {
			s.logger.Printf("certstore: unable to get identities from extra store: %v", err)
			continue
		}
		identities = append(identities, extraIdentities...)
	}
	return identities, nil
}

func identitiesForStore(store C.HCERTSTORE) ([]Identity, error) {
	var (
		err    error
		idents = []Identity{}

		// CertFindChainInStore parameters
		encoding  = C.DWORD(C.X509_ASN_ENCODING)
		flags     = C.DWORD(C.CERT_CHAIN_FIND_BY_ISSUER_CACHE_ONLY_FLAG | C.CERT_CHAIN_FIND_BY_ISSUER_CACHE_ONLY_URL_FLAG)
		findType  = C.DWORD(C.CERT_CHAIN_FIND_BY_ISSUER)
		params    = &C.CERT_CHAIN_FIND_BY_ISSUER_PARA{cbSize: C.DWORD(unsafe.Sizeof(C.CERT_CHAIN_FIND_BY_ISSUER_PARA{}))}
		paramsPtr = unsafe.Pointer(params)
		chainCtx  = C.PCCERT_CHAIN_CONTEXT(nil)
	)

	for {
		if chainCtx = C.CertFindChainInStore(store, encoding, flags, findType, paramsPtr, chainCtx); chainCtx == nil {
			break
		}
		if chainCtx.cChain < 1 {
			err = errors.New("bad chain")
			goto fail
		}

		// not sure why this isn't 1 << 29
		const maxPointerArray = 1 << 28

		// rgpChain is actually an array, but we only care about the first one.
		simpleChain := *chainCtx.rgpChain
		if simpleChain.cElement < 1 || simpleChain.cElement > maxPointerArray {
			err = errors.New("bad chain")
			goto fail
		}

		// Hacky way to get chain elements (c array) as a slice.
		chainElts := (*[maxPointerArray]C.PCERT_CHAIN_ELEMENT)(unsafe.Pointer(simpleChain.rgpElement))[:simpleChain.cElement:simpleChain.cElement]

		// Build chain of certificates from each elt's certificate context.
		chain := make([]C.PCCERT_CONTEXT, len(chainElts))
		for j := range chainElts {
			chain[j] = chainElts[j].pCertContext
		}

		idents = append(idents, newWinIdentity(chain))
	}

	if err = checkError("unable to iterate certs in store"); err != nil && !errors.Is(err, errCode(CRYPT_E_NOT_FOUND)) {
		goto fail
	}

	return idents, nil

fail:
	for _, ident := range idents {
		ident.Close()
	}

	return nil, err
}

// Import implements the Store interface.
func (s *winStore) Import(data []byte, password string) error {
	cdata := C.CBytes(data)
	defer C.free(cdata)

	cpw := stringToUTF16(password)
	defer C.free(unsafe.Pointer(cpw))

	pfx := &C.CRYPT_DATA_BLOB{
		cbData: C.DWORD(len(data)),
		pbData: (*C.BYTE)(cdata),
	}

	flags := C.CRYPT_USER_KEYSET

	// import into preferred KSP
	if winAPIFlag&C.CRYPT_ACQUIRE_PREFER_NCRYPT_KEY_FLAG > 0 {
		flags |= C.PKCS12_PREFER_CNG_KSP
	} else if winAPIFlag&C.CRYPT_ACQUIRE_ONLY_NCRYPT_KEY_FLAG > 0 {
		flags |= C.PKCS12_ALWAYS_CNG_KSP
	}

	store := C.PFXImportCertStore(pfx, cpw, C.DWORD(flags))
	if store == nil {
		return lastError("unable to import PFX cert store")
	}
	defer C.CertCloseStore(store, C.CERT_CLOSE_STORE_FORCE_FLAG)

	var (
		ctx      = C.PCCERT_CONTEXT(nil)
		encoding = C.DWORD(C.X509_ASN_ENCODING | C.PKCS_7_ASN_ENCODING)
	)

	for {
		// iterate through certs in temporary store
		if ctx = C.CertFindCertificateInStore(store, encoding, 0, C.CERT_FIND_ANY, nil, ctx); ctx == nil {
			if err := checkError("unable to iterate certs in store"); err != nil && !errors.Is(err, errCode(CRYPT_E_NOT_FOUND)) {
				return err
			}

			break
		}

		// Copy the cert to the system store.
		if ok := C.CertAddCertificateContextToStore(s.userStore, ctx, C.CERT_STORE_ADD_REPLACE_EXISTING, nil); ok == winFalse {
			return lastError("unable to add imported certificate to MY store")
		}
	}

	return nil
}

// Close implements the Store interface.
func (s *winStore) Close() {
	if s.userStore == nil {
		return
	}

	C.CertCloseStore(s.userStore, 0)
	for _, extraStore := range s.extraStores {
		C.CertCloseStore(extraStore, 0)
	}

	s.userStore = nil
	s.extraStores = nil
}

// winIdentity implements the Identity interface.
type winIdentity struct {
	chain  []C.PCCERT_CONTEXT
	signer *winPrivateKey
}

func newWinIdentity(chain []C.PCCERT_CONTEXT) *winIdentity {
	for _, ctx := range chain {
		C.CertDuplicateCertificateContext(ctx)
	}

	return &winIdentity{chain: chain}
}

// Certificate implements the Identity interface.
func (i *winIdentity) Certificate() (*x509.Certificate, error) {
	return exportCertCtx(i.chain[0])
}

// CertificateChain implements the Identity interface.
func (i *winIdentity) CertificateChain() ([]*x509.Certificate, error) {
	var (
		certs = make([]*x509.Certificate, len(i.chain))
		err   error
	)

	for j := range i.chain {
		if certs[j], err = exportCertCtx(i.chain[j]); err != nil {
			return nil, err
		}
	}

	return certs, nil
}

// Signer implements the Identity interface.
func (i *winIdentity) Signer() (crypto.Signer, error) {
	return i.getPrivateKey()
}

// getPrivateKey gets this identity's private *winPrivateKey.
func (i *winIdentity) getPrivateKey() (*winPrivateKey, error) {
	if i.signer != nil {
		return i.signer, nil
	}

	cert, err := i.Certificate()
	if err != nil {
		return nil, fmt.Errorf("unable to get identity certificate: %w", err)
	}

	signer, err := newWinPrivateKey(i.chain[0], cert.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("unable to load identity private key: %w", err)
	}

	i.signer = signer

	return i.signer, nil
}

// Delete implements the Identity interface.
func (i *winIdentity) Delete() error {
	// duplicate cert context, since CertDeleteCertificateFromStore will free it.
	deleteCtx := C.CertDuplicateCertificateContext(i.chain[0])

	// try deleting cert
	if ok := C.CertDeleteCertificateFromStore(deleteCtx); ok == winFalse {
		return lastError("unable to delete certificate from store")
	}

	// try deleting private key
	wpk, err := i.getPrivateKey()
	if err != nil {
		return fmt.Errorf("unable to get identity private key: %w", err)
	}

	if err := wpk.Delete(); err != nil {
		return fmt.Errorf("unable to delete identity private key: %w", err)
	}

	return nil
}

// Close implements the Identity interface.
func (i *winIdentity) Close() {
	if i.signer != nil {
		i.signer.Close()
		i.signer = nil
	}

	for _, ctx := range i.chain {
		C.CertFreeCertificateContext(ctx)
	}
	i.chain = nil
}

// winPrivateKey is a wrapper around a HCRYPTPROV_OR_NCRYPT_KEY_HANDLE.
type winPrivateKey struct {
	publicKey crypto.PublicKey

	// CryptoAPI fields
	capiProv C.HCRYPTPROV

	// CNG fields
	cngHandle C.NCRYPT_KEY_HANDLE
	keySpec   C.DWORD
}

// newWinPrivateKey gets a *winPrivateKey for the given certificate.
func newWinPrivateKey(certCtx C.PCCERT_CONTEXT, publicKey crypto.PublicKey) (*winPrivateKey, error) {
	var (
		provOrKey C.HCRYPTPROV_OR_NCRYPT_KEY_HANDLE
		keySpec   C.DWORD
		mustFree  C.WINBOOL
	)

	if publicKey == nil {
		return nil, errors.New("nil public key")
	}

	// Get a handle for the found private key.
	if ok := C.CryptAcquireCertificatePrivateKey(certCtx, winAPIFlag, nil, &provOrKey, &keySpec, &mustFree); ok == winFalse {
		return nil, lastError("unable to get private key for certificate")
	}

	if mustFree != winTrue {
		// This shouldn't happen since we're not asking for cached keys.
		return nil, errors.New("CryptAcquireCertificatePrivateKey set mustFree")
	}

	if keySpec == C.CERT_NCRYPT_KEY_SPEC {
		return &winPrivateKey{
			publicKey: publicKey,
			cngHandle: C.NCRYPT_KEY_HANDLE(provOrKey),
		}, nil
	} else {
		return &winPrivateKey{
			publicKey: publicKey,
			capiProv:  C.HCRYPTPROV(provOrKey),
			keySpec:   keySpec,
		}, nil
	}
}

// Public implements the crypto.Signer interface.
func (wpk *winPrivateKey) Public() crypto.PublicKey {
	return wpk.publicKey
}

// Sign implements the crypto.Signer interface. For RSA and ECDSA keys, digest
// is the hash of the message. ML-DSA keys sign the message itself, so digest
// is then the whole message and opts.HashFunc() must be zero, the convention
// of crypto/mldsa and of crypto/tls.
func (wpk *winPrivateKey) Sign(rand io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if _, isMLDSA := wpk.publicKey.(*mldsa.PublicKey); isMLDSA {
		return wpk.cngSignMLDSA(opts, digest)
	}

	if wpk.capiProv != 0 {
		return wpk.capiSignHash(opts, digest)
	} else if wpk.cngHandle != 0 {
		return wpk.cngSignHash(opts, digest)
	} else {
		return nil, errors.New("bad private key")
	}
}

// cngSignHash signs a digest using the CNG APIs.
func (wpk *winPrivateKey) cngSignHash(opts crypto.SignerOpts, digest []byte) ([]byte, error) {
	hash := opts.HashFunc()
	if len(digest) != hash.Size() {
		return nil, errors.New("bad digest for hash")
	}

	var (
		// input
		padPtr    = unsafe.Pointer(nil)
		digestPtr = (*C.BYTE)(&digest[0])
		digestLen = C.DWORD(len(digest))
		flags     = C.DWORD(0)

		// output
		sigLen = C.DWORD(0)
	)

	// setup pkcs1v1.5 padding for RSA
	if _, isRSA := wpk.publicKey.(*rsa.PublicKey); isRSA {
		var algId C.LPCWSTR
		switch hash {
		case crypto.SHA1:
			algId = BCRYPT_SHA1_ALGORITHM
		case crypto.SHA256:
			algId = BCRYPT_SHA256_ALGORITHM
		case crypto.SHA384:
			algId = BCRYPT_SHA384_ALGORITHM
		case crypto.SHA512:
			algId = BCRYPT_SHA512_ALGORITHM
		default:
			return nil, ErrUnsupportedHash
		}

		if pssOpts, ok := opts.(*rsa.PSSOptions); ok {
			saltLen := pssOpts.SaltLength
			if saltLen == rsa.PSSSaltLengthAuto || saltLen == rsa.PSSSaltLengthEqualsHash {
				saltLen = len(digest)
			}
			padPtr = unsafe.Pointer(&C.BCRYPT_PSS_PADDING_INFO{
				pszAlgId: algId,
				cbSalt:   C.ULONG(saltLen),
			})
			flags |= C.BCRYPT_PAD_PSS
		} else {
			padPtr = unsafe.Pointer(&C.BCRYPT_PKCS1_PADDING_INFO{
				pszAlgId: algId,
			})
			flags |= C.BCRYPT_PAD_PKCS1
		}
	}

	// get signature length
	if err := checkStatus(C.NCryptSignHash(wpk.cngHandle, padPtr, digestPtr, digestLen, nil, 0, &sigLen, flags)); err != nil {
		return nil, fmt.Errorf("unable to get signature length: %w", err)
	}

	// get signature
	sig := make([]byte, sigLen)
	sigPtr := (*C.BYTE)(&sig[0])
	if err := checkStatus(C.NCryptSignHash(wpk.cngHandle, padPtr, digestPtr, digestLen, sigPtr, sigLen, &sigLen, flags)); err != nil {
		return nil, fmt.Errorf("unable to sign digest: %w", err)
	}

	// CNG returns a raw ECDSA signature, but we want ASN.1 DER encoding.
	if _, isEC := wpk.publicKey.(*ecdsa.PublicKey); isEC {
		if len(sig)%2 != 0 {
			return nil, errors.New("bad ecdsa signature from CNG")
		}

		type ecdsaSignature struct {
			R, S *big.Int
		}

		r := new(big.Int).SetBytes(sig[:len(sig)/2])
		s := new(big.Int).SetBytes(sig[len(sig)/2:])

		encoded, err := asn1.Marshal(ecdsaSignature{r, s})
		if err != nil {
			return nil, fmt.Errorf("unable to ASN.1 encode EC signature: %w", err)
		}

		return encoded, nil
	}

	return sig, nil
}

// mldsaSignContext checks the options of an ML-DSA signing operation and
// returns the context string to sign with (empty by default). Only pure
// ML-DSA over the message itself is supported: the pre-hashed variants
// (HashML-DSA, or an externally computed mu) are not what crypto/tls asks for.
func mldsaSignContext(opts crypto.SignerOpts) (string, error) {
	if opts == nil {
		return "", nil
	}
	if hash := opts.HashFunc(); hash != 0 {
		return "", fmt.Errorf("%w: pre-hashed signing with %v", ErrMLDSAUnsupported, hash)
	}

	context := ""
	if mldsaOpts, ok := opts.(*mldsa.Options); ok && mldsaOpts != nil {
		context = mldsaOpts.Context
	}
	if len(context) > maxMLDSAContextLength {
		return "", fmt.Errorf("%w: context longer than %d bytes", ErrMLDSAUnsupported, maxMLDSAContextLength)
	}
	return context, nil
}

// cngSignMLDSA signs a message with an ML-DSA key using the CNG APIs.
func (wpk *winPrivateKey) cngSignMLDSA(opts crypto.SignerOpts, message []byte) ([]byte, error) {
	if wpk.cngHandle == 0 {
		// CryptoAPI providers have no ML-DSA.
		return nil, fmt.Errorf("%w: key is not held by a CNG key storage provider", ErrMLDSAUnsupported)
	}

	context, err := mldsaSignContext(opts)
	if err != nil {
		return nil, err
	}

	// The padding info and the buffers it points to live in C memory, as the
	// structure holds pointers and is handed to C. A zeroed structure means
	// pure ML-DSA (no pre-hash algorithm) with an empty context.
	padInfo := (*C.ghostunnel_pqdsa_padding_info)(C.calloc(1, C.size_t(unsafe.Sizeof(C.ghostunnel_pqdsa_padding_info{}))))
	if padInfo == nil {
		return nil, errors.New("unable to allocate padding info")
	}
	defer C.free(unsafe.Pointer(padInfo))

	if len(context) > 0 {
		contextPtr := C.CBytes([]byte(context))
		defer C.free(contextPtr)
		padInfo.pbCtx = (*C.UCHAR)(contextPtr)
		padInfo.cbCtx = C.ULONG(len(context))
	}

	var (
		padPtr     = unsafe.Pointer(padInfo)
		messagePtr = (*C.BYTE)(nil)
		messageLen = C.DWORD(len(message))
		flags      = C.DWORD(C.NCRYPT_PAD_PQDSA_FLAG)
		sigLen     = C.DWORD(0)
	)
	if len(message) > 0 {
		messagePtr = (*C.BYTE)(&message[0])
	}

	// get signature length
	if err := checkStatus(C.NCryptSignHash(wpk.cngHandle, padPtr, messagePtr, messageLen, nil, 0, &sigLen, flags)); err != nil {
		return nil, fmt.Errorf("unable to get ML-DSA signature length: %w", err)
	}
	if sigLen == 0 {
		return nil, errors.New("bad ML-DSA signature length from CNG")
	}

	// get signature
	sig := make([]byte, sigLen)
	sigPtr := (*C.BYTE)(&sig[0])
	if err := checkStatus(C.NCryptSignHash(wpk.cngHandle, padPtr, messagePtr, messageLen, sigPtr, sigLen, &sigLen, flags)); err != nil {
		return nil, fmt.Errorf("unable to sign message with ML-DSA: %w", err)
	}

	return sig[:sigLen], nil
}

// capiSignHash signs a digest using the CryptoAPI APIs.
func (wpk *winPrivateKey) capiSignHash(opts crypto.SignerOpts, digest []byte) ([]byte, error) {
	hash := opts.HashFunc()
	if len(digest) != hash.Size() {
		return nil, errors.New("bad digest for hash")
	}
	if _, isPSS := opts.(*rsa.PSSOptions); isPSS {
		// RSA-PSS is implemented only via CNG, not via CAPI.
		// CNG has been available since Windows Vista / Server 2008.
		return nil, ErrUnsupportedHash
	}

	// Figure out which CryptoAPI hash algorithm we're using.
	var hashAlg C.ALG_ID

	switch hash {
	case crypto.SHA1:
		hashAlg = C.CALG_SHA1
	case crypto.SHA256:
		hashAlg = C.CALG_SHA_256
	case crypto.SHA384:
		hashAlg = C.CALG_SHA_384
	case crypto.SHA512:
		hashAlg = C.CALG_SHA_512
	default:
		return nil, ErrUnsupportedHash
	}

	// Instantiate a CryptoAPI hash object.
	var chash C.HCRYPTHASH

	if ok := C.CryptCreateHash(C.HCRYPTPROV(wpk.capiProv), hashAlg, 0, 0, &chash); ok == winFalse {
		if err := lastError("unable to create hash"); errors.Is(err, errCode(NTE_BAD_ALGID)) {
			return nil, ErrUnsupportedHash
		} else {
			return nil, err
		}
	}
	defer C.CryptDestroyHash(chash)

	// Make sure the hash size matches.
	var (
		hashSize    C.DWORD
		hashSizePtr = (*C.BYTE)(unsafe.Pointer(&hashSize))
		hashSizeLen = C.DWORD(unsafe.Sizeof(hashSize))
	)

	if ok := C.CryptGetHashParam(chash, C.HP_HASHSIZE, hashSizePtr, &hashSizeLen, 0); ok == winFalse {
		return nil, lastError("unable to get hash size")
	}

	if hash.Size() != int(hashSize) {
		return nil, errors.New("invalid CryptoAPI hash")
	}

	// Put our digest into the hash object.
	digestPtr := (*C.BYTE)(unsafe.Pointer(&digest[0]))
	if ok := C.CryptSetHashParam(chash, C.HP_HASHVAL, digestPtr, 0); ok == winFalse {
		return nil, lastError("unable to set hash digest")
	}

	// Get signature length.
	var sigLen C.DWORD

	if ok := C.CryptSignHash(chash, wpk.keySpec, nil, 0, nil, &sigLen); ok == winFalse {
		return nil, lastError("unable to get signature length")
	}

	// Get signature
	var (
		sig    = make([]byte, int(sigLen))
		sigPtr = (*C.BYTE)(unsafe.Pointer(&sig[0]))
	)

	if ok := C.CryptSignHash(chash, wpk.keySpec, nil, 0, sigPtr, &sigLen); ok == winFalse {
		return nil, lastError("unable to sign digest")
	}

	// Signature is little endian, but we want big endian. Reverse it.
	for i := len(sig)/2 - 1; i >= 0; i-- {
		opp := len(sig) - 1 - i
		sig[i], sig[opp] = sig[opp], sig[i]
	}

	return sig, nil
}

func (wpk *winPrivateKey) Delete() error {
	if wpk.cngHandle != 0 {
		// Delete CNG key
		if err := checkStatus(C.NCryptDeleteKey(wpk.cngHandle, 0)); err != nil {
			return err
		}
	} else if wpk.capiProv != 0 {
		// Delete CryptoAPI key
		var (
			param unsafe.Pointer
			err   error

			containerName C.LPCTSTR
			providerName  C.LPCTSTR
			providerType  *C.DWORD
		)

		if param, err = wpk.getProviderParam(C.PP_CONTAINER); err != nil {
			return fmt.Errorf("unable to get PP_CONTAINER: %w", err)
		} else {
			defer C.free(param)
			containerName = C.LPCTSTR(param)
		}

		if param, err = wpk.getProviderParam(C.PP_NAME); err != nil {
			return fmt.Errorf("unable to get PP_NAME: %w", err)
		} else {
			defer C.free(param)
			providerName = C.LPCTSTR(param)
		}

		if param, err = wpk.getProviderParam(C.PP_PROVTYPE); err != nil {
			return fmt.Errorf("unable to get PP_PROVTYPE: %w", err)
		} else {
			defer C.free(param)
			providerType = (*C.DWORD)(param)
		}

		// use CRYPT_SILENT too?
		var prov C.HCRYPTPROV
		if ok := C.CryptAcquireContext(&prov, containerName, providerName, *providerType, C.CRYPT_DELETEKEYSET); ok == winFalse {
			return lastError("unable to delete key set")
		}
	} else {
		return errors.New("bad private key")
	}

	return nil
}

// getProviderParam gets a parameter about a provider.
func (wpk *winPrivateKey) getProviderParam(param C.DWORD) (unsafe.Pointer, error) {
	var dataLen C.DWORD
	if ok := C.CryptGetProvParam(wpk.capiProv, param, nil, &dataLen, 0); ok == winFalse {
		return nil, lastError("unable to get provider parameter size")
	}

	data := make([]byte, dataLen)
	dataPtr := (*C.BYTE)(unsafe.Pointer(&data[0]))
	if ok := C.CryptGetProvParam(wpk.capiProv, param, dataPtr, &dataLen, 0); ok == winFalse {
		return nil, lastError("unable to get provider parameter")
	}

	return C.CBytes(data), nil
}

// Close closes this winPrivateKey.
func (wpk *winPrivateKey) Close() {
	if wpk.cngHandle != 0 {
		C.NCryptFreeObject(C.NCRYPT_HANDLE(wpk.cngHandle))
		wpk.cngHandle = 0
	}

	if wpk.capiProv != 0 {
		C.CryptReleaseContext(wpk.capiProv, 0)
		wpk.capiProv = 0
	}
}

// exportCertCtx exports a PCCERT_CONTEXT as an *x509.Certificate.
func exportCertCtx(ctx C.PCCERT_CONTEXT) (*x509.Certificate, error) {
	der := C.GoBytes(unsafe.Pointer(ctx.pbCertEncoded), C.int(ctx.cbCertEncoded))

	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("unable to parse certificate: %w", err)
	}

	return cert, nil
}

type errCode uint64

// lastError gets the last error from the current thread. If there isn't one, it
// returns a new error.
func lastError(msg string) error {
	if err := checkError(msg); err != nil {
		return err
	}

	return errors.New(msg)
}

// checkError tries to get the last error from the current thread. If there
// isn't one, it returns nil.
func checkError(msg string) error {
	if code := errCode(C.GetLastError()); code != 0 {
		return fmt.Errorf("%s: %w", msg, code)
	}

	return nil
}

func (c errCode) Error() string {
	cmsg := C.errMsg(C.DWORD(c))
	if cmsg == nil {
		return fmt.Sprintf("Error %X", int(c))
	}
	// https://github.com/golang/go/issues/51726#issuecomment-1069615452
	defer C.LocalFree(C.HLOCAL(unsafe.Pointer(cmsg)))

	gomsg := C.GoString(cmsg)

	return fmt.Sprintf("Error: %X %s", int(c), gomsg)
}

type securityStatus uint32

func checkStatus(s C.SECURITY_STATUS) error {
	return checkSecurityStatus(int32(s))
}

// checkSecurityStatus maps a raw Windows SECURITY_STATUS (a signed 32-bit
// value) to an error. It takes a plain int32 rather than the cgo type so it
// can be exercised from tests, which cannot use import "C". Reinterpreting the
// signed value as the unsigned securityStatus must not sign-extend, which is
// why securityStatus is a 32-bit type.
func checkSecurityStatus(s int32) error {
	ss := securityStatus(s)

	if ss == ERROR_SUCCESS {
		return nil
	}

	if ss == NTE_BAD_ALGID {
		return ErrUnsupportedHash
	}

	return ss
}

func (ss securityStatus) Error() string {
	return fmt.Sprintf("SECURITY_STATUS 0x%08X", uint32(ss))
}

func stringToUTF16(s string) C.LPCWSTR {
	// Not sure why this isn't 1 << 30...
	const maxUint16Array = 1 << 29

	if len(s) > maxUint16Array {
		panic("string too long")
	}

	wstr := utf16.Encode([]rune(s))

	p := C.calloc(C.size_t(len(wstr)+1), C.size_t(unsafe.Sizeof(uint16(0))))
	pp := (*[maxUint16Array]uint16)(p)
	copy(pp[:], wstr)

	return (C.LPCWSTR)(p)
}
