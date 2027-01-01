package pkcs7

import (
	"bytes"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/rand"
	"crypto/rsa"
	"crypto/subtle"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
)

// ErrUnsupportedAlgorithm tells you when our quick dev assumptions have failed
var ErrUnsupportedAlgorithm = errors.New("pkcs7: cannot decrypt data: only RSA, DES, DES-EDE3, AES-256-CBC and AES-128-GCM supported")

// ErrUnsupportedAsymmetricEncryptionAlgorithm is returned when attempting to use an unknown asymmetric encryption algorithm
var ErrUnsupportedAsymmetricEncryptionAlgorithm = errors.New("pkcs7: cannot decrypt data: only RSA PKCS#1 v1.5 and RSA OAEP are supported")

// ErrUnsupportedKeyType is returned when attempting to encrypting keys using a key that's not an RSA key
var ErrUnsupportedKeyType = errors.New("pkcs7: only RSA keys are supported")

// ErrNotEncryptedContent is returned when attempting to Decrypt data that is not encrypted data
var ErrNotEncryptedContent = errors.New("pkcs7: content data is a decryptable data type")

// DecryptError is returned when decryption fails for a reason that depends
// on the decryption key or the encrypted content, such as a wrong key, a
// corrupted encrypted key, or invalid padding.
type DecryptError struct {
	reason error
}

func (e *DecryptError) Error() string {
	return "pkcs7: decryption failed"
}

// GoString prevents the %#v verb from printing the reason.
func (e *DecryptError) GoString() string {
	return "&pkcs7.DecryptError{}"
}

// Diagnostic describes why decryption failed.
//
// The (output) of this function may change in the future.
func (e *DecryptError) Diagnostic() string {
	return e.reason.Error()
}

// Decrypt decrypts encrypted content info for recipient cert and private key.
//
// Failures that depend on the private key or the encrypted content are
// returned as a *DecryptError. Errors caused by the message structure or
// unsupported algorithms are returned as is.
//
// When PKCS #1 v1.5 encryption is used, padding errors will result in a
// random plaintext being returned. Generally, PKCS #1 v1.5 SHOULD NOT be
// used, as it's deemed dangerous, but support for it is implemented here
// for legacy use cases.
func (p7 *PKCS7) Decrypt(cert *x509.Certificate, pkey crypto.PrivateKey) ([]byte, error) {
	data, ok := p7.raw.(envelopedData)
	if !ok {
		return nil, ErrNotEncryptedContent
	}
	recipient := selectRecipientForCertificate(data.RecipientInfos, cert)
	if recipient.EncryptedKey == nil {
		return nil, errors.New("pkcs7: no enveloped recipient for provided certificate")
	}
	decrypter, ok := pkey.(crypto.Decrypter)
	if !ok {
		return nil, ErrUnsupportedAlgorithm
	}

	// All checks that don't depend on the content key are performed before
	// the key is decrypted.
	content, err := data.EncryptedContentInfo.prepare()
	if err != nil {
		return nil, err
	}

	var opts crypto.DecrypterOpts
	switch algorithm := recipient.KeyEncryptionAlgorithm.Algorithm; {
	case algorithm.Equal(OIDEncryptionAlgorithmRSAESOAEP):
		hashFunc, err := getHashFuncForKeyEncryptionAlgorithm(recipient.KeyEncryptionAlgorithm)
		if err != nil {
			return nil, err
		}
		opts = &rsa.OAEPOptions{Hash: hashFunc}
	case algorithm.Equal(OIDEncryptionAlgorithmRSA):
		// With SessionKeyLen set, invalid PKCS #1 v1.5 padding results in a
		// random key instead of an error, so that it can't be told apart
		// from decrypting the content with a wrong key.
		opts = &rsa.PKCS1v15DecryptOptions{SessionKeyLen: content.keyLen}
	default:
		return nil, ErrUnsupportedAsymmetricEncryptionAlgorithm
	}

	contentKey, err := decrypter.Decrypt(rand.Reader, recipient.EncryptedKey, opts)
	if err != nil {
		return nil, &DecryptError{reason: err}
	}

	// open also checks the key length, for decrypters that ignore SessionKeyLen
	return content.open(contentKey)
}

// RFC 4055, 4.1
// The current ASN.1 parser does not support non-integer defaults so the 'default:' tags here do nothing.
type rsaOAEPAlgorithmParameters struct {
	HashFunc    pkix.AlgorithmIdentifier `asn1:"optional,explicit,tag:0,default:sha1Identifier"`
	MaskGenFunc pkix.AlgorithmIdentifier `asn1:"optional,explicit,tag:1,default:mgf1SHA1Identifier"`
	PSourceFunc pkix.AlgorithmIdentifier `asn1:"optional,explicit,tag:2,default:pSpecifiedEmptyIdentifier"`
}

func getHashFuncForKeyEncryptionAlgorithm(keyEncryptionAlgorithm pkix.AlgorithmIdentifier) (crypto.Hash, error) {
	invalidHashFunc := crypto.Hash(0)
	params := &rsaOAEPAlgorithmParameters{
		HashFunc: pkix.AlgorithmIdentifier{Algorithm: OIDDigestAlgorithmSHA1}, // set default hash algorithm to SHA1
	}
	var rest []byte
	rest, err := asn1.Unmarshal(keyEncryptionAlgorithm.Parameters.FullBytes, params)
	if err != nil {
		// a fixed error is returned, because encoding/asn1 errors can include
		// details that differ between calls, such as pointer values
		return invalidHashFunc, errors.New("pkcs7: failed unmarshaling key encryption algorithm parameters")
	}
	if len(rest) != 0 {
		return invalidHashFunc, errors.New("pkcs7: trailing data after RSA OAEP parameters")
	}

	switch {
	case params.HashFunc.Algorithm.Equal(OIDDigestAlgorithmSHA1):
		return crypto.SHA1, nil
	case params.HashFunc.Algorithm.Equal(OIDDigestAlgorithmSHA224):
		return crypto.SHA224, nil
	case params.HashFunc.Algorithm.Equal(OIDDigestAlgorithmSHA256):
		return crypto.SHA256, nil
	case params.HashFunc.Algorithm.Equal(OIDDigestAlgorithmSHA384):
		return crypto.SHA384, nil
	case params.HashFunc.Algorithm.Equal(OIDDigestAlgorithmSHA512):
		return crypto.SHA512, nil
	default:
		return invalidHashFunc, errors.New("pkcs7: unsupported hash function for RSA OAEP")
	}
}

// DecryptUsingPSK decrypts encrypted data using caller provided
// pre-shared secret.
//
// Failures that depend on the key or the encrypted content are
// returned as a *DecryptError.
func (p7 *PKCS7) DecryptUsingPSK(key []byte) ([]byte, error) {
	data, ok := p7.raw.(encryptedData)
	if !ok {
		return nil, ErrNotEncryptedContent
	}
	content, err := data.EncryptedContentInfo.prepare()
	if err != nil {
		return nil, err
	}
	// the pre-shared key is provided by the caller, so a wrong key length is
	// a usage error that can be reported as such
	if len(key) != content.keyLen {
		return nil, fmt.Errorf("pkcs7: key length %d does not match the content encryption algorithm; expected %d", len(key), content.keyLen)
	}
	return content.open(key)
}

// preparedContent holds the validated parameters of encrypted content. They
// are validated without using the content key.
type preparedContent struct {
	alg        asn1.ObjectIdentifier
	keyLen     int
	gcm        bool
	iv         []byte // CBC IV or GCM nonce
	ciphertext []byte
}

// prepare validates the content encryption parameters and the ciphertext
// before the content key is known. Its errors depend only on the message
// structure, not on any key.
func (eci encryptedContentInfo) prepare() (*preparedContent, error) {
	alg := eci.ContentEncryptionAlgorithm.Algorithm
	p := &preparedContent{
		alg:        alg,
		ciphertext: eci.ciphertext(),
	}

	blockSize := aes.BlockSize
	switch {
	case alg.Equal(OIDEncryptionAlgorithmDESCBC):
		p.keyLen, blockSize = 8, des.BlockSize
	case alg.Equal(OIDEncryptionAlgorithmDESEDE3CBC):
		p.keyLen, blockSize = 24, des.BlockSize
	case alg.Equal(OIDEncryptionAlgorithmAES128CBC):
		p.keyLen = 16
	case alg.Equal(OIDEncryptionAlgorithmAES256CBC):
		p.keyLen = 32
	case alg.Equal(OIDEncryptionAlgorithmAES128GCM):
		p.keyLen, p.gcm = 16, true
	case alg.Equal(OIDEncryptionAlgorithmAES256GCM):
		p.keyLen, p.gcm = 32, true
	default:
		return nil, ErrUnsupportedAlgorithm
	}

	if p.gcm {
		params := aesGCMParameters{}
		// a fixed error is returned, because encoding/asn1 errors can include
		// details that differ between calls, such as pointer values
		if _, err := asn1.Unmarshal(eci.ContentEncryptionAlgorithm.Parameters.Bytes, &params); err != nil {
			return nil, errors.New("pkcs7: encryption algorithm parameters are malformed")
		}
		if len(params.Nonce) != nonceSize || params.ICVLen != gcmTagSize {
			return nil, errors.New("pkcs7: encryption algorithm parameters are incorrect")
		}
		p.iv = params.Nonce
		return p, nil
	}

	p.iv = eci.ContentEncryptionAlgorithm.Parameters.Bytes
	if len(p.iv) != blockSize {
		return nil, errors.New("pkcs7: encryption algorithm parameters are malformed")
	}
	if len(p.ciphertext) == 0 {
		return nil, errors.New("pkcs7: empty ciphertext")
	}
	if len(p.ciphertext)%blockSize != 0 {
		return nil, errors.New("pkcs7: ciphertext is not a multiple of the block size")
	}
	return p, nil
}

// gcmTagSize is the size of the GCM authentication tag used by cipher.NewGCM
const gcmTagSize = 16

// ciphertext returns the encrypted content, which can either be constructed
// of multiple OCTET STRINGs or _be_ a tagged OCTET STRING.
func (eci encryptedContentInfo) ciphertext() []byte {
	if !eci.EncryptedContent.IsCompound {
		// Simple case, the bytes _are_ the ciphertext
		return eci.EncryptedContent.Bytes
	}

	// Complex case to concat all of the children OCTET STRINGs
	var buf bytes.Buffer
	cypherbytes := eci.EncryptedContent.Bytes
	for {
		var part []byte
		cypherbytes, _ = asn1.Unmarshal(cypherbytes, &part)
		buf.Write(part)
		if cypherbytes == nil {
			break
		}
	}
	return buf.Bytes()
}

// open decrypts the content using key. All of its errors depend on the key or
// the encrypted content, and are returned as a *DecryptError.
func (p *preparedContent) open(key []byte) ([]byte, error) {
	if len(key) != p.keyLen {
		return nil, &DecryptError{reason: fmt.Errorf("pkcs7: content key length %d; expected %d", len(key), p.keyLen)}
	}

	var block cipher.Block
	var err error
	switch {
	case p.alg.Equal(OIDEncryptionAlgorithmDESCBC):
		block, err = des.NewCipher(key)
	case p.alg.Equal(OIDEncryptionAlgorithmDESEDE3CBC):
		block, err = des.NewTripleDESCipher(key)
	default:
		block, err = aes.NewCipher(key)
	}
	if err != nil {
		return nil, &DecryptError{reason: err}
	}

	if p.gcm {
		gcm, err := cipher.NewGCM(block)
		if err != nil {
			return nil, &DecryptError{reason: err}
		}
		plaintext, err := gcm.Open(nil, p.iv, p.ciphertext, nil)
		if err != nil {
			return nil, &DecryptError{reason: err}
		}
		return plaintext, nil
	}

	plaintext := make([]byte, len(p.ciphertext))
	cipher.NewCBCDecrypter(block, p.iv).CryptBlocks(plaintext, p.ciphertext)
	if plaintext, err = unpad(plaintext, block.BlockSize()); err != nil {
		return nil, &DecryptError{reason: err}
	}
	return plaintext, nil
}

func unpad(data []byte, blocklen int) ([]byte, error) {
	if blocklen < 1 {
		return nil, fmt.Errorf("pkcs7: invalid blocklen %d", blocklen)
	}
	if len(data)%blocklen != 0 || len(data) == 0 {
		return nil, fmt.Errorf("pkcs7: invalid data len %d", len(data))
	}

	// the last byte is the length of padding
	padlen := int(data[len(data)-1])
	valid := subtle.ConstantTimeLessOrEq(1, padlen) & subtle.ConstantTimeLessOrEq(padlen, blocklen)
	for i := 0; i < blocklen; i++ {
		pad := subtle.ConstantTimeLessOrEq(i+1, padlen)
		equal := subtle.ConstantTimeByteEq(data[len(data)-1-i], byte(padlen))
		valid &= subtle.ConstantTimeSelect(pad, equal, 1)
	}
	if valid != 1 {
		return nil, errors.New("pkcs7: invalid padding")
	}

	return data[:len(data)-padlen], nil
}

func selectRecipientForCertificate(recipients []recipientInfo, cert *x509.Certificate) recipientInfo {
	for _, recp := range recipients {
		if isCertMatchForIssuerAndSerial(cert, recp.IssuerAndSerialNumber) {
			return recp
		}
	}
	return recipientInfo{}
}
