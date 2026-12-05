"""Certificate and key helpers for the ghostunnel integration tests.

RootCert issues a throwaway CA and leaf certificates (ECDSA, RSA, Ed25519 or
ML-DSA-65) in the current directory; the other helpers inspect certificates
and keystores. Everything here is re-exported by common, so tests keep doing
``from common import RootCert, ...``.
"""

from subprocess import call, check_call, check_output, DEVNULL
from tempfile import mkstemp
import base64
import hashlib
import os
import platform
import shutil
import ssl
import sys

_IS_WINDOWS = platform.system() == 'Windows'


def print_ok(msg):
    print("\033[92m{0}\033[0m".format(msg))


_MLDSA_FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'testdata', 'mldsa')


def check_mldsa_support():
    """Skip the test (exit 2) unless the Python ssl module can use ML-DSA
    certificates (OpenSSL 3.5+)."""
    if ssl.OPENSSL_VERSION_INFO[:2] < (3, 5):
        print("Python ssl module is linked against {0}, ML-DSA needs OpenSSL 3.5+".format(
            ssl.OPENSSL_VERSION), file=sys.stderr)
        sys.exit(2)


def copy_mldsa_fixtures():
    """Copy the checked-in ML-DSA-65 certificates and keys into the current
    directory: the root pqroot.crt, and the identities pqserver and pqclient as
    .crt, .key, .p12 and .jceks, plus -seed-priv.{key,p12,jceks} with the key
    in OpenSSL's default encoding. The keystore password is 'changeit'. See
    tests/testdata/mldsa/README.md."""
    for name in os.listdir(_MLDSA_FIXTURES):
        if name != 'README.md':
            shutil.copyfile(os.path.join(_MLDSA_FIXTURES, name), name)


def cert_public_key_algorithm(der):
    """Return 'ML-DSA', 'ECDSA', 'RSA' or 'Ed25519' for a DER certificate.

    Used to check which certificate a peer served (e.g. with several
    certificates configured)."""
    text = check_output(['openssl', 'x509', '-inform', 'DER', '-noout', '-text'],
                        input=der, stderr=DEVNULL).decode('utf-8', 'replace')
    for line in text.splitlines():
        line = line.strip()
        if line.startswith('Public Key Algorithm:'):
            alg = line.split(':', 1)[1].strip()
            # An openssl CLI older than 3.5 prints the ML-DSA OIDs.
            if alg.startswith('ML-DSA') or alg.startswith('2.16.840.1.101.3.4.3.'):
                return 'ML-DSA'
            if alg == 'id-ecPublicKey':
                return 'ECDSA'
            if alg == 'rsaEncryption':
                return 'RSA'
            if alg == 'ED25519':
                return 'Ed25519'
            return alg
    raise ValueError("unable to determine public key algorithm")


class RootCert:
    """Helper class to create root + signed certs.

    algorithm is one of 'ecdsa' (default), 'rsa' or 'ed25519'. For ML-DSA,
    use copy_mldsa_fixtures()."""
    _KEYGEN = {
        'ecdsa':   'openssl ecparam -name prime256v1 -genkey -noout -out {0}.key',
        'rsa':     'openssl genrsa -out {0}.key 2048',
        'ed25519': 'openssl genpkey -algorithm ed25519 -out {0}.key',
    }

    def __init__(self, name, algorithm='ecdsa'):
        self.name = name
        self.algorithm = algorithm
        self.leaf_certs = []
        print_ok("generating {0}.key, {0}.crt".format(name))
        check_call(
            self._KEYGEN[algorithm].format(name),
            shell=True,
            stderr=DEVNULL)
        check_call(
            'openssl req -x509 -new -key {0}.key -days 5 -out {0}_temp.crt -addext "keyUsage = digitalSignature, cRLSign, keyCertSign" -addext "subjectKeyIdentifier = hash" -subj /C=US/ST=CA/O=ghostunnel/OU={0}'.format(name),
            shell=True)
        os.replace("{0}_temp.crt".format(name), "{0}.crt".format(name))

    def create_signed_cert(self, cn_and_ou, san="IP:127.0.0.1,IP:::1,DNS:localhost", p12_password=''):
        if p12_password is not None:
            print_ok("generating {0}.key, {0}.crt, {0}.p12".format(cn_and_ou))
        else:
            print_ok("generating {0}.key, {0}.crt".format(cn_and_ou))
        fd, openssl_config = mkstemp(dir='.')
        # Python 3.13+ verifies with VERIFY_X509_STRICT, which requires the key
        # identifiers; not every openssl CLI adds them by default.
        os.write(fd, b"subjectKeyIdentifier=hash\n")
        os.write(fd, b"authorityKeyIdentifier=keyid,issuer\n")
        os.write(fd, b"extendedKeyUsage=clientAuth,serverAuth\n")
        os.write(fd, "subjectAltName = {0},DNS:{1}".format(san, cn_and_ou).encode('utf-8'))
        check_call(self._KEYGEN[self.algorithm].format(cn_and_ou),
             shell=True, stderr=DEVNULL)
        check_call(
            "openssl req -new -key {0}.key -out {0}.csr -subj /CN={0}/C=US/ST=CA/O=ghostunnel/OU={0}".format(cn_and_ou),
            shell=True,
            stderr=DEVNULL)
        check_call(
            "openssl x509 -req -in {0}.csr -CA {1}.crt -CAkey {1}.key -CAcreateserial -out {0}_temp.crt -days 5 -extfile {2}".format(
                cn_and_ou,
                self.name,
                openssl_config),
            shell=True,
            stderr=DEVNULL)
        os.replace("{0}_temp.crt".format(cn_and_ou), "{0}.crt".format(cn_and_ou))
        if p12_password is not None:
            check_call(
                "openssl pkcs12 -export -out {0}_temp.p12 -in {0}.crt -inkey {0}.key -password pass:{1}".format(cn_and_ou, p12_password),
                shell=True)
            os.replace("{0}_temp.p12".format(cn_and_ou), "{0}.p12".format(cn_and_ou))
        os.close(fd)
        os.remove(openssl_config)
        self.leaf_certs.append(cn_and_ou)

    def cleanup(self):
        """Explicitly clean up all cert files created by this RootCert."""
        RootCert.cleanup_certs([self.name])
        RootCert.cleanup_certs(self.leaf_certs)
        self.name = None
        self.leaf_certs = []

    def __del__(self):
        if self.name is not None:
            self.cleanup()

    @staticmethod
    def cleanup_certs(names):
        for name in names:
            for ext in ["crt", "key", "csr", "srl", "p12", "jceks"]:
                try:
                    os.remove('{0}.{1}'.format(name, ext))
                except OSError:
                    pass  # file may not exist


def check_ed25519_support():
    """Skip the test if OpenSSL does not support ED25519."""
    devnull = 'NUL' if _IS_WINDOWS else '/dev/null'
    try:
        check_output('openssl genpkey -algorithm ed25519 -out {0}'.format(devnull),
                     shell=True, stderr=DEVNULL)
    except Exception:
        print("OpenSSL does not support ED25519", file=sys.stderr)
        sys.exit(2)

def check_keytool():
    """Skip the test if keytool is not available."""
    if not shutil.which('keytool'):
        print("keytool not available", file=sys.stderr)
        sys.exit(2)


def convert_p12_to_jceks(p12_name, jceks_name, password):
    """Convert a PKCS#12 keystore to JCEKS format using keytool.
    Skips the test (sys.exit(2)) if the conversion fails."""
    try:
        os.remove('{0}.jceks'.format(jceks_name))
    except OSError:
        pass  # file may not exist from a previous run
    ret = call('keytool -importkeystore '
               '-srckeystore {0}.p12 -srcstoretype PKCS12 -srcstorepass {2} '
               '-destkeystore {1}.jceks -deststoretype JCEKS -deststorepass {2} '
               '-noprompt'.format(p12_name, jceks_name, password),
               shell=True, stderr=DEVNULL)
    if ret != 0:
        print("keytool -importkeystore failed", file=sys.stderr)
        sys.exit(2)

def get_spki_pin(cert_file, algo):
    """Extract the SPKI pin from a cert file as '<algo>:<base64-digest>'."""
    der = check_output(
        'openssl x509 -in {0} -pubkey -noout | openssl pkey -pubin -outform DER'.format(cert_file),
        shell=True,
    )
    if algo == "sha256":
        digest = hashlib.sha256(der).digest()
    elif algo == "sha384":
        digest = hashlib.sha384(der).digest()
    elif algo == "sha512":
        digest = hashlib.sha512(der).digest()
    else:
        raise ValueError("unsupported pin algorithm: {0}".format(algo))
    return "{0}:{1}".format(algo, base64.b64encode(digest).decode())
