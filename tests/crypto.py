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


def _openssl_cli_version():
    """Return the openssl CLI version as a tuple, or None if unavailable."""
    try:
        out = check_output(['openssl', 'version'], stderr=DEVNULL).decode('utf-8', 'replace')
    except Exception:
        return None
    parts = out.split()
    if len(parts) < 2 or parts[0] != 'OpenSSL':
        return None
    try:
        return tuple(int(x) for x in parts[1].split('.')[:3] if x.isdigit())
    except ValueError:
        return None


def _cryptography_mldsa():
    """Return the cryptography ML-DSA module if the installed cryptography
    package can issue ML-DSA certificates, else None. The classes exist in
    every cryptography >= 46, but generating a key fails unless the OpenSSL
    it links against is 3.5+, so actually generate one."""
    try:
        from cryptography.hazmat.primitives.asymmetric import mldsa
        from cryptography import x509  # noqa: F401
        mldsa.MLDSA65PrivateKey.generate()
        return mldsa
    except Exception:
        return None


# ML-DSA certificates can be issued by the openssl CLI from 3.5 on, or by the
# Python cryptography package. Either is enough for RootCert('x',
# algorithm='mldsa65'); Python TLS peers additionally need the ssl module to
# be linked against OpenSSL 3.5+ (see check_mldsa_support).
_OPENSSL_CLI_HAS_MLDSA = (_openssl_cli_version() or (0,)) >= (3, 5)


def check_mldsa_support():
    """Skip the test (exit 2) unless ML-DSA certificates can be issued here and
    the Python ssl module can use them (OpenSSL 3.5+)."""
    if not _OPENSSL_CLI_HAS_MLDSA and _cryptography_mldsa() is None:
        print("no ML-DSA certificate issuer available (needs openssl 3.5+ "
              "or the Python cryptography package with ML-DSA support)",
              file=sys.stderr)
        sys.exit(2)
    if ssl.OPENSSL_VERSION_INFO[:2] < (3, 5):
        print("Python ssl module is linked against {0}, ML-DSA needs OpenSSL 3.5+".format(
            ssl.OPENSSL_VERSION), file=sys.stderr)
        sys.exit(2)


def _parse_san(san):
    """Parse an openssl-style SAN list ("IP:127.0.0.1,DNS:localhost,URI:...")
    into cryptography GeneralName objects."""
    import ipaddress
    from cryptography import x509
    names = []
    for entry in san.split(','):
        kind, _, value = entry.strip().partition(':')
        if kind == 'IP':
            names.append(x509.IPAddress(ipaddress.ip_address(value)))
        elif kind == 'DNS':
            names.append(x509.DNSName(value))
        elif kind == 'URI':
            names.append(x509.UniformResourceIdentifier(value))
        else:
            raise ValueError("unsupported SAN type in {0!r}".format(entry))
    return names


def cert_public_key_algorithm(der):
    """Return 'ML-DSA', 'ECDSA', 'RSA' or 'Ed25519' for a DER certificate.

    Used to check which certificate a peer served (e.g. with a fallback
    certificate configured)."""
    mldsa = _cryptography_mldsa()
    if mldsa is not None:
        from cryptography import x509
        from cryptography.hazmat.primitives.asymmetric import ec, rsa, ed25519
        key = x509.load_der_x509_certificate(der).public_key()
        if isinstance(key, (mldsa.MLDSA44PublicKey, mldsa.MLDSA65PublicKey, mldsa.MLDSA87PublicKey)):
            return 'ML-DSA'
        if isinstance(key, ec.EllipticCurvePublicKey):
            return 'ECDSA'
        if isinstance(key, rsa.RSAPublicKey):
            return 'RSA'
        if isinstance(key, ed25519.Ed25519PublicKey):
            return 'Ed25519'
        return type(key).__name__
    text = check_output(['openssl', 'x509', '-inform', 'DER', '-noout', '-text'],
                        input=der, stderr=DEVNULL).decode('utf-8', 'replace')
    for line in text.splitlines():
        line = line.strip()
        if line.startswith('Public Key Algorithm:'):
            alg = line.split(':', 1)[1].strip()
            if alg.startswith('ML-DSA'):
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

    algorithm is one of 'ecdsa' (default), 'rsa', 'ed25519' or 'mldsa65'.
    ML-DSA certificates are issued with the openssl CLI when it is 3.5+, and
    otherwise with the Python cryptography package; call check_mldsa_support()
    first to skip the test cleanly where neither is available."""
    _KEYGEN = {
        'ecdsa':   'openssl ecparam -name prime256v1 -genkey -noout -out {0}.key',
        'rsa':     'openssl genrsa -out {0}.key 2048',
        'ed25519': 'openssl genpkey -algorithm ed25519 -out {0}.key',
        # seed-only is the PKCS#8 encoding of an ML-DSA private key that every
        # tool here reads (Go's crypto/x509 and the Python cryptography
        # package included). OpenSSL's default (seed-priv) is covered
        # separately, see make_seed_priv_key and make_openssl_p12.
        'mldsa65': 'openssl genpkey -algorithm ML-DSA-65 -provparam ml-dsa.output_formats=seed-only -out {0}.key',
    }

    def __init__(self, name, algorithm='ecdsa'):
        self.name = name
        self.algorithm = algorithm
        self.leaf_certs = []
        self._cryptography = algorithm == 'mldsa65' and not _OPENSSL_CLI_HAS_MLDSA
        print_ok("generating {0}.key, {0}.crt".format(name))
        if self._cryptography:
            self._cryptography_root()
            return
        check_call(
            self._KEYGEN[algorithm].format(name),
            shell=True,
            stderr=DEVNULL)
        check_call(
            'openssl req -x509 -new -key {0}.key -days 5 -out {0}_temp.crt -addext "keyUsage = digitalSignature, cRLSign, keyCertSign" -subj /C=US/ST=CA/O=ghostunnel/OU={0}'.format(name),
            shell=True)
        os.replace("{0}_temp.crt".format(name), "{0}.crt".format(name))

    # -- ML-DSA via the cryptography package (openssl CLI < 3.5) ------------

    @staticmethod
    def _cryptography_name(cn, ou):
        from cryptography import x509
        from cryptography.x509.oid import NameOID
        attrs = []
        if cn is not None:
            attrs.append(x509.NameAttribute(NameOID.COMMON_NAME, cn))
        attrs.extend([
            x509.NameAttribute(NameOID.COUNTRY_NAME, 'US'),
            x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, 'CA'),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, 'ghostunnel'),
            x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, ou),
        ])
        return x509.Name(attrs)

    @staticmethod
    def _cryptography_write_key(name, key):
        from cryptography.hazmat.primitives import serialization
        pem = key.private_bytes(serialization.Encoding.PEM,
                                serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption())
        with open('{0}.key'.format(name), 'wb') as f:
            f.write(pem)

    @staticmethod
    def _cryptography_write_cert(name, cert):
        from cryptography.hazmat.primitives import serialization
        with open('{0}_temp.crt'.format(name), 'wb') as f:
            f.write(cert.public_bytes(serialization.Encoding.PEM))
        os.replace('{0}_temp.crt'.format(name), '{0}.crt'.format(name))

    @staticmethod
    def _cryptography_builder(subject, public_key):
        import datetime
        from cryptography import x509
        now = datetime.datetime.now(datetime.timezone.utc)
        return (x509.CertificateBuilder()
                .subject_name(subject)
                .public_key(public_key)
                .serial_number(x509.random_serial_number())
                .not_valid_before(now - datetime.timedelta(hours=1))
                .not_valid_after(now + datetime.timedelta(days=5)))

    def _cryptography_root(self):
        from cryptography import x509
        mldsa = _cryptography_mldsa()
        key = mldsa.MLDSA65PrivateKey.generate()
        subject = self._cryptography_name(None, self.name)
        cert = (self._cryptography_builder(subject, key.public_key())
                .issuer_name(subject)
                .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
                .add_extension(x509.KeyUsage(
                    digital_signature=True, key_cert_sign=True, crl_sign=True,
                    content_commitment=False, key_encipherment=False,
                    data_encipherment=False, key_agreement=False,
                    encipher_only=False, decipher_only=False), critical=True)
                .sign(key, None))
        self._cryptography_write_key(self.name, key)
        self._cryptography_write_cert(self.name, cert)

    def _cryptography_leaf(self, cn_and_ou, san):
        from cryptography import x509
        from cryptography.hazmat.primitives import serialization
        from cryptography.x509.oid import ExtendedKeyUsageOID
        mldsa = _cryptography_mldsa()
        with open('{0}.key'.format(self.name), 'rb') as f:
            root_key = serialization.load_pem_private_key(f.read(), password=None)
        with open('{0}.crt'.format(self.name), 'rb') as f:
            root_cert = x509.load_pem_x509_certificate(f.read())
        key = mldsa.MLDSA65PrivateKey.generate()
        names = _parse_san(san) + [x509.DNSName(cn_and_ou)]
        cert = (self._cryptography_builder(self._cryptography_name(cn_and_ou, cn_and_ou), key.public_key())
                .issuer_name(root_cert.subject)
                .add_extension(x509.ExtendedKeyUsage([
                    ExtendedKeyUsageOID.CLIENT_AUTH, ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
                .add_extension(x509.SubjectAlternativeName(names), critical=False)
                .sign(root_key, None))
        self._cryptography_write_key(cn_and_ou, key)
        self._cryptography_write_cert(cn_and_ou, cert)

    def create_signed_cert(self, cn_and_ou, san="IP:127.0.0.1,IP:::1,DNS:localhost", p12_password=''):
        if p12_password is not None:
            print_ok("generating {0}.key, {0}.crt, {0}.p12".format(cn_and_ou))
        else:
            print_ok("generating {0}.key, {0}.crt".format(cn_and_ou))
        if self._cryptography and p12_password is not None:
            raise ValueError("the cryptography package cannot write a PKCS#12 keystore with an "
                             "ML-DSA key; pass p12_password=None and use make_keystore()")
        if self._cryptography:
            self._cryptography_leaf(cn_and_ou, san)
            self.leaf_certs.append(cn_and_ou)
            return
        fd, openssl_config = mkstemp(dir='.')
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

_ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))
_MKKEYSTORE = os.path.join(_ROOT_DIR, 'ghostunnel-mkkeystore' + ('.exe' if _IS_WINDOWS else ''))


def _mkkeystore(args):
    """Run tests/mkkeystore, which mage builds with the ghostunnel test
    binary, building it first if a test was started directly."""
    if not os.path.exists(_MKKEYSTORE):
        check_call(['go', 'build', '-o', _MKKEYSTORE, './tests/mkkeystore'], cwd=_ROOT_DIR)
    check_call([_MKKEYSTORE] + args)


def make_keystore(name, fmt, password, chain=()):
    """Pack {name}.crt and {name}.key into {name}.p12 (fmt 'pkcs12') or
    {name}.jceks (fmt 'jceks'), followed by the certificates {c}.crt for each
    c in chain. This uses tests/mkkeystore, so it works for ML-DSA keys
    without the openssl CLI 3.5+ or JDK 27. The PKCS#12 key is seed-only; the
    JCEKS key keeps the PKCS#8 encoding of {name}.key."""
    ext = {'pkcs12': 'p12', 'jceks': 'jceks'}[fmt]
    fd, chain_path = mkstemp(dir='.')
    try:
        for cert in (name,) + tuple(chain):
            with open('{0}.crt'.format(cert), 'rb') as f:
                os.write(fd, f.read())
        os.close(fd)
        fd = None
        _mkkeystore(['-format', fmt, '-cert', chain_path, '-key', '{0}.key'.format(name),
                     '-password', password, '-out', '{0}.{1}'.format(name, ext)])
    finally:
        if fd is not None:
            os.close(fd)
        os.remove(chain_path)
    print_ok("generating {0}.{1}".format(name, ext))


def make_openssl_p12(name, password, chain=()):
    """Pack {name}.crt, {name}.key and the certificates {c}.crt for each c in
    chain into {name}.p12 with "openssl pkcs12 -export", which stores an ML-DSA
    key in OpenSSL's default "seed-priv" encoding. Returns False, writing
    nothing, if the openssl CLI is older than 3.5 and cannot read ML-DSA
    keys."""
    if not _OPENSSL_CLI_HAS_MLDSA:
        return False
    certfiles = ''.join(' -certfile {0}.crt'.format(c) for c in chain)
    check_call(
        "openssl pkcs12 -export -out {0}_temp.p12 -in {0}.crt -inkey {0}.key{1} -password pass:{2}".format(
            name, certfiles, password),
        shell=True)
    os.replace('{0}_temp.p12'.format(name), '{0}.p12'.format(name))
    print_ok("generating {0}.p12 (openssl)".format(name))
    return True


_SEED_PRIV_FIXTURE = os.path.join(_ROOT_DIR, 'internal', 'mldsakey', 'testdata', 'ml-dsa-65-seed-priv.pem')


def make_seed_priv_key(name, root):
    """Give {name} an ML-DSA-65 key in OpenSSL's default PKCS#8 encoding (the
    seed and the expanded key, "seed-priv"), with a new {name}.crt issued by
    root. With the openssl CLI 3.5+ the key is {name}.key re-encoded;
    otherwise it is a copy of a fixture written by OpenSSL 3.6, because no
    Python tool can write this encoding."""
    if _OPENSSL_CLI_HAS_MLDSA:
        check_call('openssl pkey -in {0}.key -out {0}_temp.key'.format(name), shell=True, stderr=DEVNULL)
        os.replace('{0}_temp.key'.format(name), '{0}.key'.format(name))
        return
    shutil.copyfile(_SEED_PRIV_FIXTURE, '{0}_temp.key'.format(name))
    os.replace('{0}_temp.key'.format(name), '{0}.key'.format(name))
    _mkkeystore(['-format', 'cert', '-key', '{0}.key'.format(name),
                 '-ca', '{0}.crt'.format(root), '-cakey', '{0}.key'.format(root),
                 '-name', name, '-out', '{0}_temp.crt'.format(name)])
    os.replace('{0}_temp.crt'.format(name), '{0}.crt'.format(name))
    print_ok("generating {0}.key (seed-priv), {0}.crt".format(name))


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
