`ml-dsa-{44,65,87}-seed-priv.pem` are throwaway ML-DSA private keys in OpenSSL's
default PKCS#8 encoding (`seed-priv`: the seed and the expanded key together),
written by OpenSSL 3.6 with `EVP_PKEY_Q_keygen` and `PEM_write_bio_PrivateKey`
(equivalent to `openssl genpkey -algorithm ML-DSA-65`). They are test fixtures
only and protect nothing.
