`ml-dsa-65-seed-priv.pem` is a throwaway ML-DSA-65 private key in OpenSSL's
default PKCS#8 encoding (`seed-priv`: the seed and the expanded key together),
written by OpenSSL 3.6 with `EVP_PKEY_Q_keygen` and `PEM_write_bio_PrivateKey`
(equivalent to `openssl genpkey -algorithm ML-DSA-65`). It is a test fixture
only and protects nothing.
