Throwaway ML-DSA-65 certificates and keys for the unit and integration tests.
They protect nothing. The certificates are valid until 2126.

| File | Content |
|---|---|
| `pqroot.crt` | Root CA. Its private key was discarded. |
| `pqserver.crt`, `pqclient.crt` | Leaf certificates (CN and OU equal to the name) for server and client authentication, valid for `localhost`, `127.0.0.1`, `::1`, their own name and the fake proxy target `qKOjftPTxW`. |
| `NAME.key` | Private key, PKCS#8 with the seed only (what Go, keytool 27+ and `openssl genpkey -provparam ml-dsa.output_formats=seed-only` write). |
| `NAME-seed-priv.key` | The same key, PKCS#8 with the seed and the expanded key (OpenSSL's default, `seed-priv`). |
| `NAME.p12`, `NAME.jceks` | Keystores with the leaf, the root and the seed-only key. |
| `NAME-seed-priv.p12`, `NAME-seed-priv.jceks` | The same keystores with the `seed-priv` key, as `openssl pkcs12 -export` and keytool with `-J-Djdk.mldsa.pkcs8.encoding=both` store it. |

The keystore and key password is `changeit`; the JCEKS alias is the name.

The files were written once by a throwaway Go program (`crypto/x509`,
`go-pkcs12` and this repository's JCEKS test encoder). To replace them, any
tool that produces the same formats will do, for example OpenSSL 3.5 or later:

```bash
openssl genpkey -algorithm ML-DSA-65 -out pqserver-seed-priv.key
openssl pkey -in pqserver-seed-priv.key -provparam ml-dsa.output_formats=seed-only -out pqserver.key
openssl pkcs12 -export -in pqserver.crt -inkey pqserver-seed-priv.key -certfile pqroot.crt \
    -out pqserver-seed-priv.p12 -passout pass:changeit
```
