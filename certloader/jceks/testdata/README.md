`ml-dsa-65-expandedkey.jceks` is a throwaway ML-DSA-65 keystore written by
Java's keytool 27 with the private key in the expanded-only PKCS#8 encoding,
which has no seed and which Ghostunnel rejects. The store and key password is
`changeit` and the alias is `server`. Keystores in the encodings Ghostunnel
loads are in `tests/testdata/mldsa/`.

```bash
keytool -J-Djdk.mldsa.pkcs8.encoding=expandedkey -genkeypair -alias server \
  -keyalg ML-DSA-65 -dname CN=server -validity 365 -storetype JCEKS \
  -keystore ml-dsa-65-expandedkey.jceks -storepass changeit -keypass changeit
```
