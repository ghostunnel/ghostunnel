`ml-dsa-65-*.jceks` are throwaway ML-DSA-65 keystores written by Java's
keytool 27. The store and key password is `changeit` and the alias is
`server`. They are test fixtures only and protect nothing.

They differ only in how the private key is encoded inside PKCS#8:

| File | `jdk.mldsa.pkcs8.encoding` | Private key holds |
|---|---|---|
| `ml-dsa-65-default.jceks` | not set (default, same as `seed`) | the seed |
| `ml-dsa-65-both.jceks` | `both` | the seed and the expanded key |
| `ml-dsa-65-expandedkey.jceks` | `expandedkey` | the expanded key only |

Commands used:

```bash
for enc in default expandedkey both; do
  opt=""; [ "$enc" != default ] && opt="-J-Djdk.mldsa.pkcs8.encoding=$enc"
  keytool $opt -genkeypair -alias server -keyalg ML-DSA-65 -dname CN=server \
    -validity 365 -storetype JCEKS -keystore ml-dsa-65-$enc.jceks \
    -storepass changeit -keypass changeit
done
```
