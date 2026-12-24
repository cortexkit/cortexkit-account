# Test certificate from an authority the client does not trust

`ca.pem` (PEM) and `ca.der` (DER) are a self-signed RSA-2048 root CA created only
for these tests (`CN=CortexKit Test Inspection Root CA`). It is not in Mozilla's
list and is never installed in the computer's certificate list. Tests that simulate
a computer that trusts it pass `ca.pem` to a child process through `SSL_CERT_FILE`
instead.

`leaf.der` (DER) is an RSA-2048 server certificate for `localhost` and `127.0.0.1`
signed by that CA, and `server-key-pkcs8.der` is its private key as a PKCS#8
`PrivateKeyInfo` structure. Both certificates carry SHA-256 signatures, `CA:FALSE`
(for the leaf), `serverAuth`, and a validity period of 20 years from generation on
2026-12-24 so the tests do not fail on date checks.

Regenerate them in an empty scratch folder with OpenSSL or LibreSSL:

```sh
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out ca-key.pem
openssl req -x509 -sha256 -new -key ca-key.pem -out ca.pem -days 7300 \
  -subj "/CN=CortexKit Test Inspection Root CA" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign"
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out server-key.pem
openssl req -sha256 -new -key server-key.pem -out leaf.csr -subj "/CN=localhost"
openssl pkcs8 -topk8 -nocrypt -in server-key.pem -outform DER -out server-key-pkcs8.der
printf '%s\n' 'basicConstraints=critical,CA:FALSE' \
  'keyUsage=critical,digitalSignature,keyEncipherment' 'extendedKeyUsage=serverAuth' \
  'subjectAltName=DNS:localhost,IP:127.0.0.1' > leaf.ext
openssl x509 -req -sha256 -in leaf.csr -CA ca.pem -CAkey ca-key.pem -CAcreateserial \
  -out leaf.pem -days 7300 -extfile leaf.ext
openssl x509 -in leaf.pem -outform DER -out leaf.der
openssl x509 -in ca.pem -outform DER -out ca.der
```
