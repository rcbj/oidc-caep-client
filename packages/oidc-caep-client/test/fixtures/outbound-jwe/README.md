# Outbound JWE vectors

Copied from `sig-interop-vectors/outbound/jwe/` (iya-sts's own encryptor made them; regenerate there).
Data only. Each file is one compact JWE iya-sts would send to this client (an ID token or a signed
UserInfo response), the recipient's private and public JWK, the plaintext, and `expect`
(`decrypts` or `fails`) or `expect_by_mode` (the CBC ones: iya-sts sends AES-CBC-HMAC only with
`crypto.allowCbcJwe` on, and this library opens it only with `allowCbcJwe`). A `--wrong-key` file
holds the same JWE and a different private key of the same type; it must fail with the one uniform
error. `test/jwe.test.js` runs every file through `decryptCompactJwe`. The HPKE suites whose AEAD is
ChaCha20-Poly1305 (HPKE-4, HPKE-6, HPKE-9, HPKE-11, HPKE-13 and their -KE forms) are refused as
unsupported, not decrypted.
