///|
/// JWE support for encrypted ID Tokens (OIDC Core 5.2, RFC 7516/7518).
///
/// The engine owns its entropy source, so the caller passes every random value:
/// the content-encryption key, the AES-GCM nonce and RSA-OAEP's seed. The
/// library refuses anything it was not given rather than reaching for entropy of
/// its own.

///|
/// Seal `plaintext` to one RSA public key using RSA-OAEP(-256) with A256GCM.
/// `kid` travels in the recipient header so the client can pick its key.
fn seal_jwe(
  plaintext : BytesView,
  key : @rsa.PublicKey,
  kid : String,
  alg : String,
  iv : Bytes,
  cek : Bytes,
  seed : Bytes,
) -> String raise {
  let algorithm = @jwe.Alg::of(alg)
  let recipient : @jwe.Recipient = {
    alg: algorithm,
    key: @jwe.Key::Rsa(key),
    cek: Some(cek),
    seed: Some(seed),
    header: { "kid": Json::string(kid) },
    count: None,
    ephemeral: None,
    iv: None,
    salt: None,
  }
  @jwe.seal_compact(plaintext, enc=@jwe.A256Gcm, recipient~, iv~)
}
