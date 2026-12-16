///|
/// JWE support for encrypted ID Tokens (OIDC Core 5.2, RFC 7516/7518).
///
/// The engine owns its entropy source, so the caller passes every random value:
/// the content-encryption key, the AES-GCM nonce and RSA-OAEP's seed. The
/// library refuses anything it was not given rather than reaching for entropy of
/// its own.

///|
/// The content-encryption algorithms this build seals with (RFC 7518 §5.2, §5.3).
fn jwe_enc_of(name : String) -> @jwe.Enc {
  match name {
    "A128CBC-HS256" => @jwe.A128CbcHs256
    "A192CBC-HS384" => @jwe.A192CbcHs384
    "A256CBC-HS512" => @jwe.A256CbcHs512
    _ => @jwe.A256Gcm
  }
}

///|
/// Content-encryption key length: 32 bytes for A256GCM and A128CBC-HS256, 48 for
/// A192CBC-HS384 and 64 for A256CBC-HS512.
fn jwe_cek_len(name : String) -> Int32 {
  match name {
    "A192CBC-HS384" => 48
    "A256CBC-HS512" => 64
    _ => 32
  }
}

///|
/// IV length: a 96-bit nonce for AES-GCM, a full 128-bit block for the CBC-HMAC
/// family.
fn jwe_iv_len(name : String) -> Int32 {
  match name {
    "A128CBC-HS256" | "A192CBC-HS384" | "A256CBC-HS512" => 16
    _ => 12
  }
}

///|
/// Seal `plaintext` to one RSA public key using RSA-OAEP(-256) with the
/// negotiated content-encryption algorithm. `kid` travels in the recipient header
/// so the client can pick its key.
fn seal_jwe(
  plaintext : BytesView,
  key : @rsa.PublicKey,
  kid : String,
  alg : String,
  enc : String,
  iv : Bytes,
  cek : Bytes,
  seed : Bytes,
  extra_headers~ : Map[String, Json] = Map([]),
) -> String raise {
  let algorithm = @jwe.Alg::of(alg)
  let header : Map[String, Json] = { "kid": Json::string(kid) }
  // RFC 7516 protected header fields such as `cty`, `iss` and `aud` travel next
  // to `kid`; upstream duplicates `iss`/`aud` there for encrypted ID Tokens,
  // UserInfo and introspection responses.
  for name, value in extra_headers {
    header[name] = value
  }
  let recipient : @jwe.Recipient = {
    alg: algorithm,
    key: @jwe.Key::Rsa(key),
    cek: Some(cek),
    seed: Some(seed),
    header,
    count: None,
    ephemeral: None,
    iv: None,
    salt: None,
  }
  @jwe.seal_compact(plaintext, enc=jwe_enc_of(enc), recipient~, iv~)
}
