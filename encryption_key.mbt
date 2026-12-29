///|
fn supported_jwe_key_algorithms() -> Array[String] {
  [
    "RSA-OAEP", "RSA-OAEP-256", "ECDH-ES", "ECDH-ES+A128KW", "ECDH-ES+A192KW", "ECDH-ES+A256KW",
    "A128KW", "A192KW", "A256KW", "A128GCMKW", "A192GCMKW", "A256GCMKW", "dir",
  ]
}

///|
fn symmetric_jwe(alg : String) -> Bool {
  alg == "dir" || alg.has_prefix("A")
}

///|
fn derive_encryption_secret(
  secret : String,
  alg : String,
  enc : String,
) -> Bytes {
  let size = if alg == "dir" {
    jwe_cek_len(enc)
  } else if alg.has_prefix("A128") {
    16
  } else if alg.has_prefix("A192") {
    24
  } else {
    32
  }
  let kind = if size <= 32 {
    @sha2.Sha256
  } else if size <= 48 {
    @sha2.Sha384
  } else {
    @sha2.Sha512
  }
  @sha2.hash(@utf8.encode(secret), kind~)[:size].to_owned()
}

///|
fn Client::encryption_key(
  self : Client,
  alg : String,
  enc : String,
) -> Result[(@jwe.Key, String?), String] {
  guard supported_jwe_key_algorithms().contains(alg) else {
    return Err("Unsupported key management algorithm")
  }
  if symmetric_jwe(alg) {
    let secret = match self.jwt_secret {
      Some(secret) if !secret.is_empty() => secret
      _ => return Err("Client has no shared encryption secret")
    }
    return Ok((@jwe.Shared(derive_encryption_secret(secret, alg, enc)), None))
  }
  for json in self.jose_public_keys() {
    let key = @jwk.Jwk::read(json) catch { _ => continue }
    if key.usage() is Some(usage) && usage != "enc" {
      continue
    }
    if key.alg() is Some(selected) && selected != alg {
      continue
    }
    if !key.ops().is_empty() &&
      !key.ops().contains("encrypt") &&
      !key.ops().contains("wrapKey") &&
      !key.ops().contains("deriveKey") &&
      !key.ops().contains("deriveBits") {
      continue
    }
    match key.material() {
      Rsa(modulus~, exponent~, ..) if alg.has_prefix("RSA-") => {
        let public = @rsa.PublicKey::new(modulus, exponent) catch {
          _ => continue
        }
        return Ok((@jwe.Rsa(public), key.id()))
      }
      Ec(curve~, x~, y~, ..) if alg.has_prefix("ECDH-ES") => {
        let selected = match curve {
          "P-256" => @curve.P256
          "P-384" => @curve.P384
          "P-521" => @curve.P521
          _ => continue
        }
        let public = @ecdsa.PublicKey::of_xy(x, y, curve=selected) catch {
          _ => continue
        }
        return Ok((@jwe.Agreement(selected, public.bytes()), key.id()))
      }
      _ => ()
    }
  }
  Err("No compatible public encryption key is registered")
}

///|
fn AuthorizationServer::encrypt_for_client(
  self : AuthorizationServer,
  client : Client,
  token : String,
  alg : String,
  enc : String,
  headers : Map[String, Json],
) -> Result[String, OAuthError] {
  let (key, kid) = match client.encryption_key(alg, enc) {
    Ok(key) => key
    Err(reason) => return Err(oauth_error("server_error", reason))
  }
  if kid is Some(kid) {
    headers["kid"] = Json::string(kid)
  }
  let cek = if alg == "dir" || alg == "ECDH-ES" {
    None
  } else {
    Some(self.random_bytes(jwe_cek_len(enc)))
  }
  let ephemeral = match key {
    Agreement(curve, _) => {
      let key = @ecdsa.PrivateKey::generate(
        EntropyRecorder::{ log: [], },
        curve~,
      ) catch {
        _ =>
          return Err(
            oauth_error("server_error", "Ephemeral key generation failed"),
          )
      }
      Some(key.bytes())
    }
    _ => None
  }
  let algorithm = @jwe.Alg::of(alg) catch {
    _ =>
      return Err(
        oauth_error("server_error", "Unsupported encryption algorithm"),
      )
  }
  let encrypted = @jwe.encrypt(
    @utf8.encode(token),
    key~,
    alg=algorithm,
    enc=jwe_enc_of(enc),
    cek?,
    iv=self.random_bytes(jwe_iv_len(enc)),
    seed=self.random_bytes(if alg == "RSA-OAEP" { 20 } else { 32 }),
    wrap_iv=self.random_bytes(12),
    ephemeral?,
    header=headers,
  ) catch {
    _ => return Err(oauth_error("server_error", "Cannot encrypt token"))
  }
  Ok(encrypted)
}
