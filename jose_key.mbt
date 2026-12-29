///|
/// Native JOSE key backed by mooncred's JWK parser and mooncrypt's established
/// signing implementations. No external process participates in protocol work.
pub struct JoseKey {
  priv key : @jwk.Jwk
}

///|
pub fn JoseKey::new(json : Json) -> Result[JoseKey, String] {
  let key = @jwk.Jwk::read(json) catch { _ => return Err("Invalid JWK") }
  match key.material() {
    Rsa(modulus~, ..) if modulus.length() < 256 =>
      return Err("RSA keys must be at least 2048 bits")
    Ec(curve~, ..) if !["P-256", "P-384", "P-521"].contains(curve) =>
      return Err("Unsupported signing curve")
    Okp(curve~, ..) if curve != "Ed25519" =>
      return Err("Unsupported OKP signing curve")
    _ => ()
  }
  Ok({ key, })
}

///|
pub fn JoseKey::public_json(self : JoseKey) -> Json {
  self.key.json(secret=false)
}

///|
pub fn JoseKey::kid(self : JoseKey) -> String? {
  self.key.id()
}

///|
pub fn jose_signing_algorithms() -> Array[String] {
  [
    "HS256", "HS384", "HS512", "RS256", "RS384", "RS512", "PS256", "PS384", "PS512",
    "ES256", "ES384", "ES512", "Ed25519", "EdDSA",
  ]
}

///|
fn canonical_public_jwk(jwk : Map[String, Json]) -> String? {
  let names = match jwk.get("kty") {
    Some(String("RSA")) => ["e", "kty", "n"]
    Some(String("EC")) => ["crv", "kty", "x", "y"]
    Some(String("OKP")) => ["crv", "kty", "x"]
    _ => return None
  }
  let entries : Array[String] = []
  for name in names {
    guard jwk.get(name) is Some(String(value)) else { return None }
    entries.push(
      Json::string(name).stringify() + ":" + Json::string(value).stringify(),
    )
  }
  Some("{" + entries.join(",") + "}")
}

///|
fn jose_hash(alg : String) -> @sha2.Kind {
  if alg.has_suffix("384") {
    Sha384
  } else if alg.has_suffix("512") {
    Sha512
  } else {
    Sha256
  }
}

///|
fn jose_curve(alg : String) -> (@curve.Curve, String) {
  match alg {
    "ES384" => (P384, "P-384")
    "ES512" => (P521, "P-521")
    _ => (P256, "P-256")
  }
}

///|
fn jose_rsa_parameters(alg : String) -> (@rsa.Digest, @rsa.Scheme) {
  let (digest, width) = match jose_hash(alg) {
    Sha384 => (@rsa.Sha384, 48)
    Sha512 => (@rsa.Sha512, 64)
    _ => (@rsa.Sha256, 32)
  }
  (
    digest,
    if alg.has_prefix("PS") {
      @rsa.Pss(salt=Exact(width))
    } else {
      @rsa.Pkcs1
    },
  )
}

///|
fn JoseKey::allows(self : JoseKey, alg : String, operation : String) -> Bool {
  jose_signing_algorithms().contains(alg) &&
  (
    self.key.alg() is None ||
    self.key.alg() == Some(alg) ||
    (
      (alg == "Ed25519" || alg == "EdDSA") &&
      (self.key.alg() == Some("EdDSA") || self.key.alg() == Some("Ed25519"))
    )
  ) &&
  (self.key.usage() is None || self.key.usage() == Some("sig")) &&
  (self.key.ops().is_empty() || self.key.ops().contains(operation))
}

///|
fn JoseKey::signer(
  self : JoseKey,
  alg : String,
) -> Result[&@spec.Signer, String] {
  guard self.allows(alg, "sign") else {
    return Err("JWK is not permitted to sign with this algorithm")
  }
  match self.key.material() {
    Oct(key~) if alg.has_prefix("HS") => {
      let kind = jose_hash(alg)
      guard !key.is_empty() else {
        return Err("Symmetric JWK must not be empty")
      }
      Ok(@jwt.mac(() => @hmac.Hmac::new(key, () => @sha2.Hasher::new(kind~))))
    }
    Rsa(modulus~, exponent~, secret=Some(secret)) if alg.has_prefix("RS") ||
      alg.has_prefix("PS") => {
      let (digest, scheme) = jose_rsa_parameters(alg)
      let key = @rsa.PrivateKey::new(
        modulus,
        exponent,
        secret,
        digest~,
        scheme~,
      ) catch {
        _ => return Err("Invalid RSA signing key")
      }
      Ok(key)
    }
    Ec(curve~, x~, y~, secret=Some(secret)) if alg.has_prefix("ES") => {
      let (selected, required) = jose_curve(alg)
      guard curve == required else {
        return Err("JWK curve does not match algorithm")
      }
      let key = @ecdsa.PrivateKey::with_hash(
        secret,
        () => @sha2.Hasher::new(kind=jose_hash(alg)),
        curve=selected,
      ) catch {
        _ => return Err("Invalid EC signing key")
      }
      guard key.public().xy() == (x, y) else {
        return Err("EC private and public JWK parameters do not match")
      }
      Ok(key)
    }
    Okp(curve="Ed25519", x~, secret=Some(secret)) if alg == "Ed25519" ||
      alg == "EdDSA" => {
      let key = @ed25519.PrivateKey::new(secret) catch {
        _ => return Err("Invalid Ed25519 signing key")
      }
      guard key.public().bytes() == x else {
        return Err("Ed25519 private and public JWK parameters do not match")
      }
      Ok(key)
    }
    _ => Err("JWK type or private material does not match signing algorithm")
  }
}

///|
fn JoseKey::verifier(
  self : JoseKey,
  alg : String,
) -> Result[&@spec.Verifier, String] {
  guard self.allows(alg, "verify") else {
    return Err("JWK is not permitted to verify with this algorithm")
  }
  match self.key.material() {
    Oct(key~) if alg.has_prefix("HS") => {
      let kind = jose_hash(alg)
      guard !key.is_empty() else {
        return Err("Symmetric JWK must not be empty")
      }
      Ok(@jwt.mac(() => @hmac.Hmac::new(key, () => @sha2.Hasher::new(kind~))))
    }
    Rsa(modulus~, exponent~, ..) if alg.has_prefix("RS") || alg.has_prefix("PS") => {
      let (digest, scheme) = jose_rsa_parameters(alg)
      let key = @rsa.PublicKey::new(modulus, exponent, digest~, scheme~) catch {
        _ => return Err("Invalid RSA verification key")
      }
      Ok(key)
    }
    Ec(curve~, x~, y~, ..) if alg.has_prefix("ES") => {
      let (selected, required) = jose_curve(alg)
      guard curve == required else {
        return Err("JWK curve does not match algorithm")
      }
      let point = @ecdsa.PublicKey::of_xy(x, y, curve=selected) catch {
        _ => return Err("Invalid EC verification key")
      }
      let key = @ecdsa.PublicKey::with_hash(
        point.bytes(),
        () => @sha2.Hasher::new(kind=jose_hash(alg)),
        curve=selected,
      ) catch {
        _ => return Err("Invalid EC verification key")
      }
      Ok(key)
    }
    Okp(curve="Ed25519", x~, ..) if alg == "Ed25519" || alg == "EdDSA" => {
      let key = @ed25519.PublicKey::new(x) catch {
        _ => return Err("Invalid Ed25519 verification key")
      }
      Ok(key)
    }
    _ => Err("JWK type does not match verification algorithm")
  }
}

///|
pub fn JoseKey::sign(
  self : JoseKey,
  claims : Json,
  alg : String,
  typ~ : String? = None,
) -> Result[String, String] {
  guard claims is Object(_) else { return Err("JWT claims must be an object") }
  let signer = match self.signer(alg) {
    Ok(signer) => signer
    Err(error) => return Err(error)
  }
  let header : Map[String, Json] = { "alg": Json::string(alg) }
  if self.kid() is Some(kid) {
    header["kid"] = Json::string(kid)
  }
  if typ is Some(typ) {
    header["typ"] = Json::string(typ)
  }
  let encode = fn(value : Json) {
    @base64.encode(
      @utf8.encode(value.stringify()),
      padding=false,
      url_safe=true,
    )
  }
  let input = encode(Json::object(header)) + "." + encode(claims)
  Ok(
    input +
    "." +
    @base64.encode(
      signer.sign(@utf8.encode(input)),
      padding=false,
      url_safe=true,
    ),
  )
}

///|
/// Signature-only verification. Each protocol caller separately applies its
/// own issuer, audience, time, type and replay requirements to the claims.
pub fn JoseKey::verify(
  self : JoseKey,
  token : String,
  allowed : Array[String],
  check_kid~ : Bool = true,
) -> Result[Json, String] {
  let parts = token.split(".").collect()
  guard parts.length() == 3 else { return Err("Invalid compact JWS") }
  guard jwt_part_json(parts[0]) is Some(Object(header)) &&
    header.get("alg") is Some(String(alg)) &&
    allowed.contains(alg) else {
    return Err("JWT algorithm is not allowed")
  }
  if header.contains("crit") || header.get("b64") == Some(Json::boolean(false)) {
    return Err("Unsupported critical JWT header")
  }
  if check_kid &&
    header.get("kid") is Some(String(id)) &&
    self.kid() != Some(id) {
    return Err("JWT key identifier does not match")
  }
  let verifier = match self.verifier(alg) {
    Ok(verifier) => verifier
    Err(error) => return Err(error)
  }
  let signature = decode_b64url(parts[2]) catch {
    _ => return Err("Invalid JWS signature encoding")
  }
  guard verifier.verify(
    @utf8.encode(parts[0].to_owned() + "." + parts[1].to_owned()),
    signature,
  ) else {
    return Err("JWT signature verification failed")
  }
  match jwt_part_json(parts[1]) {
    Some(Object(fields)) => Ok(Json::object(fields))
    _ => Err("Invalid JWT claims")
  }
}
