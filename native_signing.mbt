///|
/// Generate a persisted private JWK using OS entropy. RSA signing deployments
/// can keep their existing KeyRecord while using these EC/OKP keys alongside it.
pub fn generate_signing_jwk(alg : String, kid : String) -> Result[Json, String] {
  let seed = @env.rand(66).unwrap_or(b"")
  guard seed.length() == 66 else { return Err("OS entropy unavailable") }
  let encode = fn(bytes : BytesView) {
    Json::string(@base64.encode(bytes, padding=false, url_safe=true))
  }
  if alg == "Ed25519" || alg == "EdDSA" {
    let key = @ed25519.PrivateKey::new(seed[:32]) catch {
      _ => return Err("Ed25519 key generation failed")
    }
    return Ok({
      "kty": "OKP",
      "crv": "Ed25519",
      "kid": Json::string(kid),
      "use": "sig",
      "x": encode(key.public().bytes()),
      "d": encode(key.bytes()),
    })
  }
  guard ["ES256", "ES384", "ES512"].contains(alg) else {
    return Err("Unsupported generated signing key algorithm")
  }
  let (curve, name) = jose_curve(alg)
  let key = @ecdsa.PrivateKey::generate(EntropyRecorder::{ log: [], }, curve~) catch {
    _ => return Err("EC key generation failed")
  }
  let (x, y) = key.public().xy()
  Ok({
    "kty": "EC",
    "crv": Json::string(name),
    "kid": Json::string(kid),
    "use": "sig",
    "x": encode(x),
    "y": encode(y),
    "d": encode(key.bytes()),
  })
}

///|
/// Use a legacy RSA key with an explicitly selected RSASSA algorithm.
pub fn sign_rsa_jwt(
  key : @rsa.PrivateKey,
  kid : String,
  claims : Json,
  alg : String,
  typ~ : String? = None,
) -> Result[String, String] {
  guard ["RS256", "RS384", "RS512", "PS256", "PS384", "PS512"].contains(alg) else {
    return Err("Unsupported RSA signing algorithm")
  }
  let (digest, scheme) = jose_rsa_parameters(alg)
  let key = key.with_scheme(digest~, scheme~)
  let header : Map[String, Json] = {
    "alg": Json::string(alg),
    "kid": Json::string(kid),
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
    @base64.encode(key.sign(@utf8.encode(input)), padding=false, url_safe=true),
  )
}
