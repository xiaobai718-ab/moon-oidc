///|
/// Identity of a verified client assertion once it has passed signature and
/// claim checks. Only then may it be remembered for replay detection.
priv struct AssertionClaims {
  jti : String
  expires : Int64
}

///|
/// Decode one base64url JWT segment as JSON. A malformed segment is a failed
/// authentication, never a request error that leaks parser details.
fn jwt_part_json(part : StringView) -> Json? {
  let raw = decode_b64url(part) catch { _ => return None }
  let text = @utf8.decode(raw) catch { _ => return None }
  let json = @json.parse(text) catch { _ => return None }
  Some(json)
}

///|
fn json_string_field(fields : Map[String, Json], name : String) -> String? {
  match fields.get(name) {
    Some(String(value)) => Some(value)
    _ => None
  }
}

///|
fn json_time_field(fields : Map[String, Json], name : String) -> Int64? {
  match fields.get(name) {
    Some(Number(value, ..)) => Some(value.to_int64())
    _ => None
  }
}

///|
/// `aud` may be a single string or an array of strings (RFC 7519 §4.1.3).
fn audience_matches(value : Json?, audience : String) -> Bool {
  guard !audience.is_empty() else { return false }
  match value {
    Some(String(value)) => value == audience
    Some(Array(items)) =>
      items.any(item => item is String(value) && value == audience)
    _ => false
  }
}

///|
/// HS256 uses the raw UTF-8 bytes of the registered symmetric key.
fn verify_hs256(
  key : String,
  signing_input : String,
  signature : BytesView,
) -> Bool {
  let expected = hmac_sha256(@utf8.encode(key), @utf8.encode(signing_input))
  constant_time_equal(expected, signature)
}

///|
/// RS256 verification against one registered public JWK.
fn verify_rs256(
  jwk : Jwk,
  signing_input : String,
  signature : BytesView,
) -> Bool {
  let modulus = decode_b64url(jwk.n) catch { _ => return false }
  let exponent = decode_b64url(jwk.e) catch { _ => return false }
  let key = @rsa.PublicKey::new(modulus, exponent, digest=Sha256, scheme=Pkcs1) catch {
    _ => return false
  }
  key.verify(@utf8.encode(signing_input), signature)
}

///|
/// Pick the registered key by `kid`, or the only key when `kid` is absent.
fn verify_rs256_assertion(
  jwks : Array[Jwk],
  header : Json,
  signing_input : String,
  signature : BytesView,
) -> Bool {
  let kid = match header {
    { "kid": String(kid), .. } => Some(kid)
    _ => None
  }
  if kid is Some(wanted) {
    jwks.any(jwk => {
      jwk.kid == wanted && verify_rs256(jwk, signing_input, signature)
    })
  } else if jwks.length() == 1 {
    verify_rs256(jwks[0], signing_input, signature)
  } else {
    false
  }
}

///|
/// Verify a client assertion end to end: compact JWS shape, algorithm bound to
/// the registered method, signature, and the RFC 7523 claims this server
/// requires (`iss`/`sub` identify the client, `aud` is this endpoint, `exp` is
/// future, and a non-empty `jti` makes replay detection possible).
fn verify_client_assertion(
  client : Client,
  assertion : String,
  audience : String,
  issuer : String,
  now : Int64,
  allowed_algs~ : Array[String] = ["HS256", "RS256"],
  clock_tolerance~ : Int64 = 0,
) -> AssertionClaims? {
  guard assertion.length() <= 8192 else { return None }
  let parts = assertion.split(".").collect()
  guard parts.length() == 3 else { return None }
  let header = match jwt_part_json(parts[0]) {
    Some(header) => header
    None => return None
  }
  let payload = match jwt_part_json(parts[1]) {
    Some(payload) => payload
    None => return None
  }
  let header_alg = match header {
    { "alg": String(alg), .. } => alg
    _ => return None
  }
  guard allowed_algs.contains(header_alg) else { return None }
  let signature = decode_b64url(parts[2]) catch { _ => return None }
  let signing_input = parts[0].to_owned() + "." + parts[1].to_owned()
  let signature_ok = match client.auth_method {
    "client_secret_jwt" =>
      match (header, client.jwt_secret) {
        ({ "alg": String("HS256"), .. }, Some(key)) =>
          verify_hs256(key, signing_input, signature)
        _ => false
      }
    "private_key_jwt" =>
      match header {
        { "alg": String("RS256"), .. } =>
          verify_rs256_assertion(client.jwks, header, signing_input, signature)
        _ => false
      }
    _ => false
  }
  guard signature_ok else { return None }
  let claims = match payload {
    Object(fields) => fields
    _ => return None
  }
  let jti = match json_string_field(claims, "jti") {
    Some(jti) if !jti.is_empty() => jti
    _ => return None
  }
  guard json_string_field(claims, "iss") == Some(client.client_id) &&
    json_string_field(claims, "sub") == Some(client.client_id) else {
    return None
  }
  // RFC 7523 deployments use the endpoint URL; upstream also accepts the
  // issuer and token endpoint URL, so a shared assertion remains portable.
  guard audience_matches(claims.get("aud"), audience) ||
    audience_matches(claims.get("aud"), issuer) ||
    audience_matches(claims.get("aud"), issuer + "/token") else {
    return None
  }
  let expires = match json_time_field(claims, "exp") {
    Some(expires) => expires
    None => return None
  }
  guard expires + clock_tolerance > now else { return None }
  match json_time_field(claims, "iat") {
    Some(issued) => if issued > now + clock_tolerance { return None }
    None => ()
  }
  match json_time_field(claims, "nbf") {
    Some(not_before) => if not_before > now + clock_tolerance { return None }
    None => ()
  }
  Some({ jti, expires, })
}

///|
/// The unverified `sub` of a compact JWS, used only to choose which registered
/// client should verify it when the request omits `client_id`. The value is not
/// authentication until `verify_client_assertion` succeeds.
pub fn client_assertion_subject(assertion : String) -> String? {
  guard assertion.length() <= 8192 else { return None }
  let parts = assertion.split(".").collect()
  guard parts.length() == 3 else { return None }
  let payload = match jwt_part_json(parts[1]) {
    Some(payload) => payload
    None => return None
  }
  match payload {
    Object(fields) => json_string_field(fields, "sub")
    _ => None
  }
}
