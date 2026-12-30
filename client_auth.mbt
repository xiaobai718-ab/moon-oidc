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
  allowed_algs~ : Array[String] = jwa_supported_client_auth_signing(),
  clock_tolerance~ : Int64 = 0,
  require_issuer_audience~ : Bool = false,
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
  if client.jose.auth_alg() is Some(expected) && header_alg != expected {
    return None
  }
  let signature_ok = match client.auth_method {
    "client_secret_jwt" =>
      header_alg.has_prefix("HS") && client.verify_jose(assertion, header_alg)
    "private_key_jwt" =>
      !header_alg.has_prefix("HS") && client.verify_jose(assertion, header_alg)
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
  if require_issuer_audience && !audience_matches(claims.get("aud"), issuer) {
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
