///|
fn decode_dpop_part(part : StringView) -> Bytes raise BadInput {
  let sb = StringBuilder()
  sb.write_string(part.to_owned())
  while sb.to_string().length() % 4 != 0 {
    sb.write_char('=')
  }
  @base64.decode(sb.to_string(), url_safe=true) catch {
    _ => raise BadInput("Malformed DPoP proof")
  }
}

///|
fn dpop_json(part : StringView) -> Json raise BadInput {
  let bytes = decode_dpop_part(part)
  let text = @utf8.decode(bytes) catch {
    _ => raise BadInput("Malformed DPoP proof")
  }
  @json.parse(text) catch {
    _ => raise BadInput("Malformed DPoP proof")
  }
}

///|
fn dpop_base64(bytes : BytesView) -> String {
  @base64.encode(bytes, padding=false, url_safe=true)
}

///|
fn dpop_ath(access_token : String) -> String {
  dpop_base64(@sha2.hash(@utf8.encode(access_token), kind=Sha256))
}

///|
/// The proof was well formed but this deployment requires a nonce the client has
/// not presented yet (RFC 9449 §8). The caller answers `use_dpop_nonce` with the
/// current nonce so the client can retry.
suberror DpopNonceRejected {
  DpopNonceMissing(String)
}

///|
/// Verify a DPoP proof (RFC 9449) and return its JWK thumbprint. `ath` is the
/// access-token hash required on resource requests, and `nonce` is the value the
/// deployment requires when it wants proof freshness before the `iat` window
/// closes. Every verified `jti` is remembered so a captured proof cannot be
/// replayed.
fn verify_dpop_proof(
  proof : String,
  htm : String,
  htu : String,
  ath : String?,
  replays : Map[String, Int64],
  now : Int64,
  nonce~ : String? = None,
) -> String raise {
  guard proof.length() <= 8192 else {
    raise BadInput("DPoP proof is too large")
  }
  let parts = proof.split(".").collect()
  guard parts.length() == 3 else { raise BadInput("Malformed DPoP proof") }
  let header = dpop_json(parts[0])
  guard header
    is {
      "typ": String("dpop+jwt"),
      "alg": String("ES256"),
      "jwk": Object(jwk),
      ..
    } else {
    raise BadInput("Unsupported DPoP header")
  }
  guard jwk.get("kty") == Some(Json::string("EC")) &&
    jwk.get("crv") == Some(Json::string("P-256")) else {
    raise BadInput("DPoP requires an EC P-256 key")
  }
  let x = match jwk.get("x") {
    Some(String(value)) => value
    _ => raise BadInput("DPoP JWK has no x")
  }
  let y = match jwk.get("y") {
    Some(String(value)) => value
    _ => raise BadInput("DPoP JWK has no y")
  }
  let x_bytes = decode_dpop_part(x)
  let y_bytes = decode_dpop_part(y)
  let public = @ecdsa.PublicKey::of_xy(x_bytes, y_bytes, curve=@curve.P256) catch {
    _ => raise BadInput("Invalid DPoP public key")
  }
  let signature = decode_dpop_part(parts[2])
  let input = parts[0].to_owned() + "." + parts[1].to_owned()
  guard public.verify(@utf8.encode(input), signature) else {
    raise BadInput("Invalid DPoP signature")
  }
  let claims = match dpop_json(parts[1]) {
    Object(fields) => fields
    _ => raise BadInput("Malformed DPoP claims")
  }
  guard claims.get("htm") == Some(Json::string(htm)) &&
    claims.get("htu") == Some(Json::string(htu)) else {
    raise BadInput("DPoP htm/htu mismatch")
  }
  let jti = match claims.get("jti") {
    Some(String(value)) if !value.is_empty() => value
    _ => raise BadInput("DPoP proof has no jti")
  }
  let issued = match claims.get("iat") {
    Some(Number(value, ..)) => value.to_int64()
    _ => raise BadInput("DPoP proof has no iat")
  }
  guard issued <= now + 60 && now - issued <= 300 else {
    raise BadInput("DPoP proof is expired")
  }
  if nonce is Some(expected) {
    guard claims.get("nonce") == Some(Json::string(expected)) else {
      raise DpopNonceMissing("A DPoP nonce is required")
    }
  }
  if ath is Some(expected) {
    guard claims.get("ath") == Some(Json::string(expected)) else {
      raise BadInput("DPoP ath mismatch")
    }
  }
  let canonical = "{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"" +
    x +
    "\",\"y\":\"" +
    y +
    "\"}"
  let jkt = dpop_base64(@sha2.hash(@utf8.encode(canonical), kind=Sha256))
  // The cache only has to remember proofs inside their acceptance window, so
  // grow it no further than that and drop what can no longer be replayed.
  if replays.length() >= 4096 {
    replays.retain((_, expires) => expires > now)
  }
  let replay_key = jkt + "|" + jti
  match replays.get(replay_key) {
    Some(expires) if expires > now =>
      raise BadInput("DPoP proof was already used")
    _ => ()
  }
  replays[replay_key] = now + 300
  jkt
}

///|
/// One rotating nonce (RFC 9449 §8). Proofs are accepted only with the current
/// value, so a proof prepared before the rotation is rejected and the client
/// retries with the advertised one.
struct DpopNonce {
  mut value : String
  mut expires : Int64
}

///|
fn dpop_nonce_for(
  nonce : DpopNonce,
  random : () -> String,
  now : Int64,
) -> String {
  if nonce.value.is_empty() || nonce.expires <= now {
    nonce.value = random()
    nonce.expires = now + 300
  }
  nonce.value
}

///|
/// RFC 9449 §8: the challenge that accompanies `use_dpop_nonce`. The token
/// endpoint answers with a plain JSON error; a protected resource also names the
/// scheme in `WWW-Authenticate`.
fn dpop_nonce_challenge(status : Int32) -> String {
  if status == 401 {
    "DPoP error=\"use_dpop_nonce\""
  } else {
    ""
  }
}
