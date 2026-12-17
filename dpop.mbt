///|
/// DPoP (RFC 9449) proof verification. This is protocol logic rather than host
/// glue, so it lives with the engine: a host verifies a proof, gets the JWK
/// thumbprint back, and binds it to the tokens it issues.

///|
/// A DPoP proof that cannot be accepted. The reason is for logs and tests; the
/// host answers a single `invalid_dpop_proof` style error.
pub suberror DpopRejected {
  DpopInvalid(String)
}

///|
/// The proof was well formed but this deployment requires a nonce the client has
/// not presented yet (RFC 9449 §8). The caller answers `use_dpop_nonce` with the
/// current nonce so the client can retry.
pub suberror DpopNonceRejected {
  DpopNonceMissing(String)
}

///|
fn decode_dpop_part(part : StringView) -> Bytes raise DpopRejected {
  let sb = StringBuilder()
  sb.write_string(part.to_owned())
  while sb.to_string().length() % 4 != 0 {
    sb.write_char('=')
  }
  @base64.decode(sb.to_string(), url_safe=true) catch {
    _ => raise DpopInvalid("Malformed DPoP proof")
  }
}

///|
fn dpop_json(part : StringView) -> Json raise DpopRejected {
  let bytes = decode_dpop_part(part)
  let text = @utf8.decode(bytes) catch {
    _ => raise DpopInvalid("Malformed DPoP proof")
  }
  @json.parse(text) catch {
    _ => raise DpopInvalid("Malformed DPoP proof")
  }
}

///|
fn dpop_base64(bytes : BytesView) -> String {
  @base64.encode(bytes, padding=false, url_safe=true)
}

///|
/// The `ath` claim of a resource request: base64url(SHA-256(access token)).
pub fn dpop_ath(access_token : String) -> String {
  dpop_base64(@sha2.hash(@utf8.encode(access_token), kind=Sha256))
}

///|
/// One rotating nonce (RFC 9449 §8). Proofs are accepted only with the current
/// value, so a proof prepared before the rotation is rejected and the client
/// retries with the advertised one.
pub(all) struct DpopNonce {
  mut value : String
  mut expires : Int64
}

///|
/// The nonce to advertise, rotating it once the previous value has expired.
pub fn dpop_nonce_for(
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
pub fn dpop_nonce_challenge(status : Int32) -> String {
  if status == 401 {
    "DPoP error=\"use_dpop_nonce\""
  } else {
    ""
  }
}

///|
/// Verify a DPoP proof (RFC 9449) and return its JWK thumbprint. `ath` is the
/// access-token hash required on resource requests, and `nonce` is the value the
/// deployment requires when it wants proof freshness before the `iat` window
/// closes. Every verified `jti` is remembered so a captured proof cannot be
/// replayed.
pub fn verify_dpop_proof(
  proof : String,
  htm : String,
  htu : String,
  ath : String?,
  replays : Map[String, Int64],
  now : Int64,
  nonce~ : String? = None,
  on_replay~ : ((String, String) -> Unit)? = None,
  on_expire~ : ((String) -> Unit)? = None,
  allowed_algs~ : Array[String] = ["ES256", "RS256", "PS256"],
) -> String raise {
  guard proof.length() <= 8192 else {
    raise DpopInvalid("DPoP proof is too large")
  }
  let parts = proof.split(".").collect()
  guard parts.length() == 3 else { raise DpopInvalid("Malformed DPoP proof") }
  let header = dpop_json(parts[0])
  let (alg, jwk) = match header {
    { "typ": String("dpop+jwt"), "alg": String(alg), "jwk": Object(jwk), .. } =>
      (alg, jwk)
    _ => raise DpopInvalid("Unsupported DPoP header")
  }
  guard allowed_algs.contains(alg) else {
    raise DpopInvalid("Unsupported DPoP algorithm")
  }
  let signature = decode_dpop_part(parts[2])
  let input = parts[0].to_owned() + "." + parts[1].to_owned()
  let canonical = verify_dpop_signature(
    jwk,
    alg,
    @utf8.encode(input),
    signature,
  )
  let claims = match dpop_json(parts[1]) {
    Object(fields) => fields
    _ => raise DpopInvalid("Malformed DPoP claims")
  }
  guard claims.get("htm") == Some(Json::string(htm)) &&
    claims.get("htu") == Some(Json::string(htu)) else {
    raise DpopInvalid("DPoP htm/htu mismatch")
  }
  let jti = match claims.get("jti") {
    Some(String(value)) if !value.is_empty() => value
    _ => raise DpopInvalid("DPoP proof has no jti")
  }
  let issued = match claims.get("iat") {
    Some(Number(value, ..)) => value.to_int64()
    _ => raise DpopInvalid("DPoP proof has no iat")
  }
  guard issued <= now + 60 && now - issued <= 300 else {
    raise DpopInvalid("DPoP proof is expired")
  }
  if nonce is Some(expected) {
    guard claims.get("nonce") == Some(Json::string(expected)) else {
      raise DpopNonceMissing("A DPoP nonce is required")
    }
  }
  if ath is Some(expected) {
    guard claims.get("ath") == Some(Json::string(expected)) else {
      raise DpopInvalid("DPoP ath mismatch")
    }
  }
  let jkt = dpop_base64(@sha2.hash(@utf8.encode(canonical), kind=Sha256))
  // The cache only has to remember proofs inside their acceptance window, so
  // grow it no further than that and drop what can no longer be replayed.
  if replays.length() >= 4096 {
    let expired : Array[String] = []
    for (key, expires) in replays {
      if expires <= now {
        expired.push(key)
      }
    }
    for key in expired {
      replays.remove(key)
      match on_expire {
        Some(notify) => notify(key)
        None => ()
      }
    }
  }
  let replay_key = jkt + "|" + jti
  match replays.get(replay_key) {
    Some(expires) if expires > now =>
      raise DpopInvalid("DPoP proof was already used")
    _ => ()
  }
  replays[replay_key] = now + 300
  match on_replay {
    Some(notify) => notify(jkt, jti)
    None => ()
  }
  jkt
}

///|
/// Rebuild the proof's public key from its inline JWK and check the signature
/// against it. Returns the RFC 7638 canonical JWK, whose SHA-256 is the `jkt`.
/// ES256 uses an EC P-256 key; RS256 and PS256 use an RSA key with the digest
/// fixed at SHA-256, so the algorithm in the header names the padding.
fn verify_dpop_signature(
  jwk : Map[String, Json],
  alg : String,
  input : BytesView,
  signature : BytesView,
) -> String raise DpopRejected {
  let kty = match jwk.get("kty") {
    Some(String(value)) => value
    _ => raise DpopInvalid("DPoP JWK has no kty")
  }
  match (kty, alg) {
    ("EC", "ES256") => {
      guard jwk.get("crv") == Some(Json::string("P-256")) else {
        raise DpopInvalid("DPoP requires an EC P-256 key")
      }
      let x = match jwk.get("x") {
        Some(String(value)) => value
        _ => raise DpopInvalid("DPoP JWK has no x")
      }
      let y = match jwk.get("y") {
        Some(String(value)) => value
        _ => raise DpopInvalid("DPoP JWK has no y")
      }
      let public = @ecdsa.PublicKey::of_xy(
        decode_dpop_part(x),
        decode_dpop_part(y),
        curve=@curve.P256,
      ) catch {
        _ => raise DpopInvalid("Invalid DPoP public key")
      }
      guard public.verify(input, signature) else {
        raise DpopInvalid("Invalid DPoP signature")
      }
      "{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"" +
      x +
      "\",\"y\":\"" +
      y +
      "\"}"
    }
    ("RSA", alg) if alg == "RS256" || alg == "PS256" => {
      let n = match jwk.get("n") {
        Some(String(value)) => value
        _ => raise DpopInvalid("DPoP JWK has no n")
      }
      let e = match jwk.get("e") {
        Some(String(value)) => value
        _ => raise DpopInvalid("DPoP JWK has no e")
      }
      let scheme = if alg == "PS256" {
        @rsa.Pss(salt=@rsa.Salt::Auto)
      } else {
        @rsa.Pkcs1
      }
      let public = @rsa.PublicKey::new(
        decode_dpop_part(n),
        decode_dpop_part(e),
        digest=Sha256,
        scheme~,
      ) catch {
        _ => raise DpopInvalid("Invalid DPoP public key")
      }
      guard public.verify(input, signature) else {
        raise DpopInvalid("Invalid DPoP signature")
      }
      "{\"e\":\"" + e + "\",\"kty\":\"RSA\",\"n\":\"" + n + "\"}"
    }
    _ => raise DpopInvalid("Unsupported DPoP algorithm")
  }
}
