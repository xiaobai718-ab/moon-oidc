///|
/// Verifying a presented SD-JWT (draft-ietf-oauth-selective-disclosure-jwt).
///
/// The issuer side of this lives in `vci.mbt`: a credential with selective claims
/// carries digests in `_sd`, and it is bound to the wallet's key in `cnf.jwk`. What
/// is left is the relying party's half — checking a presentation, which is what
/// this file does. It is deliberately a plain function: no engine, no store, just
/// the bytes a holder sent plus the nonce the verifier chose.

///|
/// A base64url SHA-256 of `text`, which is what both a disclosure digest and
/// `sd_hash` are computed over.
fn sd_hash(text : StringView) -> String {
  @base64.encode(
    @sha2.hash(@utf8.encode(text), kind=Sha256),
    padding=false,
    url_safe=true,
  )
}

///|
/// One string member of a JWK, or nothing.
fn jwk_field(jwk : Map[String, Json], name : String) -> String {
  match jwk.get(name) {
    Some(String(value)) => value
    _ => ""
  }
}

///|
/// Whether two JWKs name the same key. Only the members that identify the key are
/// compared; a `kid` or `use` on one side is not part of the key.
fn same_jwk(a : Map[String, Json], b : Map[String, Json]) -> Bool {
  let kty = jwk_field(a, "kty")
  guard !kty.is_empty() && kty == jwk_field(b, "kty") else { return false }
  match kty {
    "RSA" =>
      jwk_field(a, "n") == jwk_field(b, "n") &&
      jwk_field(a, "e") == jwk_field(b, "e")
    "EC" =>
      jwk_field(a, "crv") == jwk_field(b, "crv") &&
      jwk_field(a, "x") == jwk_field(b, "x") &&
      jwk_field(a, "y") == jwk_field(b, "y")
    _ => false
  }
}

///|
/// The JSON payload of a compact JWS.
fn sd_jwt_payload(jwt : String) -> Result[Json, String] {
  let parts = jwt.split(".").collect()
  guard parts.length() == 3 else {
    return Err("the issuer-signed JWT is not a JWS")
  }
  let bytes = decode_dpop_part(parts[1]) catch {
    _ => return Err("the issuer-signed JWT has a malformed payload")
  }
  let text = @utf8.decode(bytes) catch {
    _ => return Err("the issuer-signed JWT has a malformed payload")
  }
  let parsed = @json.parse(text) catch {
    _ => return Err("the issuer-signed JWT is not JSON")
  }
  Ok(parsed)
}

///|
/// Verify a presentation: `<issuer-jwt>~<disclosure>…~<key binding JWT>`.
///
/// `verify_issuer` is the caller's signature check over the issuer-signed JWT —
/// this function has no keys of its own. Everything SD-JWT-specific is checked
/// here: every presented disclosure hashes to a digest the credential carries, the
/// binding JWT signs `sd_hash` over exactly this presentation, its `aud`/`nonce`
/// match what the verifier asked for, and its key is the one the credential is
/// bound to in `cnf`.
pub fn verify_sd_jwt_presentation(
  presentation : String,
  audience : String,
  nonce : String,
  now : Int64,
  verify_issuer~ : (String) -> Bool,
) -> Result[Json, String] {
  guard presentation.length() <= 65536 else {
    return Err("the presentation is too large")
  }
  let parts = presentation.split("~").collect()
  guard parts.length() >= 2 else {
    return Err("a presentation needs a key binding JWT")
  }
  let issuer_jwt = parts[0].to_owned()
  let binding = parts[parts.length() - 1].to_owned()
  guard binding.split(".").collect().length() == 3 else {
    return Err("the presentation ends without a key binding JWT")
  }
  let disclosures : Array[String] = []
  for i in 1..<(parts.length() - 1) {
    disclosures.push(parts[i].to_owned())
  }
  // 1. The issuer signed this credential.
  guard verify_issuer(issuer_jwt) else {
    return Err("the issuer signature does not verify")
  }
  let payload = match sd_jwt_payload(issuer_jwt) {
    Ok(payload) => payload
    Err(error) => return Err(error)
  }
  let digests = match payload {
    { "_sd": Array(items), .. } => items
    _ => []
  }
  // 2. Every disclosure a holder presents is one the issuer hashed in.
  for disclosure in disclosures {
    let digest = sd_hash(disclosure)
    guard digests.any(item => {
      match item {
        String(value) => value == digest
        _ => false
      }
    }) else {
      return Err("a disclosure does not match any digest in the credential")
    }
  }
  // 3. The holder proved its key over exactly this presentation.
  let prefix = presentation[:presentation.length() - binding.length()].to_owned()
  guard prefix.has_suffix("~") else {
    return Err("the key binding JWT is not separated by a tilde")
  }
  let binding_parts = binding.split(".").collect()
  let header_bytes = decode_dpop_part(binding_parts[0]) catch {
    _ => return Err("the key binding header is malformed")
  }
  let header_text = @utf8.decode(header_bytes) catch {
    _ => return Err("the key binding header is malformed")
  }
  let header = @json.parse(header_text) catch {
    _ => return Err("the key binding header is not JSON")
  }
  let claims_bytes = decode_dpop_part(binding_parts[1]) catch {
    _ => return Err("the key binding claims are malformed")
  }
  let claims_text = @utf8.decode(claims_bytes) catch {
    _ => return Err("the key binding claims are malformed")
  }
  let claims = @json.parse(claims_text) catch {
    _ => return Err("the key binding claims are not JSON")
  }
  let (jwk, alg) = match header {
    Object(fields) => {
      let jwk = match fields.get("jwk") {
        Some(Object(jwk)) => jwk
        _ => return Err("the key binding carries no jwk header")
      }
      let alg = match fields.get("alg") {
        Some(String(value)) => value
        _ => return Err("the key binding has no alg")
      }
      (jwk, alg)
    }
    _ => return Err("the key binding header is not an object")
  }
  let signature = decode_dpop_part(binding_parts[2]) catch {
    _ => return Err("the key binding signature is malformed")
  }
  ignore(
    verify_dpop_signature(
      jwk,
      alg,
      @utf8.encode(
        binding_parts[0].to_owned() + "." + binding_parts[1].to_owned(),
      ),
      signature,
    ) catch {
      _ => return Err("the key binding signature does not verify")
    },
  )
  let sd_hash_claim = match claims {
    { "sd_hash": String(value), .. } => value
    _ => ""
  }
  guard sd_hash_claim == sd_hash(prefix) else {
    return Err("sd_hash does not cover this presentation")
  }
  let aud_claim = match claims {
    { "aud": String(value), .. } => value
    _ => ""
  }
  guard aud_claim == audience else {
    return Err("the key binding was made for another audience")
  }
  let nonce_claim = match claims {
    { "nonce": String(value), .. } => value
    _ => ""
  }
  guard nonce_claim == nonce else {
    return Err("the key binding answers another nonce")
  }
  let issued = match claims {
    { "iat": Number(value, ..), .. } => value.to_int64()
    _ => 0L
  }
  guard issued > 0L && (issued - now).abs() <= 300L else {
    return Err("the key binding is outside the accepted window")
  }
  // 4. The key that signed the presentation is the one the credential is bound to.
  let bound = match payload {
    { "cnf": { "jwk": Object(jwk), .. }, .. } => jwk
    _ => return Err("the credential is not bound to a holder key")
  }
  guard same_jwk(bound, jwk) else {
    return Err("the key binding does not match the credential's cnf")
  }
  Ok(payload)
}
