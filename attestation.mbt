///|
/// OAuth 2.0 Attestation-Based Client Authentication (draft-ietf-oauth-attestation-based-client-auth-12).
///
/// A client proves it holds a Client Attestation JWT by presenting that JWT
/// (`OAuth-Client-Attestation`) plus a proof of possession: either a separate
/// Client Attestation PoP JWT (`OAuth-Client-Attestation-PoP`) or a DPoP proof
/// used in combined mode. The attestation JWT is signed by the client's
/// registered attester key (`client.jwks`), and its `cnf.jwk` names the public
/// key that signs the proof.

///|
priv struct CompactJws {
  header : Json
  payload : Json
  signing_input : String
  signature : Bytes
}

///|
fn parse_compact_jws(
  token : String,
  max_length~ : Int32 = 16384,
) -> CompactJws? {
  guard token.length() <= max_length else { return None }
  let parts = token.split(".").collect()
  guard parts.length() == 3 else { return None }
  let header = match jwt_part_json(parts[0]) {
    Some(value) => value
    None => return None
  }
  let payload = match jwt_part_json(parts[1]) {
    Some(value) => value
    None => return None
  }
  let signature = decode_b64url(parts[2]) catch { _ => return None }
  Some({
    header,
    payload,
    signing_input: parts[0].to_owned() + "." + parts[1].to_owned(),
    signature,
  })
}

///|
fn jws_header_string(header : Json, name : String) -> String? {
  match header {
    Object(fields) =>
      match fields.get(name) {
        Some(String(value)) => Some(value)
        _ => None
      }
    _ => None
  }
}

///|
fn jws_payload_fields(payload : Json) -> Map[String, Json]? {
  match payload {
    Object(fields) => Some(fields)
    _ => None
  }
}

///|
/// RFC 7638 JWK thumbprint for a public RSA or EC JWK.
fn jwk_thumbprint(jwk : Map[String, Json]) -> String? {
  let canonical = match jwk.get("kty") {
    Some(String("RSA")) =>
      match (jwk.get("e"), jwk.get("n")) {
        (Some(String(e)), Some(String(n))) =>
          "{\"e\":\"" + e + "\",\"kty\":\"RSA\",\"n\":\"" + n + "\"}"
        _ => return None
      }
    Some(String("EC")) =>
      match (jwk.get("crv"), jwk.get("x"), jwk.get("y")) {
        (Some(String(crv)), Some(String(x)), Some(String(y))) =>
          "{\"crv\":\"" +
          crv +
          "\",\"kty\":\"EC\",\"x\":\"" +
          x +
          "\",\"y\":\"" +
          y +
          "\"}"
        _ => return None
      }
    _ => return None
  }
  let digest = @sha2.hash(@utf8.encode(canonical), kind=Sha256)
  Some(@base64.encode(digest, padding=false, url_safe=true))
}

///|
/// Check that `cnf.jwk` is a public key: present, with a string `kty` and none
/// of the private-key members the draft forbids.
fn cnf_public_jwk(payload : Map[String, Json]) -> Map[String, Json]? {
  let cnf = match payload.get("cnf") {
    Some(Object(fields)) => fields
    _ => return None
  }
  let jwk = match cnf.get("jwk") {
    Some(Object(fields)) => fields
    _ => return None
  }
  match jwk.get("kty") {
    Some(String(_)) => ()
    _ => return None
  }
  guard !jwk.contains("d") && !jwk.contains("priv") && !jwk.contains("k") else {
    return None
  }
  Some(jwk)
}

///|
/// Verify the Client Attestation JWT: JOSE type, algorithm, signature by one of
/// the client's registered attester keys, and the required claims.
fn verify_attestation_jwt(
  client : Client,
  attestation : String,
  allowed_algs : Array[String],
  now : Int64,
  clock_tolerance : Int64,
  resolver : AttestationKeyResolver?,
) -> Result[(Map[String, Json], Map[String, Json]), String] {
  let jws = match parse_compact_jws(attestation) {
    Some(value) => value
    None => return Err("invalid OAuth-Client-Attestation format")
  }
  guard jws_header_string(jws.header, "typ") ==
    Some("oauth-client-attestation+jwt") else {
    return Err("invalid OAuth-Client-Attestation type")
  }
  let alg = match jws_header_string(jws.header, "alg") {
    Some(value) => value
    None => return Err("invalid OAuth-Client-Attestation algorithm")
  }
  guard alg == "RS256" && allowed_algs.contains(alg) else {
    return Err("unsupported OAuth-Client-Attestation algorithm")
  }
  let keys = match resolver {
    Some(resolve) =>
      match resolve(jws.header, jws.payload, client) {
        Ok(keys) => keys
        Err(reason) => return Err(reason)
      }
    None => client.jwks
  }
  let signature_ok = verify_rs256_assertion(
    keys,
    jws.header,
    jws.signing_input,
    jws.signature,
  )
  guard signature_ok else {
    return Err("invalid OAuth-Client-Attestation signature")
  }
  let claims = match jws_payload_fields(jws.payload) {
    Some(fields) => fields
    None => return Err("invalid OAuth-Client-Attestation claims")
  }
  guard json_string_field(claims, "sub") == Some(client.client_id) else {
    return Err("OAuth-Client-Attestation sub does not match client_id")
  }
  let issued = match json_time_field(claims, "iat") {
    Some(value) => value
    None => return Err("OAuth-Client-Attestation is missing iat")
  }
  guard issued <= now + clock_tolerance else {
    return Err("OAuth-Client-Attestation iat is in the future")
  }
  let expires = match json_time_field(claims, "exp") {
    Some(value) => value
    None => return Err("OAuth-Client-Attestation is missing exp")
  }
  guard expires + clock_tolerance > now else {
    return Err("OAuth-Client-Attestation is expired")
  }
  let jwk = match cnf_public_jwk(claims) {
    Some(value) => value
    None => return Err("invalid cnf.jwk")
  }
  Ok((claims, jwk))
}

///|
/// Verify a Client Attestation PoP JWT signed by `cnf.jwk`.
fn verify_attestation_pop_jwt(
  cnf_jwk : Map[String, Json],
  pop : String,
  issuer : String,
  allowed_algs : Array[String],
  now : Int64,
  clock_tolerance : Int64,
) -> Result[Map[String, Json], String] {
  let jws = match parse_compact_jws(pop) {
    Some(value) => value
    None => return Err("invalid OAuth-Client-Attestation-PoP format")
  }
  guard jws_header_string(jws.header, "typ") ==
    Some("oauth-client-attestation-pop+jwt") else {
    return Err("invalid OAuth-Client-Attestation-PoP type")
  }
  let alg = match jws_header_string(jws.header, "alg") {
    Some(value) => value
    None => return Err("invalid OAuth-Client-Attestation-PoP algorithm")
  }
  guard allowed_algs.contains(alg) else {
    return Err("unsupported OAuth-Client-Attestation-PoP algorithm")
  }
  let canonical = verify_dpop_signature(
    cnf_jwk,
    alg,
    @utf8.encode(jws.signing_input),
    jws.signature,
  ) catch {
    _ => return Err("invalid OAuth-Client-Attestation-PoP signature")
  }
  ignore(canonical)
  let claims = match jws_payload_fields(jws.payload) {
    Some(fields) => fields
    None => return Err("invalid OAuth-Client-Attestation-PoP claims")
  }
  guard claims.get("aud") == Some(Json::string(issuer)) else {
    return Err("OAuth-Client-Attestation-PoP aud mismatch")
  }
  let jti = match json_string_field(claims, "jti") {
    Some(value) if !value.is_empty() => value
    _ => return Err("OAuth-Client-Attestation-PoP is missing jti")
  }
  ignore(jti)
  let issued = match json_time_field(claims, "iat") {
    Some(value) => value
    None => return Err("OAuth-Client-Attestation-PoP is missing iat")
  }
  guard issued <= now + clock_tolerance else {
    return Err("OAuth-Client-Attestation-PoP iat is in the future")
  }
  Ok(claims)
}

///|
fn unverified_jws_payload(token : String) -> Map[String, Json]? {
  guard token.length() <= 16384 else { return None }
  let parts = token.split(".").collect()
  guard parts.length() == 3 else { return None }
  match jwt_part_json(parts[1]) {
    Some(Object(fields)) => Some(fields)
    _ => None
  }
}

///|
/// The unverified `sub` of a Client Attestation JWT, used only to choose which
/// registered client should verify it. The value is not authentication until
/// `Provider::authenticate_client` succeeds.
pub fn attestation_subject(attestation : String) -> String? {
  match unverified_jws_payload(attestation) {
    Some(fields) => json_string_field(fields, "sub")
    None => None
  }
}

///|
fn attestation_error(signal : Bool, message : String) -> OAuthError {
  if signal {
    oauth_error("invalid_client_attestation", message)
  } else {
    oauth_error("invalid_client", "Client authentication failed")
  }
}

///|
/// Validate the attestation JWT and its proof of possession. `signal` selects
/// the upstream error code used when attestation is an additional security
/// signal rather than the client authentication method.
fn Provider::validate_client_attestation(
  self : Provider,
  client : Client,
  attestation : String?,
  attestation_pop : String?,
  dpop_jkt : String?,
  dpop_proof : String?,
  signal~ : Bool,
  now~ : Int64,
) -> Result[Unit, OAuthError] {
  let allowed_algs = self.enabled_jwa.attest_signing_alg_values()
  let attestation = match attestation {
    Some(value) => value
    None =>
      return Err(attestation_error(signal, "oauth-client-attestation missing"))
  }
  let clock_tolerance = self.clock_tolerance
  let (attestation_claims, cnf_jwk) = match
    verify_attestation_jwt(
      client,
      attestation,
      allowed_algs,
      now,
      clock_tolerance,
      self.attestation_key_resolver,
    ) {
    Ok(value) => value
    Err(reason) => return Err(attestation_error(signal, reason))
  }
  let combined = attestation_pop is None && dpop_proof is Some(_)
  if combined {
    let presented_jkt = match dpop_jkt {
      Some(value) => value
      None => return Err(attestation_error(signal, "DPoP proof missing"))
    }
    let proof = match dpop_proof {
      Some(value) => value
      None => return Err(attestation_error(signal, "DPoP proof missing"))
    }
    let expected_jkt = match jwk_thumbprint(cnf_jwk) {
      Some(value) => value
      None => return Err(attestation_error(signal, "invalid cnf.jwk"))
    }
    guard presented_jkt == expected_jkt else {
      return Err(
        attestation_error(
          signal, "DPoP proof key does not match the Client Attestation key",
        ),
      )
    }
    let proof_claims = match unverified_jws_payload(proof) {
      Some(fields) => fields
      None => return Err(attestation_error(signal, "DPoP proof missing"))
    }
    match proof_claims.get("nonce") {
      Some(String(value)) if !value.is_empty() => ()
      _ =>
        return Err(
          oauth_error("use_dpop_nonce", "nonce is required in the DPoP proof"),
        )
    }
    match self.attestation_validator {
      Some(validate) =>
        match
          validate(
            client,
            Json::object(attestation_claims),
            Json::object(proof_claims),
          ) {
          Ok(_) => ()
          Err(error) => return Err(error)
        }
      None => ()
    }
    return Ok(())
  }
  let pop = match attestation_pop {
    Some(value) => value
    None =>
      return Err(
        attestation_error(signal, "oauth-client-attestation-pop missing"),
      )
  }
  let pop_claims = match
    verify_attestation_pop_jwt(
      cnf_jwk,
      pop,
      self.issuer,
      allowed_algs,
      now,
      clock_tolerance,
    ) {
    Ok(value) => value
    Err(reason) => return Err(attestation_error(signal, reason))
  }
  let jti = match json_string_field(pop_claims, "jti") {
    Some(value) => value
    None => return Err(attestation_error(signal, "missing jti"))
  }
  match self.attestation_validator {
    Some(validate) =>
      match
        validate(
          client,
          Json::object(attestation_claims),
          Json::object(pop_claims),
        ) {
        Ok(_) => ()
        Err(error) => return Err(error)
      }
    None => ()
  }
  let replay_ok = self.remember_assertion(
    "attest-pop:" + client.client_id,
    { jti, expires: now + challenge_ok_window, },
    now,
  )
  guard replay_ok else {
    return Err(
      attestation_error(
        signal, "oauth-client-attestation-pop tokens must only be used once",
      ),
    )
  }
  let challenge = match json_string_field(pop_claims, "challenge") {
    Some(value) => value
    None =>
      return Err(
        oauth_error(
          "use_attestation_challenge", "OAuth-Client-Attestation-Challenge is required",
        ),
      )
  }
  guard self.check_attest_challenge(challenge, now) else {
    return Err(
      oauth_error(
        "use_attestation_challenge", "OAuth-Client-Attestation-Challenge is invalid",
      ),
    )
  }
  Ok(())
}
