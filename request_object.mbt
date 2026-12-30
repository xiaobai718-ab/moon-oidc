///|
/// Turn the `request` parameter into the signed JWT the rest of JAR reads. A
/// five-part value is an encrypted request object (RFC 9101 §5.3): it is opened
/// with the deployment's decryption key, and a deployment without one refuses it
/// rather than pretending the parameter is malformed.
pub fn AuthorizationServer::open_request_object(
  self : AuthorizationServer,
  value : String,
  client_id~ : String? = None,
) -> Result[String, OAuthError] {
  guard self.provider.features().request_objects() else {
    return Err(
      oauth_error("request_not_supported", "Request objects are not enabled"),
    )
  }
  let parts = value.split(".").collect()
  match parts.length() {
    3 => Ok(value)
    5 => {
      guard self.provider.features().encryption() else {
        return Err(
          oauth_error(
            "invalid_request", "Encrypted request objects are disabled",
          ),
        )
      }
      let header = match jwt_part_json(parts[0]) {
        Some({ "alg": String(alg), "enc": String(enc), .. }) => (alg, enc)
        _ => return Err(request_object_error())
      }
      guard self.provider.enabled_jwa
        .request_object_encryption_alg_values()
        .contains(header.0) &&
        self.provider.enabled_jwa
        .request_object_encryption_enc_values()
        .contains(header.1) else {
        return Err(
          oauth_error(
            "invalid_request", "Unsupported request encryption algorithm",
          ),
        )
      }
      if symmetric_jwe(header.0) {
        let secret = match client_id {
          Some(id) =>
            match self.provider.client(id) {
              Some(client) => client.jwt_secret
              None => None
            }
          None => None
        }
        return match open_request_object(value, shared_secret=secret) {
          Ok(jwt) => Ok(jwt)
          Err(_) =>
            Err(
              oauth_error(
                "invalid_request", "Cannot decrypt the request object",
              ),
            )
        }
      }
      match self.provider.issuer_jwks() {
        Some(jwks) =>
          match jwks.decrypt_request_object(value) {
            Ok(jwt) => Ok(jwt)
            Err(_) =>
              Err(
                oauth_error(
                  "invalid_request", "Cannot decrypt the request object",
                ),
              )
          }
        None => {
          let decrypt = match self.request_decrypt {
            Some(decrypt) => decrypt
            None =>
              return Err(
                oauth_error(
                  "invalid_request", "Encrypted request objects are not enabled on this deployment",
                ),
              )
          }
          match decrypt(value) {
            Ok(jwt) => Ok(jwt)
            Err(_) =>
              return Err(
                oauth_error(
                  "invalid_request", "Cannot decrypt the request object",
                ),
              )
          }
        }
      }
    }
    _ => Err(request_object_error())
  }
}

///|
/// Select the client named by a signed request object before its signature is
/// checked. Prefer an explicit `client_id`, otherwise `iss` (RFC 9101).
pub fn request_object_client_id(jwt : String) -> String? {
  let parts = jwt.split(".").collect()
  guard parts.length() == 3 else { return None }
  let payload = match jwt_part_json(parts[1]) {
    Some(payload) => payload
    None => return None
  }
  let fields = match payload {
    Object(fields) => fields
    _ => return None
  }
  match json_string_field(fields, "client_id") {
    Some(client_id) => Some(client_id)
    None => json_string_field(fields, "iss")
  }
}

///|
fn request_object_error() -> OAuthError {
  oauth_error("invalid_request", "Invalid request object")
}

///|
/// Verify a JAR request object with the client's registered key. The object is
/// signed by the same material used for `client_secret_jwt` (HS256) or
/// `private_key_jwt` (RS256); a client without such material cannot use JAR.
fn verify_request_object(
  client : Client,
  jwt : String,
  issuer : String,
  now : Int64,
  allowed_algs~ : Array[String] = jwa_supported_request_object_signing(),
  clock_tolerance~ : Int64 = 0,
  check_issued~ : Bool = true,
  fapi_profile~ : String? = None,
) -> Result[Json, OAuthError] {
  guard jwt.length() <= 16384 else { return Err(request_object_error()) }
  let parts = jwt.split(".").collect()
  guard parts.length() == 3 else { return Err(request_object_error()) }
  let header = match jwt_part_json(parts[0]) {
    Some(header) => header
    None => return Err(request_object_error())
  }
  let payload = match jwt_part_json(parts[1]) {
    Some(payload) => payload
    None => return Err(request_object_error())
  }
  let header_alg = match header {
    { "alg": String(alg), .. } => alg
    _ => return Err(request_object_error())
  }
  guard allowed_algs.contains(header_alg) else {
    return Err(request_object_error())
  }
  match client.request_object_signing_alg {
    Some(expected) =>
      if header_alg != expected {
        return Err(request_object_error())
      }
    None => ()
  }
  let signature_ok = client.verify_jose(jwt, header_alg)
  guard signature_ok else { return Err(request_object_error()) }
  let claims = match payload {
    Object(fields) => fields
    _ => return Err(request_object_error())
  }
  guard json_string_field(claims, "iss") == Some(client.client_id) &&
    audience_matches(claims.get("aud"), issuer) else {
    return Err(request_object_error())
  }
  let expires = match json_time_field(claims, "exp") {
    Some(expires) => expires
    None => return Err(request_object_error())
  }
  guard expires + clock_tolerance > now else {
    return Err(request_object_error())
  }
  match json_time_field(claims, "iat") {
    Some(issued) =>
      if check_issued && issued > now + clock_tolerance {
        return Err(request_object_error())
      }
    None => ()
  }
  match json_time_field(claims, "nbf") {
    Some(not_before) =>
      if not_before > now + clock_tolerance {
        return Err(request_object_error())
      }
    None => ()
  }
  if fapi_profile is Some(_) {
    let not_before = match json_time_field(claims, "nbf") {
      Some(value) => value
      None => return Err(request_object_error())
    }
    let difference = expires - not_before
    guard difference > 0L && difference <= 3600L else {
      return Err(request_object_error())
    }
  }
  Ok(payload)
}

///|
fn required_object_string(
  fields : Map[String, Json],
  name : String,
) -> Result[String, OAuthError] {
  match json_string_field(fields, name) {
    Some(value) if !value.is_empty() => Ok(value)
    _ => Err(request_object_error())
  }
}

///|
/// Turn a verified request object into the authorization request the engine
/// consumes. Query parameters are ignored by the caller, so a signed object
/// cannot be mixed with tampered duplicates.
pub fn authorization_request_from_request_object(
  client : Client,
  jwt : String,
  issuer : String,
  now : Int64,
  allowed_algs~ : Array[String] = jwa_supported_request_object_signing(),
  extra_params~ : Array[String] = [],
  clock_tolerance~ : Int64 = 0,
  fapi_profile~ : String? = None,
) -> Result[AuthorizationRequest, OAuthError] {
  let payload = match
    verify_request_object(
      client,
      jwt,
      issuer,
      now,
      allowed_algs~,
      clock_tolerance~,
      fapi_profile~,
    ) {
    Ok(payload) => payload
    Err(error) => return Err(error)
  }
  let fields = match payload {
    Object(fields) => fields
    _ => return Err(request_object_error())
  }
  match json_string_field(fields, "client_id") {
    Some(client_id) if client_id != client.client_id =>
      return Err(request_object_error())
    _ => ()
  }
  let response_type = match required_object_string(fields, "response_type") {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let redirect_uri = match required_object_string(fields, "redirect_uri") {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let scope = match required_object_string(fields, "scope") {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let code_challenge = match required_object_string(fields, "code_challenge") {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let code_challenge_method = match
    required_object_string(fields, "code_challenge_method") {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let response_mode = match fields.get("response_mode") {
    Some(String(value)) => Some(value)
    Some(_) => return Err(request_object_error())
    None => None
  }
  let state = match fields.get("state") {
    Some(String(value)) => Some(value)
    Some(_) => return Err(request_object_error())
    None => None
  }
  let nonce = match fields.get("nonce") {
    Some(String(value)) => Some(value)
    Some(_) => return Err(request_object_error())
    None => None
  }
  let prompt = match fields.get("prompt") {
    Some(String(value)) => Some(value)
    Some(_) => return Err(request_object_error())
    None => None
  }
  let max_age = match fields.get("max_age") {
    Some(Number(value, ..)) => Some(value.to_int64())
    Some(_) => return Err(request_object_error())
    None => None
  }
  let acr_values = match fields.get("acr_values") {
    Some(String(value)) => Some(value)
    Some(_) => return Err(request_object_error())
    None => None
  }
  let claims = match fields.get("claims") {
    Some(String(value)) => Some(value)
    Some(_) => return Err(request_object_error())
    None => None
  }
  let resources = match fields.get("resource") {
    Some(String(value)) => [value]
    Some(Array(items)) => {
      let values : Array[String] = []
      for item in items {
        guard item is String(value) else { return Err(request_object_error()) }
        values.push(value)
      }
      values
    }
    Some(_) => return Err(request_object_error())
    None => []
  }
  let extra : Map[String, Json] = Map([])
  for name in extra_params {
    match fields.get(name) {
      Some(value) => extra[name] = value
      None => ()
    }
  }
  Ok({
    client_id: client.client_id,
    redirect_uri,
    response_type,
    response_mode,
    scope,
    code_challenge,
    code_challenge_method,
    state,
    nonce,
    prompt,
    max_age,
    acr_values,
    claims,
    resources,
    authorization_details: [],
    extra,
  })
}
