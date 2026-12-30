///|
/// Validate a CIBA Request Object separately from authorization JAR: CIBA has
/// its own registered signing algorithm, requires four replay/time claims,
/// and does not accept encrypted request objects (upstream v9.16.1).
pub fn Provider::ciba_request_object(
  self : Provider,
  client : Client,
  jwt : String,
  now : Int64,
) -> Result[Json, OAuthError] {
  guard self.features().request_objects() else {
    return Err(
      oauth_error("request_not_supported", "Request objects are disabled"),
    )
  }
  guard jwt.split(".").count() == 3 else {
    return Err(
      oauth_error(
        "invalid_request", "CIBA requires a signed, unencrypted Request Object",
      ),
    )
  }
  let allowed_algs = self.enabled_jwa
    .request_object_signing_alg_values()
    .filter(alg => !alg.has_prefix("HS"))
  let verification_client = {
    ..client,
    request_object_signing_alg: client.ciba.request_signing_alg,
  }
  let payload = match
    verify_request_object(
      verification_client,
      jwt,
      self.issuer(),
      now,
      allowed_algs~,
      clock_tolerance=self.clock_tolerance,
      check_issued=false,
      fapi_profile=self.fapi_profile,
    ) {
    Ok(payload) => payload
    Err(error) => return Err(error)
  }
  guard payload is Object(fields) else { return Err(request_object_error()) }
  guard json_time_field(fields, "iat") is Some(_) &&
    json_time_field(fields, "nbf") is Some(_) &&
    fields.get("jti") is Some(String(_)) else {
    return Err(
      oauth_error(
        "invalid_request", "CIBA Request Object requires exp, iat, nbf and jti",
      ),
    )
  }
  if fields.contains("request") || fields.contains("request_uri") {
    return Err(
      oauth_error("invalid_request", "Nested Request Objects are forbidden"),
    )
  }
  if fields.get("client_id") is Some(value) &&
    value != Json::string(client.client_id) {
    return Err(
      oauth_error("invalid_request", "Request Object client_id mismatch"),
    )
  }
  Ok(payload)
}
