///|
/// JSON input to the development validation endpoint. This does not issue a code.
#derive(Eq, Debug, @json.FromJson)
pub(all) struct AuthorizationRequest {
  client_id : String
  redirect_uri : String
  response_type : String
  scope : String
  code_challenge : String
  code_challenge_method : String
  state : String?
  nonce : String?
}

///|
/// A checked request ready for a future authentication/consent interaction.
#derive(Eq, Debug, @json.ToJson)
pub(all) struct ValidatedAuthorization {
  client_id : String
  redirect_uri : String
  scopes : Array[String]
  code_challenge : String
  state : String?
  nonce : String?
}

///|
#derive(Eq, Debug, @json.ToJson)
pub(all) struct OAuthError {
  error : String
  error_description : String
}

///|
/// Validate before creating a login interaction. Errors must not be redirected
/// to an unvalidated redirect_uri. PKCE here checks syntax only; verifier hashing
/// belongs to the future token exchange implementation.
pub fn Provider::validate_authorization(
  self : Provider,
  request : AuthorizationRequest,
) -> Result[ValidatedAuthorization, OAuthError] {
  let client = match self.clients.get(request.client_id) {
    Some(client) => client
    None => return Err(oauth_error("invalid_request", "Unknown client_id"))
  }
  guard client.redirect_uris.contains(request.redirect_uri) else {
    return Err(oauth_error("invalid_request", "Unregistered redirect_uri"))
  }
  guard request.response_type == "code" else {
    return Err(
      oauth_error("unsupported_response_type", "Only code is in this profile"),
    )
  }
  let scopes = request.scope.split(" ").map(s => s.to_owned()).collect()
  guard scopes.contains("openid") &&
    scopes.all(scope => {
      valid_scope_token(scope) && client.scopes.contains(scope)
    }) else {
    return Err(oauth_error("invalid_scope", "Request registered OIDC scopes"))
  }
  guard request.code_challenge_method == "S256" &&
    request.code_challenge.length() == 43 &&
    request.code_challenge
    .iter()
    .all(c => {
      (c >= 'a' && c <= 'z') ||
      (c >= 'A' && c <= 'Z') ||
      (c >= '0' && c <= '9') ||
      c == '-' ||
      c == '_'
    }) else {
    return Err(
      oauth_error("invalid_request", "A valid S256 challenge is required"),
    )
  }
  Ok({
    client_id: request.client_id,
    redirect_uri: request.redirect_uri,
    scopes,
    code_challenge: request.code_challenge,
    state: request.state,
    nonce: request.nonce,
  })
}

///|
fn oauth_error(error : String, error_description : String) -> OAuthError {
  { error, error_description, }
}
