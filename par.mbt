///|
/// Pushed authorization requests are short-lived and one-time. Like device
/// grants they are browser-facing state and are not part of the snapshot.
pub let par_lifetime : Int64 = 90L

///|
fn par_prefix() -> String {
  "urn:ietf:params:oauth:request_uri:"
}

///|
priv struct PushedAuthorization {
  client_id : String
  request : AuthorizationRequest
  expires : Int64
}

///|
fn authorization_request_entry(request : AuthorizationRequest) -> Json {
  let fields : Map[String, Json] = {
    "client_id": Json::string(request.client_id),
    "redirect_uri": Json::string(request.redirect_uri),
    "response_type": Json::string(request.response_type),
    "scope": Json::string(request.scope),
    "code_challenge": Json::string(request.code_challenge),
    "code_challenge_method": Json::string(request.code_challenge_method),
  }
  if request.response_mode is Some(response_mode) {
    fields["response_mode"] = Json::string(response_mode)
  }
  if request.state is Some(state) {
    fields["state"] = Json::string(state)
  }
  if request.nonce is Some(nonce) {
    fields["nonce"] = Json::string(nonce)
  }
  if request.prompt is Some(prompt) {
    fields["prompt"] = Json::string(prompt)
  }
  if request.max_age is Some(max_age) {
    fields["max_age"] = Json::number(max_age.to_double())
  }
  if request.acr_values is Some(acr_values) {
    fields["acr_values"] = Json::string(acr_values)
  }
  if request.claims is Some(claims) {
    fields["claims"] = Json::string(claims)
  }
  write_resources(fields, request.resources)
  if !request.extra.is_empty() {
    fields["extra"] = Json::object(request.extra)
  }
  Json::object(fields)
}

///|
fn authorization_request_restore(json : Json) -> AuthorizationRequest? {
  guard json
    is {
      "client_id": String(client_id),
      "redirect_uri": String(redirect_uri),
      "response_type": String(response_type),
      "scope": String(scope),
      "code_challenge": String(code_challenge),
      "code_challenge_method": String(code_challenge_method),
      ..
    } else {
    return None
  }
  let response_mode = match json {
    { "response_mode": String(value), .. } => Some(value)
    _ => None
  }
  let state = match json {
    { "state": String(value), .. } => Some(value)
    _ => None
  }
  let nonce = match json {
    { "nonce": String(value), .. } => Some(value)
    _ => None
  }
  let prompt = match json {
    { "prompt": String(value), .. } => Some(value)
    _ => None
  }
  let max_age = match json {
    { "max_age": Number(value, ..), .. } => Some(value.to_int64())
    _ => None
  }
  let acr_values = match json {
    { "acr_values": String(value), .. } => Some(value)
    _ => None
  }
  let claims = match json {
    { "claims": String(value), .. } => Some(value)
    _ => None
  }
  let resources = read_resources(json)
  let extra : Map[String, Json] = Map([])
  match json {
    { "extra": Object(items), .. } =>
      for name, value in items {
        extra[name] = value
      }
    _ => ()
  }
  Some({
    client_id,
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

///|
fn pushed_authorization_entry(entry : PushedAuthorization) -> Json {
  {
    "client_id": Json::string(entry.client_id),
    "request": authorization_request_entry(entry.request),
    "expires": Json::number(entry.expires.to_double()),
  }
}

///|
fn pushed_authorization_restore(json : Json) -> PushedAuthorization? {
  guard json
    is {
      "client_id": String(client_id),
      "request": Object(_),
      "expires": Number(expires, ..),
      ..
    } else {
    return None
  }
  let request = match json {
    { "request": request_json, .. } =>
      match authorization_request_restore(request_json) {
        Some(request) => request
        None => return None
      }
    _ => return None
  }
  Some({ client_id, request, expires: expires.to_int64(), })
}

///|
fn AuthorizationServer::cleanup_par(self : AuthorizationServer) -> Unit {
  let now = (self.clock)()
  for key in (self.store.list)("par") {
    match (self.store.get)(key) {
      Some(record) =>
        match pushed_authorization_restore(record) {
          Some(entry) => if entry.expires <= now { (self.store.delete)(key) }
          None => (self.store.delete)(key)
        }
      None => ()
    }
  }
}

///|
/// Store a validated authorization request and return its one-time
/// `request_uri` (RFC 9126).
pub fn AuthorizationServer::push_authorization(
  self : AuthorizationServer,
  request : AuthorizationRequest,
  client_id : String,
  request_object~ : Bool = false,
) -> Result[Json, OAuthError] {
  let request = { ..request, client_id, }
  match
    self.provider.validate_authorization(request, pushed=true, request_object~) {
    Ok(_) => ()
    Err(error) => return Err(error)
  }
  self.cleanup_par()
  let id = (self.random)()
  let request_uri = par_prefix() + id
  let entry = { client_id, request, expires: (self.clock)() + par_lifetime, }
  (self.store.put)(store_key("par", id), pushed_authorization_entry(entry))
  self.tell("pushed_authorization_request.saved", data={
    "client_id": Json::string(client_id),
  })
  self.tell("pushed_authorization_request.success", data={
    "client_id": Json::string(client_id),
  })
  Ok({
    "request_uri": Json::string(request_uri),
    "expires_in": Json::number(par_lifetime.to_double()),
  })
}

///|
/// Consume a pushed authorization request exactly once. A client_id, when the
/// caller supplies one, must match the client that pushed the request.
pub fn AuthorizationServer::consume_pushed_authorization(
  self : AuthorizationServer,
  request_uri : String,
  client_id : String?,
) -> Result[AuthorizationRequest, OAuthError] {
  let prefix = par_prefix()
  guard request_uri.has_prefix(prefix) else {
    return Err(oauth_error("invalid_request", "Unknown request_uri"))
  }
  let id = request_uri[prefix.length():].to_owned()
  let key = store_key("par", id)
  let record = match (self.store.get)(key) {
    Some(record) => record
    None => return Err(oauth_error("invalid_request", "Unknown request_uri"))
  }
  let entry = match pushed_authorization_restore(record) {
    Some(entry) => entry
    None => {
      (self.store.delete)(key)
      return Err(oauth_error("invalid_request", "Malformed request_uri"))
    }
  }
  if entry.expires <= (self.clock)() {
    (self.store.delete)(key)
    return Err(oauth_error("invalid_request", "Expired request_uri"))
  }
  if client_id is Some(expected) && expected != entry.client_id {
    return Err(
      oauth_error("invalid_request", "request_uri was issued to another client"),
    )
  }
  // One-time consumption: a second lookup can never see this request.
  (self.store.delete)(key)
  self.tell("pushed_authorization_request.consumed", data={
    "client_id": Json::string(entry.client_id),
  })
  Ok(entry.request)
}
