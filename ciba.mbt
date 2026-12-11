///|
/// CIBA: client-initiated backchannel authentication (OpenID Connect CIBA Core
/// 1.0, delivery mode `poll`). The client asks the server to authenticate a user
/// it names with a hint; the user approves out of band (the host calls
/// `ciba_approve`), and the client collects tokens by polling the token endpoint
/// with the grant type below.
///
/// The request is short-lived browser-facing state, like a device authorization:
/// it lives in the Store but is never written into the snapshot.

///|
pub let ciba_lifetime : Int64 = 120L

///|
pub let ciba_interval : Int64 = 5L

///|
pub let grant_type_ciba : String = "urn:openid:params:grant-type:ciba"

///|
/// The longest `requested_expiry` a client may ask for. A request may shorten the
/// lifetime of its own backchannel request but never extend it past this.
pub let ciba_max_lifetime : Int64 = 600L

///|
priv struct CibaRequest {
  client_id : String
  scopes : Array[String]
  binding_message : String?
  expires : Int64
  interval : Int64
  last_poll : Int64
  status : String
  subject : String?
  auth_time : Int64?
  resources : Array[String]
}

///|
fn ciba_key(auth_req_id : String) -> String {
  store_key("ciba", auth_req_id)
}

///|
fn ciba_entry(request : CibaRequest) -> Json {
  let fields : Map[String, Json] = {
    "client_id": Json::string(request.client_id),
    "scopes": Json::array(request.scopes.map(Json::string)),
    "expires": Json::number(request.expires.to_double()),
    "interval": Json::number(request.interval.to_double()),
    "last_poll": Json::number(request.last_poll.to_double()),
    "status": Json::string(request.status),
  }
  if request.binding_message is Some(message) {
    fields["binding_message"] = Json::string(message)
  }
  if request.subject is Some(subject) {
    fields["subject"] = Json::string(subject)
  }
  if request.auth_time is Some(auth_time) {
    fields["auth_time"] = Json::number(auth_time.to_double())
  }
  write_resources(fields, request.resources)
  Json::object(fields)
}

///|
fn ciba_restore(json : Json) -> CibaRequest? {
  guard json
    is {
      "client_id": String(client_id),
      "scopes": Array(scope_items),
      "expires": Number(expires, ..),
      "interval": Number(interval, ..),
      "last_poll": Number(last_poll, ..),
      "status": String(status),
      ..
    } else {
    return None
  }
  let scopes : Array[String] = []
  for item in scope_items {
    guard item is String(scope) else { return None }
    scopes.push(scope)
  }
  let binding_message = match json {
    { "binding_message": String(value), .. } => Some(value)
    _ => None
  }
  let subject = match json {
    { "subject": String(value), .. } => Some(value)
    _ => None
  }
  let auth_time = match json {
    { "auth_time": Number(value, ..), .. } => Some(value.to_int64())
    _ => None
  }
  Some({
    client_id,
    scopes,
    binding_message,
    expires: expires.to_int64(),
    interval: interval.to_int64(),
    last_poll: last_poll.to_int64(),
    status,
    subject,
    auth_time,
    resources: read_resources(json),
  })
}

///|
fn AuthorizationServer::cleanup_ciba(self : AuthorizationServer) -> Unit {
  let now = (self.clock)()
  for key in (self.store.list)("ciba") {
    match (self.store.get)(key) {
      Some(record) =>
        match ciba_restore(record) {
          Some(request) =>
            if request.expires <= now {
              (self.store.delete)(key)
            }
          None => (self.store.delete)(key)
        }
      None => ()
    }
  }
}

///|
/// Start a backchannel authentication request (CIBA Core 7). A hint that names
/// the user is required; this build understands `login_hint`, which is what a
/// relying party that knows the account name sends.
pub fn AuthorizationServer::backchannel_authenticate(
  self : AuthorizationServer,
  client_id : String,
  scope : String?,
  login_hint~ : String? = None,
  binding_message~ : String? = None,
  requested_expiry~ : Int64? = None,
  resources~ : Array[String] = [],
) -> Result[Json, OAuthError] {
  let client = match self.provider.client(client_id) {
    Some(client) => client
    None => return Err(oauth_error("invalid_client", "Unknown client"))
  }
  let scopes = match oauth_scopes(client, scope) {
    Ok(scopes) => scopes
    Err(error) => return Err(error)
  }
  guard login_hint is Some(hint) && !hint.trim().is_empty() else {
    return Err(
      oauth_error(
        "invalid_request", "login_hint is required for backchannel authentication",
      ),
    )
  }
  // A client may ask for a shorter lifetime than the default, never a longer one.
  let lifetime = match requested_expiry {
    Some(value) if value <= 0L =>
      return Err(
        oauth_error("invalid_request", "requested_expiry must be positive"),
      )
    Some(value) => if value < ciba_lifetime { value } else { ciba_lifetime }
    None => ciba_lifetime
  }
  guard lifetime <= ciba_max_lifetime else {
    return Err(
      oauth_error("invalid_request", "requested_expiry exceeds this deployment"),
    )
  }
  let resources = match normalize_resources(self.provider, resources) {
    Ok(resources) => resources
    Err(error) => return Err(error)
  }
  self.cleanup_ciba()
  guard self.store.count("ciba") < 1024 else {
    return Err(
      oauth_error(
        "temporarily_unavailable", "Too many backchannel authentication requests",
      ),
    )
  }
  let auth_req_id = (self.random)()
  let request = {
    client_id,
    scopes: scopes.copy(),
    binding_message,
    expires: (self.clock)() + lifetime,
    interval: ciba_interval,
    last_poll: 0L,
    status: "pending",
    subject: None,
    auth_time: None,
    resources,
  }
  (self.store.put)(ciba_key(auth_req_id), ciba_entry(request))
  Ok({
    "auth_req_id": Json::string(auth_req_id),
    "expires_in": Json::number(lifetime.to_double()),
    "interval": Json::number(ciba_interval.to_double()),
    "scope": Json::string(scopes.join(" ")),
  })
}

///|
/// What the host shows the user before asking them to approve a backchannel
/// request: the client, the scopes and the binding message.
pub fn AuthorizationServer::ciba_info(
  self : AuthorizationServer,
  auth_req_id : String,
) -> Json? {
  match (self.store.get)(ciba_key(auth_req_id)) {
    Some(record) =>
      match ciba_restore(record) {
        Some(request) =>
          if request.expires > (self.clock)() && request.status == "pending" {
            let document : Map[String, Json] = {
              "client_id": Json::string(request.client_id),
              "scope": Json::string(request.scopes.join(" ")),
              "status": Json::string(request.status),
              "expires": Json::number(request.expires.to_double()),
            }
            if request.binding_message is Some(message) {
              document["binding_message"] = Json::string(message)
            }
            Some(Json::object(document))
          } else {
            None
          }
        None => None
      }
    None => None
  }
}

///|
/// Record the user's out-of-band decision. Tokens are not issued here; the client
/// must poll the token endpoint afterwards.
pub fn AuthorizationServer::ciba_approve(
  self : AuthorizationServer,
  auth_req_id : String,
  subject : String,
  auth_time : Int64,
  consent~ : Bool,
) -> Result[Unit, OAuthError] {
  let request = match (self.store.get)(ciba_key(auth_req_id)) {
    Some(record) =>
      match ciba_restore(record) {
        Some(request) => request
        None =>
          return Err(
            oauth_error(
              "expired_token", "Unknown backchannel authentication request",
            ),
          )
      }
    None =>
      return Err(
        oauth_error(
          "expired_token", "Unknown backchannel authentication request",
        ),
      )
  }
  if request.expires <= (self.clock)() {
    (self.store.delete)(ciba_key(auth_req_id))
    return Err(oauth_error("expired_token", "The request has expired"))
  }
  guard request.status == "pending" else {
    return Err(
      oauth_error("invalid_request", "This request was already handled"),
    )
  }
  let updated = if consent {
    {
      ..request,
      status: "approved",
      subject: Some(subject),
      auth_time: Some(auth_time),
    }
  } else {
    { ..request, status: "denied", subject: None, auth_time: None, }
  }
  (self.store.put)(ciba_key(auth_req_id), ciba_entry(updated))
  Ok(())
}

///|
/// Poll the token endpoint with a CIBA grant. `slow_down` also widens the
/// interval, so a client that ignores the first warning is throttled further.
pub fn AuthorizationServer::ciba_token(
  self : AuthorizationServer,
  auth_req_id : String,
  client_id : String,
  client_secret~ : String? = None,
  client_assertion~ : String? = None,
  client_assertion_type~ : String? = None,
  tls_client_subject~ : String? = None,
  dpop_jkt~ : String? = None,
  mtls_cert~ : String? = None,
) -> Result[Json, OAuthError] {
  match
    self.provider.authenticate_client(
      client_id,
      secret=client_secret,
      assertion=client_assertion,
      assertion_type=client_assertion_type,
      tls_subject=tls_client_subject,
      audience=self.provider.issuer() + "/token",
      now=(self.clock)(),
    ) {
    Ok(_) => ()
    Err(error) => return Err(error)
  }
  let request = match (self.store.get)(ciba_key(auth_req_id)) {
    Some(record) =>
      match ciba_restore(record) {
        Some(request) => request
        None =>
          return Err(
            oauth_error(
              "expired_token", "Unknown backchannel authentication request",
            ),
          )
      }
    None =>
      return Err(
        oauth_error(
          "expired_token", "Unknown backchannel authentication request",
        ),
      )
  }
  guard request.client_id == client_id else {
    return Err(
      oauth_error(
        "invalid_grant", "The backchannel request was not issued to this client",
      ),
    )
  }
  let now = (self.clock)()
  if request.expires <= now {
    (self.store.delete)(ciba_key(auth_req_id))
    return Err(oauth_error("expired_token", "The request has expired"))
  }
  if now < request.last_poll + request.interval {
    let updated = {
      ..request,
      last_poll: now,
      interval: request.interval + 5L,
    }
    (self.store.put)(ciba_key(auth_req_id), ciba_entry(updated))
    return Err(oauth_error("slow_down", "Polling too quickly"))
  }
  let current = { ..request, last_poll: now, }
  match current.status {
    "pending" => {
      (self.store.put)(ciba_key(auth_req_id), ciba_entry(current))
      Err(oauth_error("authorization_pending", "The user has not approved yet"))
    }
    "denied" => {
      (self.store.put)(ciba_key(auth_req_id), ciba_entry(current))
      Err(oauth_error("access_denied", "The user denied the request"))
    }
    _ => {
      let subject = match current.subject {
        Some(subject) => subject
        None =>
          return Err(
            oauth_error(
              "expired_token", "Unknown backchannel authentication request",
            ),
          )
      }
      let auth_time = match current.auth_time {
        Some(auth_time) => auth_time
        None =>
          return Err(
            oauth_error(
              "expired_token", "Unknown backchannel authentication request",
            ),
          )
      }
      guard self.store.count("access") < 4096 else {
        return Err(
          oauth_error("temporarily_unavailable", "Too many active grants"),
        )
      }
      (self.store.delete)(ciba_key(auth_req_id))
      self.issue_grant_tokens(
        client_id,
        subject,
        auth_time,
        current.scopes,
        dpop_jkt,
        self.bound_cert(mtls_cert),
        current.resources,
      )
    }
  }
}
