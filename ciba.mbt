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
/// What the host must deliver once the user has decided. The engine never talks to
/// the client's notification endpoint itself: it hands the request to the host,
/// which is where the network, the retries and the timeouts live.
pub(all) enum CibaDelivery {
  /// Nothing: the client polls the token endpoint.
  PollOnly
  /// ping (CIBA §10.2): POST {auth_req_id} as JSON with the client's original
  /// notification token as the bearer credential; the client then polls.
  Ping(String, String)
  /// push (CIBA §10.3): POST the document to the endpoint with the notification
  /// token as the bearer credential. The document is the token response or an
  /// error.
  Push(String, String, Json)
}

///|
priv struct CibaRequest {
  account_id : String?
  client_id : String
  scopes : Array[String]
  binding_message : String?
  expires : Int64
  interval : Int64
  last_poll : Int64
  status : String
  subject : String?
  auth_time : Int64?
  delivery : String
  notification_token : String?
  resources : Array[String]
  acr : String?
  amr : Array[String]
  session_uid : String?
  rar : Array[Json]
  nonce : String?
  claims : String?
  approved_scopes : Array[String]
  approved_resources : Array[String]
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
  if request.account_id is Some(account_id) {
    fields["account_id"] = Json::string(account_id)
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
  fields["delivery"] = Json::string(request.delivery)
  if request.notification_token is Some(token) {
    fields["notification_token"] = Json::string(token)
  }
  if request.acr is Some(acr) {
    fields["acr"] = Json::string(acr)
  }
  if !request.amr.is_empty() {
    fields["amr"] = Json::array(request.amr.map(Json::string))
  }
  if request.session_uid is Some(session_uid) {
    fields["session_uid"] = Json::string(session_uid)
  }
  if !request.rar.is_empty() {
    fields["rar"] = Json::array(request.rar)
  }
  if request.nonce is Some(nonce) {
    fields["nonce"] = Json::string(nonce)
  }
  if request.claims is Some(claims) {
    fields["claims"] = Json::string(claims)
  }
  if !request.approved_scopes.is_empty() {
    fields["approved_scopes"] = Json::array(
      request.approved_scopes.map(Json::string),
    )
  }
  if !request.approved_resources.is_empty() {
    fields["approved_resources"] = Json::array(
      request.approved_resources.map(Json::string),
    )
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
  let delivery = match json {
    { "delivery": String(value), .. } => value
    _ => "poll"
  }
  let notification_token = match json {
    { "notification_token": String(value), .. } => Some(value)
    _ => None
  }
  let acr = match json {
    { "acr": String(value), .. } => Some(value)
    _ => None
  }
  let amr : Array[String] = match json {
    { "amr": Array(items), .. } => {
      let values : Array[String] = []
      for item in items {
        if item is String(value) {
          values.push(value)
        }
      }
      values
    }
    _ => []
  }
  let session_uid = match json {
    { "session_uid": String(value), .. } => Some(value)
    _ => None
  }
  let rar : Array[Json] = match json {
    { "rar": Array(items), .. } => items
    _ => []
  }
  let nonce = match json {
    { "nonce": String(value), .. } => Some(value)
    _ => None
  }
  let claims = match json {
    { "claims": String(value), .. } => Some(value)
    _ => None
  }
  let string_list = fn(json : Json, name : String) -> Array[String] {
    match json {
      Object(fields) =>
        match fields.get(name) {
          Some(Array(items)) => {
            let values : Array[String] = []
            for item in items {
              if item is String(value) {
                values.push(value)
              }
            }
            values
          }
          _ => []
        }
      _ => []
    }
  }
  let approved_scopes = string_list(json, "approved_scopes")
  let approved_resources = string_list(json, "approved_resources")
  Some({
    account_id: match json {
      { "account_id": String(id), .. } => Some(id)
      _ => None
    },
    client_id,
    scopes,
    binding_message,
    expires: expires.to_int64(),
    interval: interval.to_int64(),
    last_poll: last_poll.to_int64(),
    status,
    subject,
    auth_time,
    delivery,
    notification_token,
    resources: read_resources(json),
    acr,
    amr,
    session_uid,
    rar,
    nonce,
    claims,
    approved_scopes,
    approved_resources,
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
  client_notification_token~ : String? = None,
  nonce~ : String? = None,
  claims~ : String? = None,
  authorization_details~ : Array[Json] = [],
  resources~ : Array[String] = [],
) -> Result[Json, OAuthError] {
  let client = match self.provider.client(client_id) {
    Some(client) => client
    None => return Err(oauth_error("invalid_client", "Unknown client"))
  }
  // Upstream lib/actions/authorization/client.js#checkClientGrantType: the
  // backchannel endpoint only serves a client that registered the CIBA grant.
  // A client without it is answered invalid_request, not left to create a
  // request the token endpoint would then have to answer for. (D-047)
  guard client.grant_types.contains(grant_type_ciba) else {
    return Err(
      oauth_error(
        "invalid_request",
        grant_type_ciba + " is not allowed for this client",
      ),
    )
  }
  let scopes = match oauth_scopes(client, scope) {
    Ok(scopes) => scopes
    Err(error) => return Err(error)
  }
  let claims = if self.provider.features().claims_parameter() {
    match claims {
      Some(raw) =>
        match parse_claims_parameter(raw) {
          Ok(_) => Some(raw)
          Err(error) => return Err(error)
        }
      None => None
    }
  } else {
    None
  }
  let rar = match
    self.provider.validate_authorization_details(authorization_details) {
    Ok(details) => details
    Err(error) => return Err(error)
  }
  guard login_hint is Some(hint) && !hint.trim().is_empty() else {
    return Err(
      oauth_error(
        "invalid_request", "login_hint is required for backchannel authentication",
      ),
    )
  }
  // CIBA Core 7.1: never longer than this deployment's backchannel TTL.
  let lifetime_default = self.ttl_of("BackchannelAuthenticationRequest")
  // A client may ask for a shorter lifetime than the default, never a longer one.
  let lifetime = match requested_expiry {
    Some(value) if value <= 0L =>
      return Err(
        oauth_error("invalid_request", "requested_expiry must be positive"),
      )
    Some(value) =>
      if value < lifetime_default {
        value
      } else {
        lifetime_default
      }
    None => lifetime_default
  }
  guard lifetime <= self.ttl_of("BackchannelAuthenticationRequest") else {
    return Err(
      oauth_error("invalid_request", "requested_expiry exceeds this deployment"),
    )
  }
  let delivery = match client.ciba.delivery_mode {
    Some(mode) if self.provider.ciba_delivery_modes.contains(mode) => mode
    _ =>
      return Err(
        oauth_error(
          "invalid_request", "Client has no supported backchannel delivery mode",
        ),
      )
  }
  let notification_token = if delivery == "poll" {
    None
  } else {
    let token = match client_notification_token {
      Some(token) if valid_notification_bearer(token) => token
      _ =>
        return Err(
          oauth_error(
            "invalid_request", "client_notification_token must be a valid Bearer token of at most 1024 characters",
          ),
        )
    }
    guard client.client_notification_endpoint is Some(_) else {
      return Err(
        oauth_error(
          "invalid_request", "Client registered no backchannel_client_notification_endpoint",
        ),
      )
    }
    Some(token)
  }
  let resources = match
    normalize_resources(self.provider, resources, client_id=Some(client_id)) {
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
    account_id: None,
    client_id,
    scopes: scopes.copy(),
    binding_message,
    expires: (self.clock)() + lifetime,
    interval: ciba_interval,
    last_poll: 0L,
    status: "pending",
    subject: None,
    auth_time: None,
    delivery,
    notification_token,
    resources,
    acr: None,
    amr: [],
    session_uid: None,
    rar,
    nonce,
    claims,
    approved_scopes: [],
    approved_resources: [],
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
/// Record the user's out-of-band decision and say what the host has to deliver.
/// In poll mode nothing is delivered and the client polls the token endpoint; in
/// ping mode the client is told and then polls; in push mode this call carries the
/// outcome, tokens included, and the request is spent.
pub fn AuthorizationServer::ciba_approve(
  self : AuthorizationServer,
  auth_req_id : String,
  subject : String,
  auth_time : Int64,
  consent~ : Bool,
  acr~ : String? = None,
  amr~ : Array[String] = [],
  session_uid~ : String? = None,
  rar~ : Array[Json] = [],
  scopes~ : Array[String] = [],
  resources~ : Array[String] = [],
) -> Result[CibaDelivery, OAuthError] {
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
  if (self.store.get)(ciba_key(auth_req_id))
    is Some({ "account_id": String(expected), .. }) &&
    expected != subject {
    return Err(
      oauth_error(
        "invalid_request", "The authenticated account does not match the backchannel request",
      ),
    )
  }
  // The approval result may narrow the requested grant but never expand it.
  let approved_scopes = if scopes.is_empty() {
    request.scopes.copy()
  } else {
    guard scopes.all(scope => request.scopes.contains(scope)) else {
      return Err(
        oauth_error(
          "invalid_request", "Approved scope cannot expand the request",
        ),
      )
    }
    scopes.copy()
  }
  let approved_resources = if resources.is_empty() {
    request.resources.copy()
  } else {
    guard resources.all(resource => request.resources.contains(resource)) else {
      return Err(
        oauth_error(
          "invalid_request", "Approved resources cannot expand the request",
        ),
      )
    }
    resources.copy()
  }
  let approved_rar = if rar.is_empty() {
    request.rar.copy()
  } else if request.rar.is_empty() {
    // Explicit result option, matching upstream `backchannelResult(..., { rar })`.
    rar.copy()
  } else {
    let requested = request.rar.map(detail => detail.stringify())
    guard rar.all(detail => requested.contains(detail.stringify())) else {
      return Err(
        oauth_error(
          "invalid_request", "Approved authorization details cannot expand the request",
        ),
      )
    }
    rar.copy()
  }
  let updated = if consent {
    {
      ..request,
      status: "approved",
      subject: Some(subject),
      auth_time: Some(auth_time),
      acr,
      amr: amr.copy(),
      session_uid,
      rar: approved_rar,
      approved_scopes,
      approved_resources,
    }
  } else {
    { ..request, status: "denied", subject: None, auth_time: None, }
  }
  (self.store.put)(ciba_key(auth_req_id), ciba_entry(updated))
  if request.delivery == "poll" {
    return Ok(PollOnly)
  }
  // Both other modes need somewhere to deliver to; a client that lost its
  // endpoint falls back to polling rather than failing the user's decision.
  let endpoint = match self.provider.client(request.client_id) {
    Some(client) =>
      match client.client_notification_endpoint {
        Some(endpoint) => endpoint
        None => return Ok(PollOnly)
      }
    None => return Ok(PollOnly)
  }
  let notification = match request.notification_token {
    Some(token) => token
    None =>
      return Err(
        oauth_error("invalid_request", "Missing client notification token"),
      )
  }
  if request.delivery != "push" {
    // ping: the client is told, then polls for the outcome.
    return Ok(Ping(endpoint, notification))
  }
  // push: the document is the outcome. A pushed token carries no sender
  // constraint because the client never polls, so there is no proof or
  // certificate to bind; deployments that require one keep to ping or poll.
  let document = if consent {
    match
      self.issue_grant_tokens(
        request.client_id,
        subject,
        auth_time,
        request.scopes,
        None,
        None,
        approved_resources,
        acr=updated.acr,
        amr=updated.amr,
        sid=updated.session_uid,
        rar=updated.rar,
        nonce=updated.nonce,
        requested_claims=updated.claims,
      ) {
      Ok(tokens) => tokens
      Err(error) => return Err(error)
    }
  } else {
    Json::object({
      "error": Json::string("access_denied"),
      "auth_req_id": Json::string(auth_req_id),
    })
  }
  (self.store.delete)(ciba_key(auth_req_id))
  Ok(Push(endpoint, notification, document))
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
  tls_context~ : MtlsContext? = None,
  attestation~ : String? = None,
  attestation_pop~ : String? = None,
  dpop_proof~ : String? = None,
  dpop_jkt~ : String? = None,
  mtls_cert~ : String? = None,
  resources~ : Array[String] = [],
) -> Result[Json, OAuthError] {
  let mtls_cert = mtls_binding(tls_context, mtls_cert)
  match
    self.provider.authenticate_client(
      client_id,
      secret=client_secret,
      assertion=client_assertion,
      assertion_type=client_assertion_type,
      tls_subject=tls_client_subject,
      tls_context~,
      attestation~,
      attestation_pop~,
      dpop_jkt~,
      dpop_proof~,
      audience=self.provider.issuer() + "/token",
      now=(self.clock)(),
    ) {
    Ok(_) => ()
    Err(error) => return Err(error)
  }
  // Upstream token endpoint also checks the grant: a client that did not
  // register the CIBA grant is answered unauthorized_client before the request
  // is looked up (lib/helpers/grants.js#validateGrant -> grantTypeAllowed).
  let client = match self.provider.client(client_id) {
    Some(client) => client
    None => return Err(oauth_error("invalid_client", "Unknown client"))
  }
  guard client.grant_types.contains(grant_type_ciba) else {
    return Err(
      oauth_error(
        "unauthorized_client", "requested grant type is not allowed for this client",
      ),
    )
  }
  let request = match (self.store.get)(ciba_key(auth_req_id)) {
    Some(record) =>
      match ciba_restore(record) {
        Some(request) => request
        None =>
          return Err(
            oauth_error(
              "invalid_grant", "Unknown backchannel authentication request",
            ),
          )
      }
    None =>
      return Err(
        oauth_error(
          "invalid_grant", "Unknown backchannel authentication request",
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
      let effective_scopes = if current.approved_scopes.is_empty() {
        current.scopes.copy()
      } else {
        current.approved_scopes.copy()
      }
      let effective_resources = if current.approved_resources.is_empty() {
        current.resources.copy()
      } else {
        current.approved_resources.copy()
      }
      // Upstream grants/ciba.js: if the request asked for openid but the
      // resulting grant does not include it, the token endpoint answers
      // access_denied instead of issuing tokens without an ID Token.
      if current.scopes.contains("openid") &&
        !effective_scopes.contains("openid") {
        (self.store.delete)(ciba_key(auth_req_id))
        return Err(
          oauth_error(
            "access_denied", "The granted scope does not include openid",
          ),
        )
      }
      (self.store.delete)(ciba_key(auth_req_id))
      self.issue_grant_tokens(
        client_id,
        subject,
        auth_time,
        effective_scopes,
        dpop_jkt,
        self.bound_cert(mtls_cert),
        effective_resources,
        requested_resources=resources,
        acr=current.acr,
        amr=current.amr,
        sid=current.session_uid,
        rar=current.rar,
        nonce=current.nonce,
        requested_claims=current.claims,
      )
    }
  }
}
