///|
/// Device authorization lifetime and initial polling interval (RFC 8628).
pub let device_lifetime : Int64 = 600L

///|
pub let device_interval : Int64 = 5L

///|
pub let grant_type_device_code : String = "urn:ietf:params:oauth:grant-type:device_code"

///|
pub let grant_type_client_credentials : String = "client_credentials"

///|
/// A pending device authorization. Device grants are short-lived browser-facing
/// state and are not written into the CLI file snapshot. Hosts needing device
/// approval continuity across restarts must supply the asynchronous Adapter.
priv struct DeviceGrant {
  client_id : String
  user_code : String
  scopes : Array[String]
  expires : Int64
  interval : Int64
  last_poll : Int64
  status : String
  subject : String?
  auth_time : Int64?
  resources : Array[String]
}

///|
/// What the verification page needs to show for a user code.
pub(all) struct DeviceAuthorization {
  client_id : String
  user_code : String
  scopes : Array[String]
  status : String
  expires : Int64
}

///|
fn device_key(device_code : String) -> String {
  store_key("device", device_code)
}

///|
fn user_code_key(user_code : String) -> String {
  store_key("user_code", user_code)
}

///|
fn device_entry(grant : DeviceGrant) -> Json {
  let fields : Map[String, Json] = {
    "client_id": Json::string(grant.client_id),
    "user_code": Json::string(grant.user_code),
    "scopes": Json::array(grant.scopes.map(Json::string)),
    "expires": Json::number(grant.expires.to_double()),
    "interval": Json::number(grant.interval.to_double()),
    "last_poll": Json::number(grant.last_poll.to_double()),
    "status": Json::string(grant.status),
  }
  if grant.subject is Some(subject) {
    fields["subject"] = Json::string(subject)
  }
  if grant.auth_time is Some(auth_time) {
    fields["auth_time"] = Json::number(auth_time.to_double())
  }
  write_resources(fields, grant.resources)
  Json::object(fields)
}

///|
fn device_restore(json : Json) -> DeviceGrant? {
  guard json
    is {
      "client_id": String(client_id),
      "user_code": String(user_code),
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
  let subject = match json {
    { "subject": String(value), .. } => Some(value)
    _ => None
  }
  let auth_time = match json {
    { "auth_time": Number(value, ..), .. } => Some(value.to_int64())
    _ => None
  }
  let resources = read_resources(json)
  Some({
    client_id,
    user_code,
    scopes,
    expires: expires.to_int64(),
    interval: interval.to_int64(),
    last_poll: last_poll.to_int64(),
    status,
    subject,
    auth_time,
    resources,
  })
}

///|
fn normalize_user_code(value : String) -> String {
  let out = StringBuilder()
  for c in value.trim().iter() {
    if c >= 'a' && c <= 'z' {
      out.write_char((c.to_int() - 32).unsafe_to_char())
    } else {
      out.write_char(c)
    }
  }
  out.to_string()
}

///|
/// Unambiguous eight-character code with one separator, derived from a seed.
fn user_code_from(seed : String) -> String {
  let digest = @sha2.hash(@utf8.encode(seed), kind=Sha256)
  let alphabet : Array[Char] = [
    'A', 'B', 'C', 'D', 'E', 'F', 'G', 'H', 'J', 'K', 'L', 'M', 'N', 'P', 'Q', 'R',
    'S', 'T', 'U', 'V', 'W', 'X', 'Y', 'Z', '2', '3', '4', '5', '6', '7', '8', '9',
  ]
  let out = StringBuilder()
  for i in 0..<8 {
    if i == 4 {
      out.write_char('-')
    }
    out.write_char(alphabet[digest[i].to_int() % 32])
  }
  out.to_string()
}

///|
fn AuthorizationServer::unique_user_code(
  self : AuthorizationServer,
  device_code : String,
) -> String {
  for attempt in 0..<16 {
    let code = user_code_from(device_code + ":" + attempt.to_string())
    if !self.store.has(user_code_key(code)) {
      return code
    }
  }
  user_code_from(device_code + ":" + (self.random)())
}

///|
fn AuthorizationServer::device_by_user_code(
  self : AuthorizationServer,
  user_code : String,
) -> (String, DeviceGrant)? {
  let code = normalize_user_code(user_code)
  match (self.store.get)(user_code_key(code)) {
    Some(String(device_code)) =>
      match (self.store.get)(device_key(device_code)) {
        Some(record) =>
          match device_restore(record) {
            Some(grant) => Some((device_code, grant))
            None => None
          }
        None => None
      }
    _ => None
  }
}

///|
fn AuthorizationServer::delete_device(
  self : AuthorizationServer,
  device_code : String,
  user_code : String,
) -> Unit {
  (self.store.delete)(device_key(device_code))
  (self.store.delete)(user_code_key(user_code))
}

///|
fn AuthorizationServer::cleanup_device(self : AuthorizationServer) -> Unit {
  let now = (self.clock)()
  for key in (self.store.list)("device") {
    match (self.store.get)(key) {
      Some(record) =>
        match device_restore(record) {
          Some(grant) =>
            if grant.expires <= now {
              self.delete_device(
                key.split(":").collect()[1:].join(":"),
                grant.user_code,
              )
              self.tell("device_code.destroyed", data={
                "client_id": Json::string(grant.client_id),
              })
            }
          None => (self.store.delete)(key)
        }
      None => ()
    }
  }
}

///|
/// Scope selection shared by the device and client-credentials grants. An absent
/// or empty scope means every scope registered for the client.
fn oauth_scopes(
  client : Client,
  scope : String?,
) -> Result[Array[String], OAuthError] {
  let requested : Array[String] = match scope {
    Some(value) if !value.trim().is_empty() =>
      value.split(" ").map(part => part.to_owned()).collect()
    _ => client.scopes.copy()
  }
  guard !requested.is_empty() &&
    requested.all(item => {
      valid_scope_token(item) && client.scopes.contains(item)
    }) else {
    return Err(
      oauth_error(
        "invalid_scope", "Requested scope is not registered for this client",
      ),
    )
  }
  Ok(requested)
}

///|
fn synthetic_authorization(
  client_id : String,
  scopes : Array[String],
  resources : Array[String],
) -> ValidatedAuthorization {
  {
    client_id,
    redirect_uri: "",
    response_type: "code",
    response_mode: response_mode_query,
    scopes,
    code_challenge: "",
    state: None,
    nonce: None,
    prompt: [],
    max_age: None,
    resources,
    authorization_details: [],
    claims: None,
    extra: Map([]),
  }
}

///|
/// Start a device authorization (RFC 8628 §3.1). The returned document is the
/// JSON body of `/device_authorization`.
pub fn AuthorizationServer::device_authorize(
  self : AuthorizationServer,
  client_id : String,
  scope : String?,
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
  // RFC 8707 applies to the device grant too: the audience is chosen here and
  // only registered resources are accepted.
  let resources = match
    normalize_resources(self.provider, resources, client_id=Some(client_id)) {
    Ok(resources) => resources
    Err(error) => return Err(error)
  }
  self.cleanup_device()
  guard self.store.count("device") < 1024 else {
    return Err(
      oauth_error("temporarily_unavailable", "Too many device authorizations"),
    )
  }
  let device_code = (self.random)()
  let user_code = self.unique_user_code(device_code)
  let grant = {
    client_id,
    user_code,
    scopes: scopes.copy(),
    expires: (self.clock)() + self.ttl_of("DeviceCode"),
    interval: device_interval,
    last_poll: 0L,
    status: "pending",
    subject: None,
    auth_time: None,
    resources,
  }
  (self.store.put)(device_key(device_code), device_entry(grant))
  (self.store.put)(user_code_key(user_code), Json::string(device_code))
  self.tell("device_code.saved", data={ "client_id": Json::string(client_id) })
  self.tell("device_authorization.success", data={
    "client_id": Json::string(client_id),
    "user_code": Json::string(user_code),
  })
  // Upstream lib/actions/authorization/device.js#deviceAuthorizationResponse answers
  // exactly these members: no `interval` and no `scope`. The polling interval is an
  // internal throttle, and the granted scope is not echoed here.
  let verification_uri = self.provider.issuer() +
    self.provider.routes().code_verification()
  Ok({
    "device_code": Json::string(device_code),
    "user_code": Json::string(user_code),
    "verification_uri": Json::string(verification_uri),
    "verification_uri_complete": Json::string(
      verification_uri + "?user_code=" + form_encode(user_code),
    ),
    "expires_in": Json::number(self.ttl_of("DeviceCode").to_double()),
  })
}

///|
/// Look up a user code for the verification page.
pub fn AuthorizationServer::device_info(
  self : AuthorizationServer,
  user_code : String,
) -> DeviceAuthorization? {
  match self.device_by_user_code(user_code) {
    Some((_, grant)) if grant.expires > (self.clock)() =>
      Some({
        client_id: grant.client_id,
        user_code: grant.user_code,
        scopes: grant.scopes.copy(),
        status: grant.status,
        expires: grant.expires,
      })
    _ => None
  }
}

///|
/// Record the user's decision for a device code. Tokens are not issued here; the
/// device must poll the token endpoint afterwards.
pub fn AuthorizationServer::device_approve(
  self : AuthorizationServer,
  user_code : String,
  subject : String,
  auth_time : Int64,
  consent~ : Bool,
) -> Result[Unit, OAuthError] {
  let (device_code, grant) = match self.device_by_user_code(user_code) {
    Some(value) => value
    None =>
      return Err(oauth_error("expired_token", "Unknown or expired user code"))
  }
  if grant.expires <= (self.clock)() {
    self.delete_device(device_code, grant.user_code)
    self.tell("device_code.destroyed", data={
      "client_id": Json::string(grant.client_id),
    })
    return Err(oauth_error("expired_token", "The user code has expired"))
  }
  guard grant.status == "pending" else {
    return Err(
      oauth_error(
        "invalid_request", "This device authorization was already handled",
      ),
    )
  }
  let updated = if consent {
    {
      ..grant,
      status: "approved",
      subject: Some(subject),
      auth_time: Some(auth_time),
    }
  } else {
    { ..grant, status: "denied", subject: None, auth_time: None, }
  }
  (self.store.put)(device_key(device_code), device_entry(updated))
  Ok(())
}

///|
/// Issue the token-endpoint response for an approved backend grant (device
/// authorization or CIBA). Both finish the same way: an access token, a rotating
/// refresh token and, when the scope carries `openid`, an ID Token.
fn AuthorizationServer::issue_grant_tokens(
  self : AuthorizationServer,
  client_id : String,
  subject : String,
  auth_time : Int64,
  scopes : Array[String],
  jkt : String?,
  cert : String?,
  resources : Array[String],
  acr~ : String? = None,
  amr~ : Array[String] = [],
  sid~ : String? = None,
  rar~ : Array[Json] = [],
  requested_resources~ : Array[String] = [],
  nonce~ : String? = None,
  requested_claims~ : String? = None,
) -> Result[Json, OAuthError] {
  guard self.store.count("access") < 4096 else {
    return Err(oauth_error("temporarily_unavailable", "Too many active grants"))
  }
  let selected_resources = match
    self.provider.select_token_resources(
      client_id, resources, requested_resources, scopes,
    ) {
    Ok(selected) => selected
    Err(error) => return Err(error)
  }
  let now = (self.clock)()
  match self.require_sender_constraint(client_id, jkt, cert) {
    Ok(_) => ()
    Err(error) => return Err(error)
  }
  let request = {
    ..synthetic_authorization(client_id, scopes.copy(), selected_resources),
    nonce,
    claims: requested_claims,
  }
  let access_token = match
    self.issue_access_token(request, subject, auth_time, sid, jkt, cert~) {
    Ok(token) => token
    Err(error) => return Err(error)
  }
  let family = (self.random)()
  let candidate = (self.random)()
  // Upstream `issueRefreshToken`: a device grant gets a refresh token only when
  // it carries `offline_access` and the client may use the refresh_token grant.
  let wants_refresh = match self.provider.client(client_id) {
    Some(client) =>
      self.provider.issue_refresh_token({
        client_id,
        scopes: scopes.copy(),
        refresh_token_grant_allowed: client.grant_types.contains(
          "refresh_token",
        ),
        has_resource_audience: !resources.is_empty(),
      })
    None => false
  }
  let refresh_token = if wants_refresh { Some(candidate) } else { None }
  let refresh_grant = {
    family,
    client_id,
    subject,
    auth_time,
    acr,
    amr: amr.copy(),
    scopes: scopes.copy(),
    expires: now + self.ttl_of("RefreshToken"),
    issued_at: now,
    initial_issued_at: now,
    rotations: 0,
    sid,
    jkt,
    cert,
    resources: resources.copy(),
    act: None,
    details: rar.copy(),
    claims: requested_claims,
    nonce,
    used: false,
  }
  (self.store.put)(store_key("family", access_token), Json::string(family))
  match refresh_token {
    Some(token) => {
      (self.store.put)(
        store_key("refresh", token),
        refresh_entry(token, refresh_grant),
      )
      self.tell("refresh_token.saved", data={
        "client_id": Json::string(client_id),
        "subject": Json::string(subject),
        "grant_id": Json::string(family),
      })
    }
    None => ()
  }
  self.tell("grant.saved", data={
    "client_id": Json::string(client_id),
    "subject": Json::string(subject),
    "grant_id": Json::string(family),
  })
  let token_type = if jkt is Some(_) { "DPoP" } else { "Bearer" }
  let fields : Map[String, Json] = {
    "access_token": Json::string(access_token),
    "token_type": Json::string(token_type),
    "expires_in": Json::number(
      self.issued_token_lifetime(access_token).to_double(),
    ),
    "scope": Json::string(self.issued_token_scope(access_token)),
  }
  if !rar.is_empty() {
    fields["authorization_details"] = Json::array(rar.copy())
  }
  match refresh_token {
    Some(token) => fields["refresh_token"] = Json::string(token)
    None => ()
  }
  if scopes.contains("openid") {
    let claims : Map[String, Json] = {
      "iss": Json::string(self.provider.issuer),
      "sub": Json::string(self.subject_for(client_id, subject)),
      "aud": Json::string(client_id),
      "iat": Json::number(now.to_double()),
      "exp": Json::number((now + self.ttl_of("IdToken")).to_double()),
      "auth_time": Json::number(auth_time.to_double()),
    }
    if acr is Some(acr) {
      claims["acr"] = Json::string(acr)
    }
    if !amr.is_empty() {
      claims["amr"] = Json::array(amr.map(Json::string))
    }
    if nonce is Some(nonce) {
      claims["nonce"] = Json::string(nonce)
    }
    if requested_claims is Some(raw) {
      let requested = match parse_claims_parameter(raw) {
        Ok(parsed) => parsed
        Err(error) => return Err(error)
      }
      if !requested.id_token.is_empty() {
        let available = match
          self.available_claims(subject, scopes, client_id=Some(client_id)) {
          Some(values) => values
          None => Map([])
        }
        let session_available : Map[String, Json] = Map([])
        for name, value in available {
          session_available[name] = value
        }
        if acr is Some(acr) {
          session_available["acr"] = Json::string(acr)
        }
        if !amr.is_empty() {
          session_available["amr"] = Json::array(amr.map(Json::string))
        }
        match
          merge_id_token_claims(claims, session_available, requested.id_token) {
          Ok(_) => ()
          Err(error) => return Err(error)
        }
      }
    }
    let include_sid = match self.provider.client(client_id) {
      Some(client) => client.include_sid()
      None => false
    }
    if include_sid {
      match sid {
        Some(sid) => claims["sid"] = Json::string(sid)
        None => ()
      }
    }
    let include_scope_claims = !self.provider.conform_id_token_claims() ||
      !self.provider.features().userinfo() ||
      !resources.is_empty()
    if include_scope_claims {
      match self.available_claims(subject, scopes, client_id=Some(client_id)) {
        Some(available) =>
          for name, value in available {
            if !claims.contains(name) {
              claims[name] = value
            }
          }
        None => ()
      }
    }
    let id_token = match self.signed_id_token(client_id, Json::object(claims)) {
      Ok(token) => token
      Err(error) => return Err(error)
    }
    fields["id_token"] = Json::string(id_token)
  }
  self.tell("grant.success", data={
    "client_id": Json::string(client_id),
    "subject": Json::string(subject),
  })
  Ok(Json::object(fields))
}

///|
/// Poll the token endpoint with a device code. `slow_down` also widens the
/// interval, so a client that ignores the first warning is throttled further.
pub fn AuthorizationServer::device_token(
  self : AuthorizationServer,
  device_code : String,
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
  let grant = match (self.store.get)(device_key(device_code)) {
    Some(record) =>
      match device_restore(record) {
        Some(grant) => grant
        None => return Err(oauth_error("expired_token", "Unknown device code"))
      }
    None => return Err(oauth_error("expired_token", "Unknown device code"))
  }
  guard grant.client_id == client_id else {
    return Err(
      oauth_error("invalid_grant", "Device code was not issued to this client"),
    )
  }
  let now = (self.clock)()
  if grant.expires <= now {
    self.delete_device(device_code, grant.user_code)
    self.tell("device_code.destroyed", data={
      "client_id": Json::string(grant.client_id),
    })
    return Err(oauth_error("expired_token", "The device code has expired"))
  }
  if now < grant.last_poll + grant.interval {
    let updated = { ..grant, last_poll: now, interval: grant.interval + 5L, }
    (self.store.put)(device_key(device_code), device_entry(updated))
    return Err(oauth_error("slow_down", "Polling too quickly"))
  }
  let current = { ..grant, last_poll: now, }
  match current.status {
    "pending" => {
      (self.store.put)(device_key(device_code), device_entry(current))
      Err(oauth_error("authorization_pending", "The user has not approved yet"))
    }
    "denied" => {
      (self.store.put)(device_key(device_code), device_entry(current))
      Err(oauth_error("access_denied", "The user denied the request"))
    }
    "approved" => {
      let subject = match current.subject {
        Some(subject) => subject
        None => return Err(oauth_error("expired_token", "Unknown device code"))
      }
      let auth_time = match current.auth_time {
        Some(auth_time) => auth_time
        None => return Err(oauth_error("expired_token", "Unknown device code"))
      }
      guard self.store.count("access") < 4096 else {
        return Err(
          oauth_error("temporarily_unavailable", "Too many active grants"),
        )
      }
      self.delete_device(device_code, current.user_code)
      self.tell("device_code.consumed", data={
        "client_id": Json::string(client_id),
      })
      self.issue_grant_tokens(
        client_id,
        subject,
        auth_time,
        current.scopes,
        dpop_jkt,
        self.bound_cert(mtls_cert),
        current.resources,
        requested_resources=resources,
      )
    }
    _ => Err(oauth_error("invalid_grant", "Invalid device authorization"))
  }
}

///|
/// Client-credentials grant (RFC 6749 §4.4): confidential clients only, no ID
/// Token and no refresh token, subject is the client identifier.
pub fn AuthorizationServer::client_credentials(
  self : AuthorizationServer,
  client_id : String,
  scope : String?,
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
  guard self.provider.features().client_credentials() else {
    return Err(
      oauth_error("unsupported_grant_type", "client_credentials is not enabled"),
    )
  }
  let client = match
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
    Ok(client) => client
    Err(error) => return Err(error)
  }
  // Upstream lib/actions/token.js#allowedGrantTypeCheck gates client_credentials
  // only on the client's `grant_types`; it does not require a confidential client.
  guard client.grant_types.contains("client_credentials") else {
    return Err(
      oauth_error(
        "unauthorized_client", "requested grant type is not allowed for this client",
      ),
    )
  }
  let scopes = match oauth_scopes(client, scope) {
    Ok(scopes) => scopes
    Err(error) => return Err(error)
  }
  // RFC 8707: client_credentials names its resource servers here; the audience
  // is only ever a resource this deployment registered.
  let resources = match
    normalize_resources(self.provider, resources, client_id=Some(client_id)) {
    Ok(resources) => resources
    Err(error) => return Err(error)
  }
  guard self.store.count("access") < 4096 else {
    return Err(oauth_error("temporarily_unavailable", "Too many active grants"))
  }
  let now = (self.clock)()
  match
    self.require_sender_constraint(
      client_id,
      dpop_jkt,
      self.bound_cert(mtls_cert),
    ) {
    Ok(_) => ()
    Err(error) => return Err(error)
  }
  let request = synthetic_authorization(client_id, scopes.copy(), resources)
  let access_token = match
    self.issue_access_token(
      request,
      client_id,
      now,
      None,
      dpop_jkt,
      cert=self.bound_cert(mtls_cert),
      subject_is_account=false,
      artifact="ClientCredentials",
    ) {
    Ok(token) => token
    Err(error) => return Err(error)
  }
  self.tell("grant.success", data={ "client_id": Json::string(client_id) })
  let token_type = if dpop_jkt is Some(_) { "DPoP" } else { "Bearer" }
  Ok({
    "access_token": Json::string(access_token),
    "token_type": Json::string(token_type),
    "expires_in": Json::number(
      self.issued_token_lifetime(access_token).to_double(),
    ),
    "scope": Json::string(self.issued_token_scope(access_token)),
  })
}
