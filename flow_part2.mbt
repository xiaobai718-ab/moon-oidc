///|
/// End a browser session. Tokens already issued stay valid; logout is not a
/// claim that offline JWTs can be revoked.
pub fn AuthorizationServer::close_session(
  self : AuthorizationServer,
  sid : String,
) -> Unit {
  let session = self.session(sid)
  let resolved = match session {
    Some(session) => Some(session)
    None =>
      // A token sid persists across browser identifier rotation; resolve it to
      // the live session so logout still cleans up what it must.
      match (self.store.get)(store_key("session_alias", sid)) {
        Some(String(uid)) => self.session_by_uid(uid)
        _ => None
      }
  }
  let target_sid = match resolved {
    Some(session) => session.sid
    None => sid
  }
  (self.store.delete)(store_key("session", target_sid))
  match resolved {
    Some(session) => {
      self.session_remove_indexes(session.uid)
      if self.provider.session_bound_tokens {
        for client_id, authorization in session.authorizations {
          let _ = client_id
          match authorization.grant_id {
            Some(grant_id) => ignore(self.revoke_grant(grant_id))
            None => ()
          }
        }
      }
      self.tell("session.destroyed", data={
        "sid": Json::string(target_sid),
        "uid": Json::string(session.uid),
      })
    }
    None =>
      self.tell("session.destroyed", data={ "sid": Json::string(target_sid) })
  }
}

///|
/// Sign an OIDC Back-Channel Logout token for one client and session. The host
/// delivers it to the registered `backchannel_logout_uri`; no token is issued
/// for a client that did not register a logout endpoint.
pub fn AuthorizationServer::logout_token(
  self : AuthorizationServer,
  client_id : String,
  sid : String,
  subject : String,
) -> Result[String, OAuthError] {
  guard self.provider.features().backchannel_logout() else {
    return Err(oauth_error("invalid_request", "Backchannel logout is disabled"))
  }
  let client = match self.provider.client(client_id) {
    Some(client) => client
    None => return Err(oauth_error("invalid_client", "Unknown client"))
  }
  guard client.backchannel_logout_uri is Some(_) else {
    return Err(
      oauth_error("invalid_request", "Client has no backchannel_logout_uri"),
    )
  }
  let now = (self.clock)()
  let claims : Map[String, Json] = {
    "iss": Json::string(self.provider.issuer),
    "aud": Json::string(client_id),
    "iat": Json::number(now.to_double()),
    "exp": Json::number((now + 120).to_double()),
    "jti": Json::string((self.random)()),
    "sub": Json::string(self.subject_for(client_id, subject)),
    "sid": Json::string(sid),
    "events": Json::object({
      "http://schemas.openid.net/event/backchannel-logout": Json::object(
        Map([]),
      ),
    }),
  }
  self.sign_for_client(client_id, "logout", Json::object(claims))
}

///|
/// Finish a consent-only interaction: the user is already signed in, so this only
/// records the decision and issues a code. The browser binding still applies.
pub fn AuthorizationServer::approve(
  self : AuthorizationServer,
  id : String,
  browser : String,
  consent~ : Bool,
  acr~ : String? = None,
  amr~ : Array[String] = [],
) -> Result[AuthorizationResponse, OAuthError] {
  let interaction = match self.lookup_interaction(id) {
    Some(i) if i.expires > (self.clock)() && i.browser == browser => i
    _ =>
      return Err(
        oauth_error("invalid_request", "Invalid or expired consent interaction"),
      )
  }
  self.remove_interaction(id)
  self.tell("interaction.ended", data={
    "client_id": Json::string(interaction.request.client_id),
  })
  let request = interaction.request
  guard consent else {
    return self.authorization_error(request, "access_denied")
  }
  let session = match interaction.session {
    Some(sid) => self.session(sid)
    None => None
  }
  guard session is Some(session) else {
    return Err(oauth_error("login_required", "The browser session has ended"))
  }
  let effective_acr = match acr {
    Some(_) => acr
    None => session.acr
  }
  let effective_amr = if !amr.is_empty() {
    amr.copy()
  } else {
    session.amr.copy()
  }
  if acr is Some(_) || !amr.is_empty() {
    let updated = { ..session, acr: effective_acr, amr: effective_amr.copy(), }
    self.session_save(updated)
  }
  let response = match
    self.authorization_response(
      request,
      session.subject,
      session.auth_time,
      Some(session.sid),
      acr=effective_acr,
      amr=effective_amr,
      grant_id=interaction.grant_id,
    ) {
    Ok(response) => response
    Err(error) => return Err(error)
  }
  self.remember_consent(session.subject, request)
  Ok(response)
}

///|
/// A consumed authorization code with everything needed to finish the exchange.
/// The host can persist the engine snapshot between consumption and issuance, so
/// a crash loses the code (fails closed) instead of resurrecting it.
pub(all) struct CodeTicket {
  code : String
  client_id : String
  redirect_uri : String
  scopes : Array[String]
  code_challenge : String
  nonce : String?
  subject : String
  auth_time : Int64
  acr : String?
  amr : Array[String]
  expires : Int64
  sid : String?
  resources : Array[String]
  authorization_details : Array[Json]
  /// The `claims` parameter as the client sent it, so the token endpoint mints the ID
  /// Token the authorization promised.
  claims : String?
  /// The `prompt` values and `max_age` the authorization carried: upstream reads them
  /// again at the token endpoint to decide whether `auth_time` belongs in the ID Token.
  prompt : Array[String]
  max_age : Int64?
}

///|
/// Snapshot of the durable protocol state: unconsumed codes, live access grants

///|
/// RFC 8693 §4.1: the acting party of a delegated token. The value is kept as the
/// JSON object it was signed with, so a longer chain nests unchanged.
fn read_act(json : Json) -> Json? {
  match json {
    Object(fields) =>
      match fields.get("act") {
        Some(Object(inner)) => Some(Json::object(inner))
        _ => None
      }
    _ => None
  }
}

///|
fn write_act(fields : Map[String, Json], act : Json?) -> Unit {
  match act {
    Some(value) => fields["act"] = value
    None => ()
  }
}

///|
/// and used-code tombstones. Browser-bound interactions are persisted too,
/// so a submitted interaction can safely resume across a process restart.
fn grant_snapshot(grant : CodeGrant) -> Json {
  let fields : Map[String, Json] = {
    "client_id": Json::string(grant.request.client_id),
    "redirect_uri": Json::string(grant.request.redirect_uri),
    "scopes": Json::array(grant.request.scopes.map(Json::string)),
    "code_challenge": Json::string(grant.request.code_challenge),
    "subject": Json::string(grant.subject),
    "auth_time": Json::number(grant.auth_time.to_double()),
    "expires": Json::number(grant.expires.to_double()),
  }
  if grant.request.nonce is Some(nonce) {
    fields["nonce"] = Json::string(nonce)
  }
  if grant.sid is Some(sid) {
    fields["sid"] = Json::string(sid)
  }
  if grant.jkt is Some(jkt) {
    fields["jkt"] = Json::string(jkt)
  }
  if grant.cert is Some(cert) {
    fields["cert"] = Json::string(cert)
  }
  write_resources(fields, grant.request.resources)
  write_act(fields, grant.act)
  if !grant.request.authorization_details.is_empty() {
    fields["authorization_details"] = Json::array(
      grant.request.authorization_details,
    )
  }
  if grant.acr is Some(acr) {
    fields["acr"] = Json::string(acr)
  }
  if !grant.amr.is_empty() {
    fields["amr"] = Json::array(grant.amr.map(Json::string))
  }
  if grant.request.claims is Some(raw) {
    fields["claims"] = Json::string(raw)
  }
  if !grant.request.prompt.is_empty() {
    fields["prompt"] = Json::array(grant.request.prompt.map(Json::string))
  }
  match grant.request.max_age {
    Some(value) => fields["max_age"] = Json::number(value.to_double())
    None => ()
  }
  if !grant.request.extra.is_empty() {
    fields["extra"] = Json::object(grant.request.extra)
  }
  Json::object(fields)
}

///|
fn grant_restore(json : Json) -> CodeGrant? {
  guard json
    is {
      "client_id": String(client_id),
      "redirect_uri": String(redirect_uri),
      "scopes": Array(scope_items),
      "code_challenge": String(code_challenge),
      "subject": String(subject),
      "auth_time": Number(auth_time, ..),
      "expires": Number(expires, ..),
      ..
    } else {
    return None
  }
  let scopes : Array[String] = []
  for item in scope_items {
    guard item is String(scope) else { return None }
    scopes.push(scope)
  }
  let nonce = match json {
    { "nonce": String(value), .. } => Some(value)
    _ => None
  }
  let sid = match json {
    { "sid": String(value), .. } => Some(value)
    _ => None
  }
  let jkt = match json {
    { "jkt": String(value), .. } => Some(value)
    _ => None
  }
  let cert = match json {
    { "cert": String(value), .. } => Some(value)
    _ => None
  }
  let resources = read_resources(json)
  let authorization_details = match json {
    { "authorization_details": Array(items), .. } => items
    _ => []
  }
  let claims = match json {
    { "claims": String(raw), .. } => Some(raw)
    _ => None
  }
  let prompt = match read_optional_string_array(json, "prompt") {
    Ok(Some(items)) => items
    Ok(None) => []
    Err(_) => return None
  }
  let max_age = match json {
    { "max_age": Number(value, ..), .. } => Some(value.to_int64())
    _ => None
  }
  let acr = match json {
    { "acr": String(value), .. } => Some(value)
    _ => None
  }
  let amr = match read_optional_string_array(json, "amr") {
    Ok(Some(items)) => items
    Ok(None) => []
    Err(_) => return None
  }
  let extra : Map[String, Json] = match json {
    { "extra": Object(fields), .. } => {
      let copy : Map[String, Json] = Map([])
      for key, value in fields {
        copy[key] = value
      }
      copy
    }
    _ => Map([])
  }
  Some({
    request: {
      client_id,
      redirect_uri,
      response_type: "code",
      response_mode: response_mode_query,
      scopes,
      code_challenge,
      state: None,
      nonce,
      prompt,
      max_age,
      resources,
      authorization_details,
      claims,
      extra,
    },
    subject,
    auth_time: auth_time.to_int64(),
    acr,
    amr,
    expires: expires.to_int64(),
    sid,
    jkt,
    cert,
    act: read_act(json),
  })
}

///|
/// Decode a session record written by `session_entry`.
fn session_restore(json : Json) -> Session? {
  guard json
    is {
      "sid": String(sid),
      "subject": String(subject),
      "auth_time": Number(auth_time, ..),
      "expires": Number(expires, ..),
      ..
    } else {
    return None
  }
  let acr = match json {
    { "acr": String(value), .. } => Some(value)
    _ => None
  }
  let amr = match read_optional_string_array(json, "amr") {
    Ok(Some(items)) => items
    Ok(None) => []
    Err(_) => return None
  }
  let uid = match json {
    { "uid": String(value), .. } => value
    _ => sid
  }
  let authorizations : Map[String, SessionAuthorization] = Map([])
  match json {
    { "authorizations": Object(entries), .. } =>
      for client_id, value in entries {
        guard value is { "sid": String(auth_sid), .. } else { return None }
        let grant_id = match value {
          { "grant_id": String(id), .. } => Some(id)
          _ => None
        }
        authorizations[client_id] = { sid: auth_sid, grant_id, }
      }
    { "authorizations": _, .. } => return None
    _ => ()
  }
  Some({
    sid,
    uid,
    subject,
    auth_time: auth_time.to_int64(),
    acr,
    amr,
    expires: expires.to_int64(),
    transient: match json {
      { "transient": True, .. } => true
      _ => false
    },
    authorizations,
    touched: false,
  })
}

///|
/// Decode a refresh record written by `refresh_entry`.
fn refresh_restore(json : Json) -> RefreshGrant? {
  guard json
    is {
      "family": String(family),
      "client_id": String(client_id),
      "subject": String(subject),
      "auth_time": Number(auth_time, ..),
      "scopes": Array(scope_items),
      "expires": Number(expires, ..),
      ..
    } else {
    return None
  }
  let scopes : Array[String] = []
  for item in scope_items {
    guard item is String(scope) else { return None }
    scopes.push(scope)
  }
  let used = match json {
    { "used": True, .. } => true
    _ => false
  }
  let sid = match json {
    { "sid": String(value), .. } => Some(value)
    _ => None
  }
  let jkt = match json {
    { "jkt": String(value), .. } => Some(value)
    _ => None
  }
  let cert = match json {
    { "cert": String(value), .. } => Some(value)
    _ => None
  }
  let resources = read_resources(json)
  let details = match json {
    { "details": Array(items), .. } => items
    _ => []
  }
  let claims = match json {
    { "claims": String(raw), .. } => Some(raw)
    _ => None
  }
  let nonce = match json {
    { "nonce": String(value), .. } => Some(value)
    _ => None
  }
  let acr = match json {
    { "acr": String(value), .. } => Some(value)
    _ => None
  }
  let amr = match read_optional_string_array(json, "amr") {
    Ok(Some(items)) => items
    Ok(None) => []
    Err(_) => return None
  }
  let expires_at = expires.to_int64()
  // Records written before these fields existed get the chain started at the
  // token's own issue time, one plain lifetime before it expires.
  let issued_at = match json {
    { "issued_at": Number(value, ..), .. } => value.to_int64()
    _ => expires_at - refresh_lifetime
  }
  let initial_issued_at = match json {
    { "initial_issued_at": Number(value, ..), .. } => value.to_int64()
    _ => issued_at
  }
  let rotations = match json {
    { "rotations": Number(value, ..), .. } => value.to_int()
    _ => 0
  }
  Some({
    family,
    client_id,
    subject,
    auth_time: auth_time.to_int64(),
    acr,
    amr,
    scopes,
    expires: expires_at,
    issued_at,
    initial_issued_at,
    rotations,
    sid,
    jkt,
    cert,
    resources,
    act: read_act(json),
    details,
    claims,
    nonce,
    used,
  })
}

///|
/// Encode a browser session as a store record.
fn session_entry(session : Session) -> Json {
  let fields : Map[String, Json] = {
    "sid": Json::string(session.sid),
    "uid": Json::string(session.uid),
    "subject": Json::string(session.subject),
    "auth_time": Json::number(session.auth_time.to_double()),
    "expires": Json::number(session.expires.to_double()),
    "transient": Json::boolean(session.transient),
  }
  if session.acr is Some(acr) {
    fields["acr"] = Json::string(acr)
  }
  if !session.amr.is_empty() {
    fields["amr"] = Json::array(session.amr.map(Json::string))
  }
  if !session.authorizations.is_empty() {
    let entries : Map[String, Json] = Map([])
    for client_id, authorization in session.authorizations {
      let entry : Map[String, Json] = { "sid": Json::string(authorization.sid) }
      match authorization.grant_id {
        Some(grant_id) => entry["grant_id"] = Json::string(grant_id)
        None => ()
      }
      entries[client_id] = Json::object(entry)
    }
    fields["authorizations"] = Json::object(entries)
  }
  Json::object(fields)
}

///|
/// Encode a refresh grant as a store record.
fn refresh_entry(token : String, grant : RefreshGrant) -> Json {
  let fields : Map[String, Json] = {
    "token": Json::string(token),
    "family": Json::string(grant.family),
    "client_id": Json::string(grant.client_id),
    "subject": Json::string(grant.subject),
    "auth_time": Json::number(grant.auth_time.to_double()),
    "scopes": Json::array(grant.scopes.map(Json::string)),
    "expires": Json::number(grant.expires.to_double()),
    "issued_at": Json::number(grant.issued_at.to_double()),
    "initial_issued_at": Json::number(grant.initial_issued_at.to_double()),
    "rotations": Json::number(grant.rotations.to_int64().to_double()),
    "used": Json::boolean(grant.used),
  }
  if grant.acr is Some(acr) {
    fields["acr"] = Json::string(acr)
  }
  if !grant.amr.is_empty() {
    fields["amr"] = Json::array(grant.amr.map(Json::string))
  }
  if grant.sid is Some(sid) {
    fields["sid"] = Json::string(sid)
  }
  if grant.jkt is Some(jkt) {
    fields["jkt"] = Json::string(jkt)
  }
  if grant.cert is Some(cert) {
    fields["cert"] = Json::string(cert)
  }
  write_resources(fields, grant.resources)
  write_act(fields, grant.act)
  if !grant.details.is_empty() {
    fields["details"] = Json::array(grant.details)
  }
  if grant.claims is Some(raw) {
    fields["claims"] = Json::string(raw)
  }
  if grant.nonce is Some(nonce) {
    fields["nonce"] = Json::string(nonce)
  }
  Json::object(fields)
}

///|
/// Encode a grant as a store record, embedding its key so a snapshot can be
/// rebuilt from the store alone.
fn grant_entry(grant : CodeGrant, name : String, value : String) -> Json {
  let entry = grant_snapshot(grant)
  guard entry is Object(fields) else { return entry }
  fields[name] = Json::string(value)
  Json::object(fields)
}

///|
pub fn AuthorizationServer::snapshot(self : AuthorizationServer) -> Json {
  let codes : Array[Json] = []
  for key in (self.store.list)("codes") {
    match (self.store.get)(key) {
      Some(entry) => codes.push(entry)
      None => ()
    }
  }
  let access : Array[Json] = []
  for key in (self.store.list)("access") {
    match (self.store.get)(key) {
      Some(entry) => access.push(entry)
      None => ()
    }
  }
  let used : Array[Json] = []
  for key in (self.store.list)("used") {
    match (self.store.get)(key) {
      Some(String(token)) => {
        let code = key.split(":").collect()[1:].join(":")
        used.push({ "code": Json::string(code), "token": Json::string(token) })
      }
      _ => ()
    }
  }
  let refresh : Array[Json] = []
  for key in (self.store.list)("refresh") {
    match (self.store.get)(key) {
      Some(record) => refresh.push(record)
      None => ()
    }
  }
  let access_family : Array[Json] = []
  for key in (self.store.list)("family") {
    match (self.store.get)(key) {
      Some(String(value)) => {
        let token = key.split(":").collect()[1:].join(":")
        access_family.push({
          "token": Json::string(token),
          "family": Json::string(value),
        })
      }
      _ => ()
    }
  }
  let sessions : Array[Json] = []
  for key in (self.store.list)("session") {
    match (self.store.get)(key) {
      Some(record) => sessions.push(record)
      None => ()
    }
  }
  let initial_access : Array[Json] = []
  for key in (self.store.list)("initial_access") {
    match (self.store.get)(key) {
      Some(record) => initial_access.push(record)
      None => ()
    }
  }
  let consents : Array[Json] = []
  for key in (self.store.list)("consent") {
    match (self.store.get)(key) {
      Some(Array(scopes)) => {
        let consent_key = key.split(":").collect()[1:].join(":")
        consents.push({
          "key": Json::string(consent_key),
          "scopes": Json::array(scopes),
        })
      }
      _ => ()
    }
  }
  let interactions = (self.store.list)("interaction").filter_map(key => {
    (self.store.get)(key)
  })
  let grants = (self.store.list)("grant").filter_map(key => {
    (self.store.get)(key)
  })
  let grant_refs : Array[Json] = (self.store.list)("grant_ref").filter_map(key => {
    match (self.store.get)(key) {
      Some(value) => Some({ "key": Json::string(key), "grantId": value })
      None => None
    }
  })
  let backchannel : Map[String, Json] = Map([])
  for kind in ["ciba", "ciba_notification"] {
    let entries : Array[Json] = []
    for key in (self.store.list)(kind) {
      if (self.store.get)(key) is Some(record) {
        entries.push({ "key": Json::string(key), "record": record })
      }
    }
    backchannel[kind] = Json::array(entries)
  }
  let registrations = (self.provider.dynamic_clients.list)("registration").filter_map(key => {
      (self.provider.dynamic_clients.get)(key)
    },
  )
  {
    "version": Json::number(3),
    "codes": Json::array(codes),
    "access": Json::array(access),
    "used": Json::array(used),
    "refresh": Json::array(refresh),
    "access_family": Json::array(access_family),
    "sessions": Json::array(sessions),
    "initial_access": Json::array(initial_access),
    "consents": Json::array(consents),
    "grants": Json::array(grants),
    "grant_refs": Json::array(grant_refs),
    "interactions": Json::array(interactions),
    "backchannel": Json::object(backchannel),
    "registrations": Json::array(registrations),
  }
}

///|
/// Restore a snapshot into an engine that has no protocol state yet. Malformed
/// documents are rejected rather than partially applied, so a corrupt file can
/// never silently reset consumption history.
pub fn AuthorizationServer::restore(
  self : AuthorizationServer,
  json : Json,
) -> Result[Unit, String] {
  let staged_provider = { ..self.provider, dynamic_clients: memory_store(), }
  let staged = { ..self, store: memory_store(), provider: staged_provider, }
  match staged.restore_records(json) {
    Err(error) => Err(error)
    Ok(_) => {
      for
        kind in [
          "codes", "access", "used", "refresh", "family", "session", "session_uid",
          "session_alias", "initial_access", "consent", "grant", "grant_ref", "interaction",
          "ciba", "ciba_notification",
        ] {
        for key in (staged.store.list)(kind) {
          if (staged.store.get)(key) is Some(record) {
            (self.store.put)(key, record)
          }
        }
      }
      for kind in ["registration", "client"] {
        for key in (staged.provider.dynamic_clients.list)(kind) {
          if (staged.provider.dynamic_clients.get)(key) is Some(record) {
            (self.provider.dynamic_clients.put)(key, record)
          }
        }
      }
      Ok(())
    }
  }
}

///|
fn AuthorizationServer::restore_records(
  self : AuthorizationServer,
  json : Json,
) -> Result[Unit, String] {
  guard json
    is {
      "version": Number(version, ..),
      "codes": Array(code_items),
      "access": Array(access_items),
      "used": Array(used_items),
      ..
    } &&
    (version.to_int() == 1 || version.to_int() == 2 || version.to_int() == 3) else {
    return Err("unsupported state document version or shape")
  }
  let registrations = match json {
    Object(fields) =>
      match fields.get("registrations") {
        None => []
        Some(Array(items)) => items
        Some(_) => return Err("malformed client registration list")
      }
    _ => []
  }
  for item in registrations {
    guard dynamic_client_restore(item) is Some(record) else {
      return Err("malformed client registration record")
    }
    let client = record.client
    guard !self.provider.clients.contains(client.client_id) &&
      !self.provider.dynamic_clients.has(store_key("client", client.client_id)) &&
      record.token_hash.has_prefix("pbkdf2-sha256$") &&
      valid_dynamic_client(
        client,
        self.provider.trust_proxy_client_cert || self.provider.mtls is Some(_),
        enabled=self.provider.enabled_jwa,
      ) &&
      valid_ciba_client(
        client,
        self.provider.ciba_delivery_modes,
        self.provider.enabled_jwa,
      ) &&
      self.provider.client_auth_methods().contains(client.auth_method) &&
      client.response_types.all(rt => self.provider.response_types.contains(rt)) else {
      return Err("invalid or duplicate restored client registration")
    }
    (self.provider.dynamic_clients.put)(
      store_key("registration", client.client_id),
      item,
    )
    (self.provider.dynamic_clients.put)(
      store_key("client", client.client_id),
      client_entry(client),
    )
  }
  let backchannel = match json {
    { "backchannel": Object(values), .. } => values
    _ => Map([])
  }
  for kind, entries in backchannel {
    guard ["ciba", "ciba_notification"].contains(kind) &&
      entries is Array(entries) else {
      return Err("malformed backchannel snapshot")
    }
    for entry in entries {
      guard entry is { "key": String(key), "record": record, .. } &&
        key.has_prefix(kind + ":") else {
        return Err("malformed backchannel record")
      }
      if kind == "ciba" {
        guard ciba_restore(record) is Some(_) else {
          return Err("malformed CIBA request")
        }
      } else {
        guard record
          is {
            "endpoint": String(_),
            "token": String(_),
            "body": _,
            "expires": Number(_, ..),
            ..
          } else {
          return Err("malformed CIBA notification")
        }
      }
      (self.store.put)(key, record)
    }
  }
  let interactions = match json {
    { "interactions": Array(items), .. } => items
    _ => []
  }
  for item in interactions {
    guard interaction_restore(item) is Some(_) else {
      return Err("malformed interaction entry")
    }
  }
  for item in interactions {
    let (id, _) = interaction_restore(item).unwrap()
    (self.store.put)(store_key("interaction", id), item)
  }
  let grants = match json {
    { "grants": Array(items), .. } => items
    _ => []
  }
  let grant_refs = match json {
    { "grant_refs": Array(items), .. } => items
    _ => []
  }
  for item in grants {
    guard consent_grant_restore(item) is Some(_) else {
      return Err("malformed consent grant")
    }
  }
  for item in grant_refs {
    guard item is { "key": String(key), "grantId": String(_), .. } &&
      key.has_prefix("grant_ref:") else {
      return Err("malformed grant reference")
    }
  }
  for item in grants {
    let grant = consent_grant_restore(item).unwrap()
    (self.store.put)(store_key("grant", grant.id), item)
  }
  for item in grant_refs {
    if item is { "key": String(key), "grantId": String(id), .. } {
      (self.store.put)(key, Json::string(id))
    }
  }
  for item in code_items {
    guard item is { "code": String(code), .. } && grant_restore(item) is Some(_) else {
      return Err("malformed code entry")
    }
    (self.store.put)(store_key("codes", code), item)
  }
  for item in access_items {
    guard item is { "token": String(token), .. } &&
      grant_restore(item) is Some(_) else {
      return Err("malformed access entry")
    }
    (self.store.put)(store_key("access", token), item)
  }
  for item in used_items {
    guard item is { "code": String(code), "token": String(token), .. } else {
      return Err("malformed used-code entry")
    }
    (self.store.put)(store_key("used", code), Json::string(token))
  }
  // Version 1 documents predate refresh tokens; both shapes are readable.
  let refresh_items = match json {
    { "refresh": Array(items), .. } => items
    _ => []
  }
  for item in refresh_items {
    guard item is { "token": String(token), .. } &&
      refresh_restore(item) is Some(_) else {
      return Err("malformed refresh entry")
    }
    (self.store.put)(store_key("refresh", token), item)
  }
  let family_items = match json {
    { "access_family": Array(items), .. } => items
    _ => []
  }
  for item in family_items {
    guard item is { "token": String(token), "family": String(family), .. } else {
      return Err("malformed access family entry")
    }
    (self.store.put)(store_key("family", token), Json::string(family))
  }
  let session_items = match json {
    { "sessions": Array(items), .. } => items
    _ => []
  }
  for item in session_items {
    guard session_restore(item) is Some(session) else {
      return Err("malformed session entry")
    }
    (self.store.put)(store_key("session", session.sid), item)
    (self.store.put)(
      store_key("session_uid", session.uid),
      Json::string(session.sid),
    )
    for client_id, authorization in session.authorizations {
      let _ = client_id
      (self.store.put)(
        store_key("session_alias", authorization.sid),
        Json::string(session.uid),
      )
    }
  }
  let initial_access_items = match json {
    { "initial_access": Array(items), .. } => items
    _ => []
  }
  for item in initial_access_items {
    guard valid_initial_access_token_record(item) else {
      return Err("malformed initial access token entry")
    }
    let token = match item {
      { "jti": String(value), .. } => value
      _ => return Err("malformed initial access token entry")
    }
    (self.store.put)(store_key("initial_access", token), item)
  }
  let consent_items = match json {
    { "consents": Array(items), .. } => items
    _ => []
  }
  for item in consent_items {
    guard item is { "key": String(key), "scopes": Array(scope_items), .. } else {
      return Err("malformed consent entry")
    }
    let scopes : Array[String] = []
    for scope_item in scope_items {
      guard scope_item is String(scope) else {
        return Err("malformed consent scopes")
      }
      scopes.push(scope)
    }
    (self.store.put)(
      store_key("consent", key),
      Json::array(scopes.map(Json::string)),
    )
  }
  Ok(())
}

///|
/// Upstream `assignClaims` (lib/actions/authorization/claims.js): the ID Token
/// carries `auth_time` only when the request asked for it — through `max_age`,
/// a client with `require_auth_time`, or `prompt=login`.
fn AuthorizationServer::auth_time_is_requested(
  self : AuthorizationServer,
  client_id : String,
  request : ValidatedAuthorization,
) -> Bool {
  if request.max_age is Some(_) || request.prompt.contains("login") {
    return true
  }
  match self.provider.client(client_id) {
    Some(client) => client.require_auth_time
    None => false
  }
}

///|
fn CodeGrant::ticket(self : CodeGrant, code : String) -> CodeTicket {
  {
    code,
    client_id: self.request.client_id,
    redirect_uri: self.request.redirect_uri,
    scopes: self.request.scopes.copy(),
    code_challenge: self.request.code_challenge,
    nonce: self.request.nonce,
    subject: self.subject,
    auth_time: self.auth_time,
    acr: self.acr,
    amr: self.amr.copy(),
    expires: self.expires,
    sid: self.sid,
    resources: self.request.resources,
    authorization_details: self.request.authorization_details.copy(),
    claims: self.request.claims,
    prompt: self.request.prompt.copy(),
    max_age: self.request.max_age,
  }
}

///|
fn CodeTicket::grant(self : CodeTicket) -> CodeGrant {
  {
    request: {
      client_id: self.client_id,
      redirect_uri: self.redirect_uri,
      response_type: "code",
      response_mode: response_mode_query,
      scopes: self.scopes.copy(),
      code_challenge: self.code_challenge,
      state: None,
      nonce: self.nonce,
      prompt: self.prompt.copy(),
      max_age: self.max_age,
      resources: self.resources,
      authorization_details: self.authorization_details.copy(),
      claims: self.claims,
      extra: Map([]),
    },
    subject: self.subject,
    auth_time: self.auth_time,
    acr: self.acr,
    amr: self.amr.copy(),
    expires: self.expires,
    sid: self.sid,
    jkt: None,
    cert: None,
    act: None,
  }
}

///|
/// Consume a code without validating anything else. Replaying an already used
/// code revokes the access token issued for it. No suspension point exists
/// between the lookup and the removal on MoonBit's cooperative runtime, so one
/// process consumes a code at most once.
pub fn AuthorizationServer::consume(
  self : AuthorizationServer,
  code : String,
) -> CodeTicket? {
  guard self.bound_grant_alive("codes", code) else { return None }
  match (self.store.get)(store_key("used", code)) {
    Some(String(token)) => {
      (self.store.delete)(store_key("access", token))
      self.tell("access_token.destroyed")
      (self.store.delete)(store_key("used", code))
      return None
    }
    _ => ()
  }
  match (self.store.take)(store_key("codes", code)) {
    Some(record) =>
      match grant_restore(record) {
        Some(grant) => {
          self.tell("authorization_code.consumed", data={
            "client_id": Json::string(grant.request.client_id),
            "subject": Json::string(grant.subject),
          })
          Some(grant.ticket(code))
        }
        None => None
      }
    None => None
  }
}

///|
/// Finish an exchange for a code that was already consumed. Validates expiry,
/// client binding, redirect binding, PKCE and client authentication. A failure
/// cannot leave the code usable because consumption already happened.
pub fn AuthorizationServer::redeem(
  self : AuthorizationServer,
  ticket : CodeTicket,
  client_id : String,
  redirect_uri : String,
  verifier : String,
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
  guard self.bound_grant_alive("codes", ticket.code) else {
    return Err(
      oauth_error(
        "invalid_grant", "Authorization grant has expired or was revoked",
      ),
    )
  }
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
  // RFC 7636 §4.6: a code issued without a challenge carries no verifier requirement
  // (the deployment's PKCE policy allowed it); a code issued with one must present the
  // matching verifier.
  let pkce_ok = if ticket.code_challenge.is_blank() {
    true
  } else {
    valid_verifier(verifier) &&
    pkce_challenge(verifier) == ticket.code_challenge
  }
  // At the token endpoint, redirect_uri may be omitted after S256 PKCE was used;
  // for a code issued without PKCE the deployment's
  // allowOmittingSingleRegisteredRedirectUri setting decides whether the sole
  // registered redirect URI may be inferred.
  let redirect_ok = if redirect_uri.is_blank() {
    if !ticket.code_challenge.is_blank() {
      pkce_ok
    } else if self.provider.allow_omitting_single_registered_redirect_uri() {
      match self.provider.client(client_id) {
        Some(client) =>
          client.redirect_uris.length() == 1 &&
          client.redirect_uris[0] == ticket.redirect_uri
        None => false
      }
    } else {
      false
    }
  } else {
    ticket.redirect_uri == redirect_uri
  }
  guard ticket.expires > (self.clock)() &&
    ticket.client_id == client_id &&
    redirect_ok &&
    pkce_ok else {
    return Err(
      oauth_error(
        "invalid_grant", "Invalid, expired or already used authorization code",
      ),
    )
  }
  let granted_resources = ticket.resources.copy()
  let selected_resources = match
    self.provider.select_token_resources(
      client_id,
      granted_resources,
      resources,
      ticket.scopes,
    ) {
    Ok(selected) => selected
    Err(error) => return Err(error)
  }
  let ticket = { ..ticket, resources: selected_resources, }
  self.cleanup()
  guard self.store.count("access") < 4096 else {
    return Err(oauth_error("temporarily_unavailable", "Too many active grants"))
  }
  let now = (self.clock)()
  let cert = self.bound_cert(mtls_cert)
  // FAPI: no access token leaves this deployment without a sender constraint.
  match self.require_sender_constraint(client_id, dpop_jkt, cert) {
    Ok(_) => ()
    Err(error) => return Err(error)
  }
  let claims : Map[String, Json] = {
    "iss": Json::string(self.provider.issuer),
    "sub": Json::string(self.subject_for(client_id, ticket.subject)),
    "aud": Json::string(client_id),
    "iat": Json::number(now.to_double()),
    "exp": Json::number((now + self.ttl_of("IdToken")).to_double()),
  }
  // Upstream lib/actions/authorization/claims.js#assignClaims: auth_time is
  // assigned when the request carried max_age, the client requires it, or the
  // request prompted for login.
  if self.auth_time_is_requested(client_id, ticket.grant().request) {
    claims["auth_time"] = Json::number(ticket.auth_time.to_double())
  }
  if ticket.nonce is Some(nonce) {
    claims["nonce"] = Json::string(nonce)
  }
  // Upstream `Client#includeSid()`: sid is released only for a client that
  // registered a backchannel logout URI and asked for the session identifier.
  let include_sid = match self.provider.client(client_id) {
    Some(client) => client.include_sid()
    None => false
  }
  if include_sid {
    match ticket.sid {
      Some(sid) => claims["sid"] = Json::string(sid)
      None => ()
    }
  }
  // Configuration.conformIdTokenClaims at the token endpoint: scope claims stay in
  // UserInfo unless UserInfo is disabled, the token targets a resource, or the
  // deployment asks for them here.
  let include_scope_claims = !self.provider.conform_id_token_claims() ||
    !self.provider.features().userinfo() ||
    !ticket.grant().request.resources.is_empty()
  let available = match
    self.available_claims(
      ticket.subject,
      ticket.scopes,
      client_id=Some(client_id),
      requested=ticket.grant().request.claims,
      grant_id=self.bound_grant("codes", ticket.code),
    ) {
    Some(available) => available
    None => Map([])
  }
  let session_available : Map[String, Json] = Map([])
  for name, value in available {
    session_available[name] = value
  }
  if ticket.acr is Some(value) {
    session_available["acr"] = Json::string(value)
  }
  if !ticket.amr.is_empty() {
    session_available["amr"] = Json::array(ticket.amr.map(Json::string))
  }
  if include_scope_claims {
    for name, value in available {
      if !claims.contains(name) {
        claims[name] = value
      }
    }
  }
  // OIDC Core 5.5: the claims the client named for the ID Token, filtered to what this
  // account can say. Registered claims above win, so `sub` cannot be overridden.
  if ticket.claims is Some(raw) {
    let requested = match parse_claims_parameter(raw) {
      Ok(parsed) => parsed
      Err(error) => return Err(error)
    }
    let has_acr = requested.id_token.any(claim => claim.name == "acr")
    let has_amr = requested.id_token.any(claim => claim.name == "amr")
    if !requested.id_token.is_empty() {
      match
        merge_id_token_claims(claims, session_available, requested.id_token) {
        Ok(_) => ()
        Err(error) => return Err(error)
      }
    }
    if !has_acr {
      match ticket.acr {
        Some(value) =>
          if !claims.contains("acr") {
            claims["acr"] = Json::string(value)
          }
        None => ()
      }
    }
    if !has_amr && !ticket.amr.is_empty() {
      if !claims.contains("amr") {
        claims["amr"] = Json::array(ticket.amr.map(Json::string))
      }
    }
  } else {
    if ticket.acr is Some(value) {
      if !claims.contains("acr") {
        claims["acr"] = Json::string(value)
      }
    }
    if !ticket.amr.is_empty() {
      if !claims.contains("amr") {
        claims["amr"] = Json::array(ticket.amr.map(Json::string))
      }
    }
  }
  let access_token = match
    self.issue_access_token(
      ticket.grant().request,
      ticket.subject,
      ticket.auth_time,
      ticket.sid,
      dpop_jkt,
      cert~,
    ) {
    Ok(token) => token
    Err(error) => return Err(error)
  }
  let id_token = match self.signed_id_token(client_id, Json::object(claims)) {
    Ok(token) => token
    Err(error) => return Err(error)
  }
  if self.bound_grant("codes", ticket.code) is Some(id) {
    self.bind_grant("access", access_token, id)
  }
  (self.store.put)(store_key("used", ticket.code), Json::string(access_token))
  // Upstream `issueRefreshToken`: a refresh token is not unconditional. The
  // default policy issues one only for an `offline_access` grant without a
  // resource audience, to a client allowed the `refresh_token` grant.
  let wants_refresh = match self.provider.client(client_id) {
    Some(client) =>
      self.provider.issue_refresh_token({
        client_id,
        scopes: ticket.scopes.copy(),
        refresh_token_grant_allowed: client.grant_types.contains(
          "refresh_token",
        ),
        has_resource_audience: !ticket.grant().request.resources.is_empty(),
      })
    None => false
  }
  let refresh_token = if wants_refresh {
    // Offline access: a rotating refresh token that starts a new family.
    let family = match self.bound_grant("codes", ticket.code) {
      Some(id) => id
      None => (self.random)()
    }
    let refresh_token = (self.random)()
    let refresh_grant = {
      family,
      client_id,
      subject: ticket.subject,
      auth_time: ticket.auth_time,
      acr: ticket.acr,
      amr: ticket.amr.copy(),
      scopes: ticket.scopes.copy(),
      expires: now + self.ttl_of("RefreshToken"),
      issued_at: now,
      initial_issued_at: now,
      rotations: 0,
      sid: ticket.sid,
      jkt: dpop_jkt,
      cert,
      resources: granted_resources,
      act: None,
      details: ticket.authorization_details.copy(),
      claims: ticket.claims,
      nonce: ticket.nonce,
      used: false,
    }
    (self.store.put)(store_key("family", access_token), Json::string(family))
    (self.store.put)(
      store_key("refresh", refresh_token),
      refresh_entry(refresh_token, refresh_grant),
    )
    if self.bound_grant("codes", ticket.code) is Some(id) {
      self.bind_grant("refresh", refresh_token, id)
    }
    self.tell("refresh_token.saved", data={
      "client_id": Json::string(client_id),
      "subject": Json::string(ticket.subject),
      "grant_id": Json::string(family),
    })
    self.tell("grant.saved", data={
      "client_id": Json::string(client_id),
      "subject": Json::string(ticket.subject),
      "grant_id": Json::string(family),
    })
    Some(refresh_token)
  } else {
    None
  }
  let token_type = if dpop_jkt is Some(_) { "DPoP" } else { "Bearer" }
  let response : Map[String, Json] = {
    "access_token": access_token,
    "token_type": token_type,
    "id_token": id_token,
    "expires_in": Json::number(
      self.issued_token_lifetime(access_token).to_double(),
    ),
    "scope": self.issued_token_scope(access_token),
  }
  match refresh_token {
    Some(value) => response["refresh_token"] = Json::string(value)
    None => ()
  }
  // OID4VCI §6.1: the authorization-code variant hands out its `c_nonce` here, so
  // the wallet can go straight to the credential endpoint.
  self.add_credential_nonce(
    response,
    ticket.scopes,
    ticket.authorization_details,
  )
  // RFC 9396 §7: what was granted comes back with the token, so the wallet can tell
  // what it may ask for.
  if !ticket.authorization_details.is_empty() {
    response["authorization_details"] = Json::array(
      ticket.authorization_details,
    )
  }
  self.tell("token.issued", data={ "client_id": Json::string(client_id) })
  self.tell("grant.success", data={ "client_id": Json::string(client_id) })
  Ok(Json::object(response))
}

///|
/// One-shot exchange for hosts that do not persist between the two phases. It
/// consumes the code first, so every failure path still burns the code,
/// including a failed client authentication.
pub fn AuthorizationServer::exchange(
  self : AuthorizationServer,
  code : String,
  client_id : String,
  redirect_uri : String,
  verifier : String,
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
  match self.consume(code) {
    Some(ticket) =>
      self.redeem(
        ticket,
        client_id,
        redirect_uri,
        verifier,
        client_secret~,
        client_assertion~,
        client_assertion_type~,
        tls_client_subject~,
        tls_context~,
        attestation~,
        attestation_pop~,
        dpop_proof~,
        dpop_jkt~,
        mtls_cert~,
        resources~,
      )
    None =>
      Err(
        oauth_error(
          "invalid_grant", "Invalid, expired or already used authorization code",
        ),
      )
  }
}

///|
fn AuthorizationServer::revoke_family(
  self : AuthorizationServer,
  family : String,
) -> Unit {
  let mut revoked = false
  if (self.store.get)(store_key("grant", family)) is Some(_) {
    (self.store.delete)(store_key("grant", family))
    revoked = true
  }
  for key in (self.store.list)("grant_ref") {
    if (self.store.get)(key) == Some(Json::string(family)) {
      let artifact = key["grant_ref:".length():].to_owned()
      (self.store.delete)(artifact)
    }
  }
  for key in (self.store.list)("refresh") {
    match (self.store.get)(key) {
      Some(record) =>
        match refresh_restore(record) {
          Some(grant) =>
            if grant.family == family {
              (self.store.delete)(key)
              self.tell("refresh_token.destroyed", data={
                "client_id": Json::string(grant.client_id),
                "subject": Json::string(grant.subject),
                "grant_id": Json::string(family),
              })
              revoked = true
            }
          None => ()
        }
      None => ()
    }
  }
  for key in (self.store.list)("family") {
    match (self.store.get)(key) {
      Some(String(value)) =>
        if value == family {
          let token = key.split(":").collect()[1:].join(":")
          (self.store.delete)(key)
          (self.store.delete)(store_key("access", token))
          self.tell("access_token.destroyed", data={
            "grant_id": Json::string(family),
          })
          revoked = true
        }
      _ => ()
    }
  }
  if revoked {
    self.tell("grant.revoked", data={ "grant_id": Json::string(family) })
    self.tell("grant.destroyed", data={ "grant_id": Json::string(family) })
  }
}

///|
/// Exchange a refresh token for a new access token and a rotated refresh token.
/// Reusing an already rotated token revokes the whole family (replay policy).
/// A requested scope must be a subset of the original grant, so refreshing can
/// narrow but never widen access, and the client binding is enforced.
pub fn AuthorizationServer::refresh(
  self : AuthorizationServer,
  refresh_token : String,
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
  scope~ : String? = None,
) -> Result[Json, OAuthError] {
  let mtls_cert = mtls_binding(tls_context, mtls_cert)
  guard self.bound_grant_alive("refresh", refresh_token) else {
    return Err(
      oauth_error(
        "invalid_grant", "Authorization grant has expired or was revoked",
      ),
    )
  }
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
  let stored = match (self.store.get)(store_key("refresh", refresh_token)) {
    Some(record) => refresh_restore(record)
    None => None
  }
  let grant = match stored {
    Some(value) => value
    None =>
      return Err(
        oauth_error("invalid_grant", "Unknown or expired refresh token"),
      )
  }
  if grant.used {
    self.revoke_family(grant.family)
    return Err(
      oauth_error(
        "invalid_grant", "Refresh token reuse revoked the token family",
      ),
    )
  }
  let now = (self.clock)()
  guard grant.expires > now && grant.client_id == client_id else {
    return Err(oauth_error("invalid_grant", "Unknown or expired refresh token"))
  }
  // A refresh token earned in a browser session dies with it when the deployment
  // binds tokens to sessions; the token is not spent by this answer.
  guard self.session_alive(grant.sid) else {
    return Err(
      oauth_error(
        "invalid_grant", "The browser session that earned this token has ended",
      ),
    )
  }
  let scopes = match scope {
    None => grant.scopes.copy()
    Some(requested) => {
      let wanted = requested.split(" ").map(part => part.to_owned()).collect()
      guard wanted.all(item => grant.scopes.contains(item)) else {
        return Err(
          oauth_error("invalid_scope", "Refresh cannot widen the granted scope"),
        )
      }
      wanted
    }
  }
  let selected_resources = match
    self.provider.select_token_resources(
      client_id,
      grant.resources,
      resources,
      scopes,
    ) {
    Ok(selected) => selected
    Err(error) => return Err(error)
  }
  let jkt = match grant.jkt {
    Some(expected) =>
      if dpop_jkt == Some(expected) {
        Some(expected)
      } else {
        return Err(
          oauth_error(
            "invalid_grant", "DPoP proof required for this refresh token",
          ),
        )
      }
    None => dpop_jkt
  }
  // A certificate-bound refresh token needs the same certificate that earned
  // it; a token that was not bound may acquire a binding now.
  let cert = match grant.cert {
    Some(expected) =>
      if self.bound_cert(mtls_cert) == Some(expected) {
        Some(expected)
      } else {
        return Err(
          oauth_error(
            "invalid_grant", "Client certificate required for this refresh token",
          ),
        )
      }
    None => self.bound_cert(mtls_cert)
  }
  // FAPI: the rotated token must stay sender-constrained.
  match self.require_sender_constraint(client_id, jkt, cert) {
    Ok(_) => ()
    Err(error) => return Err(error)
  }
  // OIDC Core 12.2: a refreshed response carries an ID Token while the grant still has
  // `openid` — upstream's `issueIdToken` returns nothing otherwise. The token repeats the
  // identity of the original, including the `nonce` it carried and the claims the client
  // named, so rotating a token does not change what it says.
  let id_token = if scopes.contains("openid") {
    let id_claims : Map[String, Json] = {
      "iss": Json::string(self.provider.issuer),
      "sub": Json::string(self.subject_for(client_id, grant.subject)),
      "aud": Json::string(client_id),
      "iat": Json::number(now.to_double()),
      "exp": Json::number((now + self.ttl_of("IdToken")).to_double()),
      // Upstream keeps authTime on the refresh token and repeats it, so a rotated
      // ID Token says what the first one did.
      "auth_time": Json::number(grant.auth_time.to_double()),
    }
    let include_sid = match self.provider.client(client_id) {
      Some(client) => client.include_sid()
      None => false
    }
    if include_sid {
      match grant.sid {
        Some(sid) => id_claims["sid"] = Json::string(sid)
        None => ()
      }
    }
    if grant.nonce is Some(nonce) {
      id_claims["nonce"] = Json::string(nonce)
    }
    // Configuration.conformIdTokenClaims: scope-requested claims come back from
    // UserInfo unless the deployment asks for them in the ID Token or the token
    // targets a resource server.
    let include_scope_claims = !self.provider.conform_id_token_claims() ||
      !self.provider.features().userinfo() ||
      !grant.resources.is_empty()
    let available = match
      self.available_claims(
        grant.subject,
        scopes,
        client_id=Some(client_id),
        requested=grant.claims,
        grant_id=self.bound_grant("refresh", refresh_token),
      ) {
      Some(available) => available
      None => Map([])
    }
    let session_available : Map[String, Json] = Map([])
    for name, value in available {
      session_available[name] = value
    }
    if grant.acr is Some(value) {
      session_available["acr"] = Json::string(value)
    }
    if !grant.amr.is_empty() {
      session_available["amr"] = Json::array(grant.amr.map(Json::string))
    }
    if include_scope_claims {
      for name, value in available {
        if !id_claims.contains(name) {
          id_claims[name] = value
        }
      }
    }
    // OIDC Core 5.5: the claims the client named for the ID Token are applied again, against
    // the scope this refresh actually asked for. An essential claim the narrowed scope cannot
    // supply is refused here — before the presented token is spent — so the client can retry
    // without narrowing instead of losing its refresh token to a failed answer.
    if grant.claims is Some(raw) {
      let requested = match parse_claims_parameter(raw) {
        Ok(parsed) => parsed
        Err(error) => return Err(error)
      }
      let has_acr = requested.id_token.any(claim => claim.name == "acr")
      let has_amr = requested.id_token.any(claim => claim.name == "amr")
      if !requested.id_token.is_empty() {
        match
          merge_id_token_claims(
            id_claims,
            session_available,
            requested.id_token,
          ) {
          Ok(_) => ()
          Err(error) => return Err(error)
        }
      }
      if !has_acr {
        match grant.acr {
          Some(value) =>
            if !id_claims.contains("acr") {
              id_claims["acr"] = Json::string(value)
            }
          None => ()
        }
      }
      if !has_amr && !grant.amr.is_empty() {
        if !id_claims.contains("amr") {
          id_claims["amr"] = Json::array(grant.amr.map(Json::string))
        }
      }
    } else {
      if grant.acr is Some(value) {
        if !id_claims.contains("acr") {
          id_claims["acr"] = Json::string(value)
        }
      }
      if !grant.amr.is_empty() {
        if !id_claims.contains("amr") {
          id_claims["amr"] = Json::array(grant.amr.map(Json::string))
        }
      }
    }
    match self.signed_id_token(client_id, Json::object(id_claims)) {
      Ok(token) => Some(token)
      Err(error) => return Err(error)
    }
  } else {
    None
  }
  // Upstream `rotateRefreshToken`: whether this use rotates the token at all.
  // When the policy declines, the presented token stays valid and is returned again.
  let public_client = match self.provider.client(client_id) {
    Some(client) => client.auth_method == client_auth_none
    None => false
  }
  let facts : RefreshTokenFacts = {
    issued_at: grant.issued_at,
    initial_issued_at: grant.initial_issued_at,
    expires_at: grant.expires,
    rotations: grant.rotations,
    client_id,
    public_client,
    sender_constrained: grant.jkt is Some(_) || grant.cert is Some(_),
    now,
  }
  let returned_refresh = if self.provider.rotate_refresh_token(facts) {
    // Rotation: the presented token is spent before the replacement exists.
    grant.used = true
    (self.store.put)(
      store_key("refresh", refresh_token),
      refresh_entry(refresh_token, grant),
    )
    self.tell("refresh_token.consumed", data={
      "client_id": Json::string(client_id),
      "subject": Json::string(grant.subject),
      "grant_id": Json::string(grant.family),
    })
    let next_token = (self.random)()
    // Upstream `ttl.RefreshToken` default: a rotated public browser token keeps
    // the expiry the chain started with, and every chain stops extending after
    // one year; other rotated tokens get a fresh lifetime.
    let preserve_expiry = public_client ||
      now - grant.initial_issued_at >= refresh_chain_max_lifetime
    let expires = if preserve_expiry {
      grant.expires
    } else {
      now + self.ttl_of("RefreshToken")
    }
    let rotated_grant = {
      family: grant.family,
      client_id,
      subject: grant.subject,
      auth_time: grant.auth_time,
      acr: grant.acr,
      amr: grant.amr.copy(),
      scopes: scopes.copy(),
      expires,
      issued_at: now,
      initial_issued_at: grant.initial_issued_at,
      rotations: grant.rotations + 1,
      sid: grant.sid,
      jkt,
      cert,
      resources: grant.resources.copy(),
      act: grant.act,
      details: grant.details.copy(),
      claims: grant.claims,
      nonce: grant.nonce,
      used: false,
    }
    (self.store.put)(
      store_key("refresh", next_token),
      refresh_entry(next_token, rotated_grant),
    )
    if self.bound_grant("refresh", refresh_token) is Some(id) {
      self.bind_grant("refresh", next_token, id)
    }
    self.tell("refresh_token.saved", data={
      "client_id": Json::string(client_id),
      "subject": Json::string(rotated_grant.subject),
      "grant_id": Json::string(rotated_grant.family),
    })
    self.tell("grant.saved", data={
      "client_id": Json::string(client_id),
      "subject": Json::string(rotated_grant.subject),
      "grant_id": Json::string(rotated_grant.family),
    })
    next_token
  } else {
    refresh_token
  }
  let request : ValidatedAuthorization = {
    client_id,
    redirect_uri: "",
    response_type: "code",
    response_mode: response_mode_query,
    scopes: scopes.copy(),
    code_challenge: "",
    state: None,
    nonce: None,
    prompt: [],
    max_age: None,
    resources: selected_resources,
    // The refreshed access token carries the same granted details, so the credential
    // endpoint can still accept what the authorization allowed.
    authorization_details: grant.details.copy(),
    claims: None,
    extra: Map([]),
  }
  let access_token = match
    self.issue_access_token(
      request,
      grant.subject,
      grant.auth_time,
      grant.sid,
      jkt,
      cert~,
      act=grant.act,
    ) {
    Ok(token) => token
    Err(error) => return Err(error)
  }
  (self.store.put)(
    store_key("family", access_token),
    Json::string(grant.family),
  )
  if self.bound_grant("refresh", refresh_token) is Some(id) {
    self.bind_grant("access", access_token, id)
  }
  let token_type = if jkt is Some(_) { "DPoP" } else { "Bearer" }
  let response : Map[String, Json] = {
    "access_token": access_token,
    "token_type": token_type,
    "expires_in": Json::number(
      self.issued_token_lifetime(access_token).to_double(),
    ),
    "refresh_token": returned_refresh,
    "scope": self.issued_token_scope(access_token),
  }
  match id_token {
    Some(token) => response["id_token"] = Json::string(token)
    None => ()
  }
  // A refreshed token that still grants a credential scope carries a fresh nonce, and
  // the details granted with the authorization come along with it.
  self.add_credential_nonce(response, scopes, grant.details)
  if !grant.details.is_empty() {
    response["authorization_details"] = Json::array(grant.details)
  }
  self.tell("refresh.issued", data={ "client_id": Json::string(client_id) })
  self.tell("grant.success", data={ "client_id": Json::string(client_id) })
  Ok(Json::object(response))
}

///|
/// Revoke an access or refresh token presented by its owning client. Unknown
/// tokens, and tokens that belong to another client, are ignored: RFC 7009 does
/// not let one client revoke another's grant, and the endpoint always succeeds.
pub fn AuthorizationServer::revoke(
  self : AuthorizationServer,
  token : String,
  client_id : String,
) -> Unit {
  match (self.store.get)(store_key("access", token)) {
    Some(record) =>
      match grant_restore(record) {
        Some(grant) => {
          if grant.request.client_id == client_id {
            (self.store.delete)(store_key("access", token))
            (self.store.delete)(store_key("family", token))
            self.tell("access_token.destroyed", data={
              "client_id": Json::string(client_id),
              "subject": Json::string(grant.subject),
            })
          }
          return
        }
        None => ()
      }
    None => ()
  }
  match (self.store.get)(store_key("refresh", token)) {
    Some(record) =>
      match refresh_restore(record) {
        Some(grant) =>
          if grant.client_id == client_id {
            self.revoke_family(grant.family)
          }
        None => ()
      }
    None => ()
  }
}
