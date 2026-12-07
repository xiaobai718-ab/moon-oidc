///|
/// Stateful authorization-code profile. Host injects clock, OS entropy, signer
/// and the account adapter used for authentication records and UserInfo.
pub struct AuthorizationServer {
  provider : Provider
  accounts : AccountStore
  clock : () -> Int64
  random : () -> String
  sign : (Json) -> String
  pending : Map[String, Interaction]
  codes : Map[String, CodeGrant]
  access : Map[String, CodeGrant]
  used : Map[String, String]
}

///|
struct Interaction {
  request : ValidatedAuthorization
  browser : String
  expires : Int64
  mut attempts : Int32
}

///|
struct CodeGrant {
  request : ValidatedAuthorization
  subject : String
  auth_time : Int64
  expires : Int64
}

///|
pub fn AuthorizationServer::new(
  provider : Provider,
  accounts~ : AccountStore,
  clock~ : () -> Int64,
  random~ : () -> String,
  sign~ : (Json) -> String,
) -> AuthorizationServer {
  {
    provider,
    accounts,
    clock,
    random,
    sign,
    pending: Map([]),
    codes: Map([]),
    access: Map([]),
    used: Map([]),
  }
}

///|
/// Bound pending state expires after five minutes. No user authentication yet.
pub fn AuthorizationServer::begin(
  self : AuthorizationServer,
  request : AuthorizationRequest,
  browser : String,
) -> Result[String, OAuthError] {
  match self.provider.validate_authorization(request) {
    Err(e) => Err(e)
    Ok(request) => {
      self.cleanup()
      guard self.pending.length() < 1024 else {
        return Err(
          oauth_error("temporarily_unavailable", "Too many login interactions"),
        )
      }
      let id = (self.random)()
      self.pending[id] = {
        request,
        browser,
        expires: (self.clock)() + 300,
        attempts: 0,
      }
      Ok(id)
    }
  }
}

///|
/// Host authentication result is accepted only for the browser-bound interaction.
/// Five unsuccessful login attempts consume it; consent refusal also consumes it.
pub fn AuthorizationServer::login(
  self : AuthorizationServer,
  id : String,
  browser : String,
  subject : String?,
  consent~ : Bool,
) -> Result[(String, String?), OAuthError] {
  let interaction = match self.pending.get(id) {
    Some(i) if i.expires > (self.clock)() && i.browser == browser => i
    _ =>
      return Err(
        oauth_error("invalid_request", "Invalid or expired login interaction"),
      )
  }
  interaction.attempts += 1
  if interaction.attempts >= 5 {
    self.pending.remove(id)
  }
  guard subject is Some(subject) else {
    return Err(oauth_error("access_denied", "Invalid username or password"))
  }
  self.pending.remove(id)
  let request = interaction.request
  guard consent else {
    return Ok(
      (
        request.redirect_uri,
        Some("error=access_denied" + state_query(request.state)),
      ),
    )
  }
  let code = (self.random)()
  self.codes[code] = {
    request,
    subject,
    auth_time: (self.clock)(),
    expires: (self.clock)() + 60,
  }
  Ok((request.redirect_uri, Some("code=" + code + state_query(request.state))))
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
  expires : Int64
}

///|
/// Snapshot of the durable protocol state: unconsumed codes, live access grants
/// and used-code tombstones. Pending login interactions are intentionally not
/// persisted; they are short-lived browser state that must be restarted.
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
  Some({
    request: {
      client_id,
      redirect_uri,
      scopes,
      code_challenge,
      state: None,
      nonce,
    },
    subject,
    auth_time: auth_time.to_int64(),
    expires: expires.to_int64(),
  })
}

///|
pub fn AuthorizationServer::snapshot(self : AuthorizationServer) -> Json {
  let codes : Array[Json] = []
  for code, grant in self.codes {
    let entry = grant_snapshot(grant)
    guard entry is Object(fields) else { continue }
    fields["code"] = Json::string(code)
    codes.push(Json::object(fields))
  }
  let access : Array[Json] = []
  for token, grant in self.access {
    let entry = grant_snapshot(grant)
    guard entry is Object(fields) else { continue }
    fields["token"] = Json::string(token)
    access.push(Json::object(fields))
  }
  let used : Array[Json] = []
  for code, token in self.used {
    used.push({ "code": Json::string(code), "token": Json::string(token) })
  }
  {
    "version": Json::number(1),
    "codes": Json::array(codes),
    "access": Json::array(access),
    "used": Json::array(used),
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
  guard json
    is {
      "version": Number(version, ..),
      "codes": Array(code_items),
      "access": Array(access_items),
      "used": Array(used_items),
      ..
    } &&
    version.to_int() == 1 else {
    return Err("unsupported state document version or shape")
  }
  for item in code_items {
    guard item is { "code": String(code), .. } &&
      grant_restore(item) is Some(grant) else {
      return Err("malformed code entry")
    }
    self.codes[code] = grant
  }
  for item in access_items {
    guard item is { "token": String(token), .. } &&
      grant_restore(item) is Some(grant) else {
      return Err("malformed access entry")
    }
    self.access[token] = grant
  }
  for item in used_items {
    guard item is { "code": String(code), "token": String(token), .. } else {
      return Err("malformed used-code entry")
    }
    self.used[code] = token
  }
  Ok(())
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
    expires: self.expires,
  }
}

///|
fn CodeTicket::grant(self : CodeTicket) -> CodeGrant {
  {
    request: {
      client_id: self.client_id,
      redirect_uri: self.redirect_uri,
      scopes: self.scopes.copy(),
      code_challenge: self.code_challenge,
      state: None,
      nonce: self.nonce,
    },
    subject: self.subject,
    auth_time: self.auth_time,
    expires: self.expires,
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
  if self.used.get(code) is Some(token) {
    self.access.remove(token)
    return None
  }
  match self.codes.get(code) {
    Some(grant) => {
      self.codes.remove(code)
      Some(grant.ticket(code))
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
) -> Result[Json, OAuthError] {
  match self.provider.authenticate_client(client_id, client_secret) {
    Ok(_) => ()
    Err(error) => return Err(error)
  }
  guard ticket.expires > (self.clock)() &&
    ticket.client_id == client_id &&
    ticket.redirect_uri == redirect_uri &&
    valid_verifier(verifier) &&
    pkce_challenge(verifier) == ticket.code_challenge else {
    return Err(
      oauth_error(
        "invalid_grant", "Invalid, expired or already used authorization code",
      ),
    )
  }
  self.cleanup()
  guard self.access.length() < 4096 else {
    return Err(oauth_error("temporarily_unavailable", "Too many active grants"))
  }
  let now = (self.clock)()
  let claims : Map[String, Json] = {
    "iss": Json::string(self.provider.issuer),
    "sub": Json::string(ticket.subject),
    "aud": Json::string(client_id),
    "iat": Json::number(now.to_double()),
    "exp": Json::number((now + 600).to_double()),
    "auth_time": Json::number(ticket.auth_time.to_double()),
  }
  if ticket.nonce is Some(nonce) {
    claims["nonce"] = Json::string(nonce)
  }
  let id_token = (self.sign)(Json::object(claims))
  let access_token = (self.random)()
  let grant = ticket.grant()
  self.access[access_token] = { ..grant, expires: now + 600, }
  self.used[ticket.code] = access_token
  Ok({
    "access_token": access_token,
    "token_type": "Bearer",
    "id_token": id_token,
    "expires_in": 600,
    "scope": ticket.scopes.join(" "),
  })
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
) -> Result[Json, OAuthError] {
  match self.consume(code) {
    Some(ticket) =>
      self.redeem(ticket, client_id, redirect_uri, verifier, client_secret~)
    None =>
      Err(
        oauth_error(
          "invalid_grant", "Invalid, expired or already used authorization code",
        ),
      )
  }
}

///|
/// UserInfo answers come from the injected account adapter, filtered by the
/// scopes this access token was actually granted. An unknown subject is an
/// invalid token, never placeholder profile data.
pub fn AuthorizationServer::userinfo(
  self : AuthorizationServer,
  token : String,
) -> Result[Json, OAuthError] {
  guard self.access.get(token) is Some(grant) && grant.expires > (self.clock)() else {
    return Err(oauth_error("invalid_token", "Invalid or expired access token"))
  }
  match self.accounts.claims(grant.subject, grant.request.scopes) {
    Some(claims) => Ok(Json::object(claims))
    None =>
      Err(
        oauth_error(
          "invalid_token", "The account for this token is unavailable",
        ),
      )
  }
}

///|
fn AuthorizationServer::cleanup(self : AuthorizationServer) -> Unit {
  let now = (self.clock)()
  for (id, item) in self.pending.to_array() {
    if item.expires <= now {
      self.pending.remove(id)
    }
  }
  for (code, item) in self.codes.to_array() {
    if item.expires <= now {
      self.codes.remove(code)
    }
  }
  for (token, item) in self.access.to_array() {
    if item.expires <= now {
      self.access.remove(token)
    }
  }
  for (code, token) in self.used.to_array() {
    if !self.access.contains(token) {
      self.used.remove(code)
    }
  }
}

///|
pub fn pkce_challenge(verifier : String) -> String {
  @base64.encode(
    @sha2.hash(@utf8.encode(verifier), kind=Sha256),
    padding=false,
    url_safe=true,
  )
}

///|
fn valid_verifier(s : String) -> Bool {
  s.length() >= 43 &&
  s.length() <= 128 &&
  s
  .iter()
  .all(c => {
    (c >= 'a' && c <= 'z') ||
    (c >= 'A' && c <= 'Z') ||
    (c >= '0' && c <= '9') ||
    c == '-' ||
    c == '.' ||
    c == '_' ||
    c == '~'
  })
}

///|
fn state_query(state : String?) -> String {
  match state {
    Some(s) => "&state=" + form_encode(s)
    None => ""
  }
}

///|
/// Encode UTF-8 bytes, not Unicode code points.
pub fn form_encode(s : String) -> String {
  let out = StringBuilder()
  let hex = "0123456789ABCDEF"
  for b in @utf8.encode(s) {
    let n = b.to_int()
    if (n >= 65 && n <= 90) ||
      (n >= 97 && n <= 122) ||
      (n >= 48 && n <= 57) ||
      [45, 46, 95, 126].contains(n) {
      out.write_char(n.unsafe_to_char())
    } else {
      out.write_char('%')
      out.write_char(hex[n >> 4].to_int().unsafe_to_char())
      out.write_char(hex[n & 15].to_int().unsafe_to_char())
    }
  }
  out.to_string()
}
