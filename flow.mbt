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
/// No suspension points: consumption is atomic on MoonBit's cooperative runtime.
/// A reused code revokes the associated access token. A failed exchange burns
/// code, including a failed client authentication, so guessing cannot keep a code
/// alive.
pub fn AuthorizationServer::exchange(
  self : AuthorizationServer,
  code : String,
  client_id : String,
  redirect_uri : String,
  verifier : String,
  client_secret~ : String? = None,
) -> Result[Json, OAuthError] {
  if self.used.get(code) is Some(token) {
    self.access.remove(token)
  }
  let grant = self.codes.get(code)
  self.codes.remove(code)
  match self.provider.authenticate_client(client_id, client_secret) {
    Ok(_) => ()
    Err(error) => return Err(error)
  }
  guard grant is Some(grant) &&
    grant.expires > (self.clock)() &&
    grant.request.client_id == client_id &&
    grant.request.redirect_uri == redirect_uri &&
    valid_verifier(verifier) &&
    pkce_challenge(verifier) == grant.request.code_challenge else {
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
    "sub": Json::string(grant.subject),
    "aud": Json::string(client_id),
    "iat": Json::number(now.to_double()),
    "exp": Json::number((now + 600).to_double()),
    "auth_time": Json::number(grant.auth_time.to_double()),
  }
  if grant.request.nonce is Some(nonce) {
    claims["nonce"] = Json::string(nonce)
  }
  let id_token = (self.sign)(Json::object(claims))
  let access_token = (self.random)()
  self.access[access_token] = { ..grant, expires: now + 600, }
  self.used[code] = access_token
  Ok({
    "access_token": access_token,
    "token_type": "Bearer",
    "expires_in": 600,
    "id_token": id_token,
    "scope": grant.request.scopes.join(" "),
  })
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
