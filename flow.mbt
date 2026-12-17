///|
/// Stateful authorization-code profile. Host injects clock, OS entropy, signer
/// and the account adapter used for authentication records and UserInfo.
pub struct AuthorizationServer {
  provider : Provider
  accounts : AccountStore
  clock : () -> Int64
  random : () -> String
  sign : JwtSigner
  priv mut sign_response : JwtSigner
  /// Signs an introspection JWT with its own JOSE type
  /// (`token-introspection+jwt`), which a signer that only sees the claims cannot do.
  priv mut sign_introspection : JwtSigner
  /// Opens an encrypted request object (a JWE compact value) into the signed JWT
  /// it wraps. Absent when the deployment publishes no encryption key.
  priv request_decrypt : ((String) -> Result[String, String])?
  /// Reports protocol events an operator counts (a token issued, a credential
  /// issued, ...). Absent when nobody is watching.
  priv observe : ((String) -> Unit)?
  /// Signs the COSE Sig_structure of an `mso_mdoc` credential with the issuer's
  /// credential key (RS256). Absent when this deployment issues no mdoc credentials.
  priv mdoc_sign : ((Bytes) -> Bytes)?
  /// The interaction policy: which user interaction a request needs, and why.
  priv mut interaction_checks : Array[InteractionCheck]
  pending : Map[String, Interaction]
  store : Store
}

///|
struct Interaction {
  request : ValidatedAuthorization
  browser : String
  expires : Int64
  mut attempts : Int32
  session : String?
  /// The policy reasons that put this interaction in front of the user.
  reasons : Array[String]
}

///|
priv struct CodeGrant {
  request : ValidatedAuthorization
  subject : String
  auth_time : Int64
  expires : Int64
  sid : String?
  jkt : String?
  cert : String?
  /// RFC 8693 §4.1: who is acting for the subject, when this grant came from a
  /// token exchange rather than from the user signing in.
  act : Json?
}

///|
/// Refresh token lifetime. Rotated tokens inherit a fresh lifetime from their
/// rotation, so an actively used grant does not expire mid-session.
/// Refresh token lifetime (upstream default: 14 days). The engine applies
/// `Provider::ttl().refresh_token`; this constant is the default it starts from.
pub let refresh_lifetime : Int64 = 14L * 24L * 60L * 60L

///|
/// One refresh token in a rotation family. Reuse of an already rotated token
/// revokes the whole family, which is this server's replay policy.
priv struct RefreshGrant {
  family : String
  client_id : String
  subject : String
  auth_time : Int64
  scopes : Array[String]
  expires : Int64
  /// `iat` of this refresh token.
  issued_at : Int64
  /// `iiat` of the whole rotation chain (`RefreshToken#iiat`).
  initial_issued_at : Int64
  /// How many rotations produced this token (`RefreshToken#rotations`).
  rotations : Int32
  sid : String?
  jkt : String?
  cert : String?
  resources : Array[String]
  act : Json?
  /// RFC 9396 details granted with the authorization, carried across rotations so a
  /// refreshed token still says what it may be used for.
  details : Array[Json]
  /// The `claims` parameter the client sent with the authorization and the `nonce` the
  /// authentication response carried. A refreshed ID Token repeats both (upstream keeps
  /// them on the refresh token), so rotating a token does not change what it says.
  claims : String?
  nonce : String?
  mut used : Bool
}

///|

///|
/// The artifact lifetimes this deployment applies (upstream `configuration.ttl`).
fn AuthorizationServer::ttl(self : AuthorizationServer) -> Ttl {
  self.provider.ttl()
}

///|
/// The `sub` this client sees for an account: the pairwise identifier for a
/// pairwise client (OIDC Core 8), the account identifier otherwise.
fn AuthorizationServer::subject_for(
  self : AuthorizationServer,
  client_id : String,
  subject : String,
) -> String {
  match self.provider.client(client_id) {
    Some(client) => self.provider.subject_identifier(client, subject)
    None => subject
  }
}

///|
/// Report one observable event. The engine emits at the points where it makes a
/// decision an operator counts; failures are counted by the host, which is where the
/// HTTP outcome is known.
fn AuthorizationServer::tell(
  self : AuthorizationServer,
  event : String,
  data~ : Map[String, Json] = Map([]),
) -> Unit {
  // `Provider::on` listeners receive the payload as a JSON object; the
  // `observe` port keeps its historical one-string signature.
  let payload : Map[String, Json] = { "event": Json::string(event) }
  for (key, value) in data {
    payload[key] = value
  }
  self.provider.emit(event, Json::object(payload))
  match self.observe {
    Some(observe) => observe(event)
    None => ()
  }
}

///|
/// Produces a signed JWT from a claims set.
pub type JwtSigner = (Json) -> String

///|
pub fn AuthorizationServer::new(
  provider : Provider,
  accounts~ : AccountStore,
  clock~ : () -> Int64,
  random~ : () -> String,
  sign~ : JwtSigner,
  store~ : Store = memory_store(),
  request_decrypt~ : ((String) -> Result[String, String])? = None,
  observe~ : ((String) -> Unit)? = None,
  mdoc_sign~ : ((Bytes) -> Bytes)? = None,
  interaction_checks~ : Array[InteractionCheck] = default_interaction_checks(),
) -> AuthorizationServer {
  {
    provider,
    accounts,
    clock,
    random,
    sign,
    sign_response: sign,
    sign_introspection: sign,
    request_decrypt,
    observe,
    mdoc_sign,
    interaction_checks,
    pending: Map([]),
    store,
  }
}

///|
/// JARM responses announce their own JOSE type (`oauth-authz-resp+jwt`), which a
/// signer that only sees the claims cannot do. A host that cares supplies a
/// dedicated signer here; everything else keeps using `sign`.
pub fn AuthorizationServer::set_response_signer(
  self : AuthorizationServer,
  sign : JwtSigner,
) -> Unit {
  self.sign_response = sign
}

///|
/// Introspection responses announce their own JOSE type (`token-introspection+jwt`).
/// A deployment that needs that header supplies a dedicated signer here; the
/// default keeps using `sign`.
pub fn AuthorizationServer::set_introspection_signer(
  self : AuthorizationServer,
  sign : JwtSigner,
) -> Unit {
  self.sign_introspection = sign
}

///|
/// A browser login session: the user signed in once and can approve further
/// authorization requests without retyping a password.
pub(all) struct Session {
  sid : String
  subject : String
  auth_time : Int64
  expires : Int64
}

///|
/// A completed authorization response, before the host renders it. Parameters
/// are already in their final order and the host only chooses query, fragment or
/// form_post encoding.
pub(all) struct AuthorizationResponse {
  redirect_uri : String
  parameters : Array[(String, String)]
  mode : String
  /// HTTP status for rendered response modes (`web_message`): 400 for a client
  /// error, 500 for `server_error`, 200 otherwise.
  status : Int32
}

///|
/// Look up one authorization response parameter.
pub fn AuthorizationResponse::parameter(
  self : AuthorizationResponse,
  name : String,
) -> String? {
  for (key, value) in self.parameters {
    if key == name {
      return Some(value)
    }
  }
  None
}

///|
/// Outcome of starting an authorization request. A valid session with a stored
/// consent completes immediately; otherwise the host shows a login or a consent
/// page bound to that interaction.
pub(all) enum AuthorizationOutcome {
  NeedsLogin(String)
  NeedsConsent(String)
  CodeIssued(AuthorizationResponse)
  Denied(AuthorizationResponse)
}

///|
/// Why an authorization request never started. `Untrusted` must not be sent to
/// the redirect_uri at all; `Reported` already carries the response the client
/// should receive (RFC 6749 §4.1.2.1).
pub(all) enum AuthorizationFailure {
  Untrusted(OAuthError)
  Reported(AuthorizationResponse, OAuthError)
}

///|
/// Browser sessions live for eight hours. `consents` remembers, per user and
/// client, which scopes were approved so repeat requests skip the prompt.
/// Browser session lifetime (upstream default: 14 days). The engine applies
/// `Provider::ttl().session`; this constant is the default it starts from.
pub let session_lifetime : Int64 = 14L * 24L * 60L * 60L

///|
/// Bound pending state expires after five minutes. Without a session this always
/// asks for a password.
pub fn AuthorizationServer::begin(
  self : AuthorizationServer,
  request : AuthorizationRequest,
  browser : String,
  claims~ : String? = None,
) -> Result[String, OAuthError] {
  match self.begin_session(request, browser, None, claims~) {
    Ok(NeedsLogin(id)) => Ok(id)
    Ok(NeedsConsent(id)) => Ok(id)
    Ok(CodeIssued(_)) =>
      Err(oauth_error("invalid_request", "Session cannot start this request"))
    Ok(Denied(response)) =>
      Err(
        oauth_error(
          response.parameter("error").unwrap_or("invalid_request"),
          "This request needs a user interaction that begin() cannot show",
        ),
      )
    Err(error) => Err(error)
  }
}

///|
/// Start an authorization request with an optional browser session. A valid
/// session with a stored consent issues the code directly; otherwise the request
/// becomes an interaction that the host completes with a password or a consent
/// decision.
pub fn AuthorizationServer::authorize(
  self : AuthorizationServer,
  request : AuthorizationRequest,
  browser : String,
  session : String?,
  claims~ : String? = None,
) -> Result[AuthorizationOutcome, AuthorizationFailure] {
  let trusted = match self.provider.validate_client_and_redirect(request) {
    Ok(trusted) => trusted
    Err(error) => return Err(Untrusted(error))
  }
  let validated = match
    self.provider.validate_authorization_params(trusted, request) {
    Ok(validated) => validated
    Err(error) => return Err(self.reported(trusted, error))
  }
  // OIDC Core 5.5: the requested claims are checked here, so a malformed parameter is a
  // request error, and then travel with the grant that shapes the ID Token.
  let validated = match claims {
    Some(raw) =>
      match parse_claims_parameter(raw) {
        Ok(_) => { ..validated, claims: Some(raw), }
        Err(error) => return Err(self.reported(trusted, error))
      }
    None => validated
  }
  match self.decide(validated, browser, session) {
    Ok(outcome) => Ok(outcome)
    Err(error) => Err(self.reported(trusted, error))
  }
}

///|
/// A rejection of an otherwise trusted request. A JARM client still receives
/// its error inside a signed response, so the plain error is sealed first.
fn AuthorizationServer::reported(
  self : AuthorizationServer,
  trusted : AuthorizedClient,
  error : OAuthError,
) -> AuthorizationFailure {
  let plain = trusted.error_response(error.error)
  Reported(
    self.seal_response(
      plain.redirect_uri,
      trusted.client.client_id,
      plain.mode,
      plain.parameters,
    ),
    error,
  )
}

///|
/// Start an authorization request, reporting every rejection as an error value.
/// A host that can deliver an error response to the client uses `authorize`.
pub fn AuthorizationServer::begin_session(
  self : AuthorizationServer,
  request : AuthorizationRequest,
  browser : String,
  session : String?,
  claims~ : String? = None,
) -> Result[AuthorizationOutcome, OAuthError] {
  match self.authorize(request, browser, session, claims~) {
    Ok(outcome) => Ok(outcome)
    Err(Untrusted(error)) => Err(error)
    Err(Reported(_, error)) => Err(error)
  }
}

///|
/// Replace the interaction policy. The default set is `default_interaction_checks()`; a
/// deployment adds its own rules — an `acr` requirement, a second factor on one client —
/// by returning them from this call.
pub fn AuthorizationServer::set_interaction_checks(
  self : AuthorizationServer,
  checks : Array[InteractionCheck],
) -> Unit {
  self.interaction_checks = checks
}

///|
/// The policy reasons that put a pending interaction in front of the user, or nothing
/// when the interaction is unknown or already finished.
pub fn AuthorizationServer::interaction_reasons(
  self : AuthorizationServer,
  id : String,
) -> Array[String]? {
  match self.pending.get(id) {
    Some(interaction) => Some(interaction.reasons.copy())
    None => None
  }
}

///|
/// What a host needs to render one pending interaction (`/interaction/:uid`):
/// whether the next step is login or consent, which client is asking, and the
/// authorization request's scope/state. The browser binding still applies.
pub(all) struct InteractionDetails {
  id : String
  /// `login` when the user must authenticate, `consent` when a stored session
  /// only needs the consent decision.
  prompt : String
  client_id : String
  scopes : Array[String]
  state : String?
  redirect_uri : String
  reasons : Array[String]
}

///|
/// Inspect one pending interaction for the browser that started it. Unknown,
/// expired and wrong-browser interactions all fail the same way.
pub fn AuthorizationServer::interaction_details(
  self : AuthorizationServer,
  id : String,
  browser : String,
) -> Result[InteractionDetails, OAuthError] {
  let interaction = match self.pending.get(id) {
    Some(interaction) if interaction.expires > (self.clock)() &&
      interaction.browser == browser => interaction
    _ =>
      return Err(
        oauth_error("invalid_request", "Invalid or expired interaction"),
      )
  }
  let prompt = if interaction.session is Some(_) { "consent" } else { "login" }
  Ok({
    id,
    prompt,
    client_id: interaction.request.client_id,
    scopes: interaction.request.scopes.copy(),
    state: interaction.request.state,
    redirect_uri: interaction.request.redirect_uri,
    reasons: interaction.reasons.copy(),
  })
}

///|
/// Abort a pending interaction: the client receives `access_denied` through its
/// registered redirect_uri and the interaction is consumed.
pub fn AuthorizationServer::abort_interaction(
  self : AuthorizationServer,
  id : String,
  browser : String,
) -> Result[AuthorizationResponse, OAuthError] {
  let interaction = match self.pending.get(id) {
    Some(interaction) if interaction.expires > (self.clock)() &&
      interaction.browser == browser => interaction
    _ =>
      return Err(
        oauth_error("invalid_request", "Invalid or expired interaction"),
      )
  }
  self.pending.remove(id)
  self.tell("interaction.ended", data={
    "client_id": Json::string(interaction.request.client_id),
  })
  Ok(self.authorization_error(interaction.request, "access_denied"))
}

///|
/// The decision for an already validated request.
fn AuthorizationServer::decide(
  self : AuthorizationServer,
  request : ValidatedAuthorization,
  browser : String,
  session : String?,
) -> Result[AuthorizationOutcome, OAuthError] {
  self.cleanup()
  let now = (self.clock)()
  let signed_in = match session {
    Some(sid) => self.session(sid)
    None => None
  }
  // The policy decides: every check that applies contributes a reason, and the reasons
  // together say whether the user has to authenticate, to decide about consent, or
  // nothing at all (OIDC Core 3.1.2.1).
  let consented = match signed_in {
    Some(session) => self.consent_allows(session.subject, request)
    None => false
  }
  let context : InteractionContext = {
    client_id: request.client_id,
    scopes: request.scopes,
    prompts: request.prompt,
    max_age: request.max_age,
    session: signed_in,
    consented,
    now,
  }
  let decision = evaluate_interaction(self.interaction_checks, context)
  let reasons = decision.reasons
  let names = decision.names.copy()
  // `prompt=none` forbids any UI, so a request that would need one answers with
  // an error response instead of a form (OIDC Core 3.1.2.6).
  if request.prompt.contains("none") {
    guard signed_in is Some(session) && !reasons_need_login(reasons) else {
      return Ok(Denied(self.authorization_error(request, "login_required")))
    }
    guard !reasons_need_consent(reasons) else {
      return Ok(Denied(self.authorization_error(request, "consent_required")))
    }
    return match
      self.authorization_response(
        request,
        session.subject,
        session.auth_time,
        Some(session.sid),
      ) {
      Ok(response) => Ok(CodeIssued(response))
      Err(error) => Err(error)
    }
  }
  guard !reasons.is_empty() else {
    // Nothing to ask: the session and the stored consent cover the request.
    let session = match signed_in {
      Some(session) => session
      None =>
        return Err(oauth_error("invalid_request", "A session is required"))
    }
    return match
      self.authorization_response(
        request,
        session.subject,
        session.auth_time,
        Some(session.sid),
      ) {
      Ok(response) => Ok(CodeIssued(response))
      Err(error) => Err(error)
    }
  }
  guard self.pending.length() < 1024 else {
    return Err(
      oauth_error("temporarily_unavailable", "Too many login interactions"),
    )
  }
  let id = (self.random)()
  let keep = if reasons_need_login(reasons) {
    None
  } else {
    match signed_in {
      Some(session) => Some(session.sid)
      None => None
    }
  }
  self.pending[id] = {
    request,
    browser,
    expires: now + self.ttl().interaction,
    attempts: 0,
    session: keep,
    reasons: names,
  }
  self.tell("interaction.started", data={
    "client_id": Json::string(request.client_id),
  })
  if reasons_need_login(reasons) || keep is None {
    Ok(NeedsLogin(id))
  } else {
    Ok(NeedsConsent(id))
  }
}

///|
/// Issue an authorization code for an approved request.
fn AuthorizationServer::insert_code(
  self : AuthorizationServer,
  request : ValidatedAuthorization,
  subject : String,
  auth_time : Int64,
  sid : String?,
) -> String {
  let code = (self.random)()
  let expires = (self.clock)() + 60
  let grant = {
    request,
    subject,
    auth_time,
    expires,
    sid,
    jkt: None,
    cert: None,
    act: None,
  }
  // The store is the single source of truth for issued codes.
  (self.store.put)(store_key("codes", code), grant_entry(grant, "code", code))
  self.tell("authorization_code.saved", data={
    "client_id": Json::string(request.client_id),
    "subject": Json::string(subject),
  })
  code
}

///|
/// Issue a signed JWT access token and persist its grant. `jkt` binds the token
/// to a DPoP key and `cert` to a client certificate (RFC 8705 §3.1); the caller
/// is responsible for having verified both.
fn AuthorizationServer::issue_access_token(
  self : AuthorizationServer,
  request : ValidatedAuthorization,
  subject : String,
  auth_time : Int64,
  sid : String?,
  jkt : String?,
  cert~ : String? = None,
  act~ : Json? = None,
  subject_is_account~ : Bool = true,
) -> String {
  let now = (self.clock)()
  // RFC 8707: a token minted for resource servers names them, otherwise the
  // client itself is the only audience.
  let claims : Map[String, Json] = {
    "iss": Json::string(self.provider.issuer),
    "sub": Json::string(
      if subject_is_account {
        self.subject_for(request.client_id, subject)
      } else {
        subject
      },
    ),
    "aud": audience_claim(request.resources, request.client_id),
    "client_id": Json::string(request.client_id),
    "scope": Json::string(request.scopes.join(" ")),
    "iat": Json::number(now.to_double()),
    "exp": Json::number((now + self.ttl().access_token).to_double()),
    "jti": Json::string((self.random)()),
  }
  if sid is Some(sid) {
    claims["sid"] = Json::string(sid)
  }
  // Both sender constraints live in the same `cnf` member (RFC 9449, RFC 8705).
  let cnf : Map[String, Json] = Map([])
  if jkt is Some(jkt) {
    cnf["jkt"] = Json::string(jkt)
  }
  if cert is Some(cert) {
    cnf["x5t#S256"] = Json::string(cert)
  }
  if !cnf.is_empty() {
    claims["cnf"] = Json::object(cnf)
  }
  // RFC 8693 §4.1: a delegated token says who is acting for the subject.
  if act is Some(claim) {
    claims["act"] = claim
  }
  let token = (self.sign)(Json::object(claims))
  let grant = {
    request,
    subject,
    auth_time,
    expires: now + self.ttl().access_token,
    sid,
    jkt,
    cert,
    act,
  }
  (self.store.put)(
    store_key("access", token),
    grant_entry(grant, "token", token),
  )
  self.tell("access_token.issued", data={
    "client_id": Json::string(request.client_id),
    "subject": Json::string(subject),
  })
  token
}

///|
/// The certificate a token may be bound to: only when the deployment enables
/// certificate-bound tokens and the host trusted the forwarded certificate.
fn AuthorizationServer::bound_cert(
  self : AuthorizationServer,
  presented : String?,
) -> String? {
  match presented {
    Some(thumbprint) if self.provider.cert_bound_tokens() => Some(thumbprint)
    _ => None
  }
}

///|
/// Whether this validated request asked for one component of its response type.
fn ValidatedAuthorization::has_response_type(
  self : ValidatedAuthorization,
  value : String,
) -> Bool {
  self.response_type.split(" ").collect().any(part => part.to_owned() == value)
}

///|
/// Complete an authorization request: always a code, plus the access token and
/// ID Token a hybrid response type asks for. The caller renders `mode`.
fn AuthorizationServer::authorization_response(
  self : AuthorizationServer,
  request : ValidatedAuthorization,
  subject : String,
  auth_time : Int64,
  sid : String?,
) -> Result[AuthorizationResponse, OAuthError] {
  // Implicit (`id_token`) and `none` responses carry no code; issue one only when the
  // response type asks for it.
  let code = if request.has_response_type("code") {
    Some(self.insert_code(request, subject, auth_time, sid))
  } else {
    None
  }
  let parameters : Array[(String, String)] = []
  match code {
    Some(code) => parameters.push(("code", code))
    None => ()
  }
  if request.state is Some(state) {
    parameters.push(("state", state))
  }
  // OIDC Session Management 1.0: the RP stores this next to its own session cookie and the
  // iframe notices when this browser's session is no longer the one it remembers.
  if sid is Some(opbs) {
    parameters.push(
      (
        "session_state",
        session_state(
          request.client_id,
          origin_of(request.redirect_uri),
          opbs,
          (self.random)(),
        ),
      ),
    )
  }
  let mut access_token : String? = None
  if request.has_response_type("token") {
    let token = self.issue_access_token(request, subject, auth_time, sid, None)
    access_token = Some(token)
    parameters.push(("access_token", token))
    parameters.push(("token_type", "Bearer"))
    parameters.push(("expires_in", self.ttl().access_token.to_string()))
  }
  if request.has_response_type("id_token") {
    let id_token = match
      self.id_token_for(request, subject, auth_time, code, access_token, sid) {
      Ok(id_token) => id_token
      Err(error) => return Err(error)
    }
    parameters.push(("id_token", id_token))
  }
  Ok(
    self.seal_response(
      request.redirect_uri,
      request.client_id,
      request.response_mode,
      parameters,
    ),
  )
}

///|
/// Deliver a response the way the request asked. A JARM mode seals every
/// parameter into a signed JWT carried by a single `response` parameter, which
/// the plain mode then transports.
fn AuthorizationServer::seal_response(
  self : AuthorizationServer,
  redirect_uri : String,
  client_id : String,
  mode : String,
  parameters : Array[(String, String)],
) -> AuthorizationResponse {
  let mut error_code : String? = None
  for item in parameters {
    if item.0 == "error" {
      error_code = Some(item.1)
    }
  }
  let status = match error_code {
    Some("server_error") => 500
    Some(_) => 400
    None => 200
  }
  guard jwt_response_mode(mode) else {
    // Upstream adds `iss` to plain authorization responses that carry no ID Token,
    // including error responses; JARM responses carry it in the signed JWT.
    let has_id_token = parameters.any(item => item.0 == "id_token")
    let has_iss = parameters.any(item => item.0 == "iss")
    if !has_id_token && !has_iss {
      parameters.push(("iss", self.provider.issuer))
    }
    return { redirect_uri, parameters, mode, status, }
  }
  let now = (self.clock)()
  let claims : Map[String, Json] = {
    "iss": Json::string(self.provider.issuer),
    "aud": Json::string(client_id),
    "iat": Json::number(now.to_double()),
    "exp": Json::number((now + 120).to_double()),
  }
  for (name, value) in parameters {
    claims[name] = Json::string(value)
  }
  {
    redirect_uri,
    parameters: [("response", (self.sign_response)(Json::object(claims)))],
    mode: delivery_mode(mode),
    status,
  }
}

///|
/// A denied consent is still an authorization response; the host must deliver it
/// with the request's response mode rather than as a local error page.
fn AuthorizationServer::authorization_error(
  self : AuthorizationServer,
  request : ValidatedAuthorization,
  error : String,
) -> AuthorizationResponse {
  let parameters : Array[(String, String)] = [("error", error)]
  if request.state is Some(state) {
    parameters.push(("state", state))
  }
  self.seal_response(
    request.redirect_uri,
    request.client_id,
    request.response_mode,
    parameters,
  )
}

///|
/// Sign an ID Token for the authorization endpoint. `c_hash` and `at_hash` bind
/// the front-channel code and access token to this ID Token (OIDC Core §3.3.2.11).
fn AuthorizationServer::id_token_for(
  self : AuthorizationServer,
  request : ValidatedAuthorization,
  subject : String,
  auth_time : Int64,
  code : String?,
  access_token : String?,
  sid : String?,
) -> Result[String, OAuthError] {
  let now = (self.clock)()
  let claims : Map[String, Json] = {
    "iss": Json::string(self.provider.issuer),
    "sub": Json::string(self.subject_for(request.client_id, subject)),
    "aud": Json::string(request.client_id),
    "iat": Json::number(now.to_double()),
    "exp": Json::number((now + self.ttl().id_token).to_double()),
    "auth_time": Json::number(auth_time.to_double()),
  }
  if sid is Some(sid) {
    claims["sid"] = Json::string(sid)
  }
  if request.nonce is Some(nonce) {
    claims["nonce"] = Json::string(nonce)
  }
  if code is Some(code) {
    claims["c_hash"] = Json::string(hash_half(code))
  }
  if access_token is Some(token) {
    claims["at_hash"] = Json::string(hash_half(token))
  }
  // OIDC Core 5.4 / configuration.conformIdTokenClaims: scope-requested claims are
  // served by UserInfo unless the response is a front-channel `id_token`, the token
  // targets a resource server, UserInfo is disabled, or the deployment asks for them
  // in the ID Token outright.
  let include_scope_claims = !self.provider.conform_id_token_claims() ||
    !self.provider.features().userinfo() ||
    !request.resources.is_empty() ||
    request.response_type == "id_token"
  let available = match self.accounts.claims(subject, request.scopes) {
    Some(available) => available
    None => Map([])
  }
  if include_scope_claims {
    for name, value in available {
      if !claims.contains(name) {
        claims[name] = value
      }
    }
  }
  // OIDC Core 5.5: the claims the client named for the ID Token, filtered to what this
  // account can actually say. The registered claims above win, so a client cannot ask for
  // a different `sub`.
  if request.claims is Some(raw) {
    let requested = match parse_claims_parameter(raw) {
      Ok(parsed) => parsed
      Err(error) => return Err(error)
    }
    if !requested.id_token.is_empty() {
      match merge_id_token_claims(claims, available, requested.id_token) {
        Ok(_) => ()
        Err(error) => return Err(error)
      }
    }
  }
  self.seal_id_token(request.client_id, (self.sign)(Json::object(claims)))
}

///|
/// Encrypt an ID Token when the client registered an encryption algorithm
/// (OIDC Core 5.2). The signed JWT becomes the plaintext of a JWE, so the client
/// decrypts first and then verifies the signature.
fn AuthorizationServer::seal_id_token(
  self : AuthorizationServer,
  client_id : String,
  token : String,
) -> Result[String, OAuthError] {
  let client = match self.provider.client(client_id) {
    Some(client) => client
    None => return Ok(token)
  }
  match client.id_token_encrypted_response_alg {
    Some(alg) =>
      self.encrypt_jwt_for_client(
        client,
        token,
        alg,
        client.id_token_encrypted_response_enc,
        client_id,
      )
    None => Ok(token)
  }
}

///|
/// Encrypt a signed JWT to the client's registered key (RFC 7516) with the
/// protected header fields upstream uses for nested tokens. Every random value
/// comes from the engine's entropy source, sized for the content-encryption
/// algorithm the client registered.
fn AuthorizationServer::encrypt_jwt_for_client(
  self : AuthorizationServer,
  client : Client,
  token : String,
  alg : String,
  enc_name : String?,
  aud : String,
) -> Result[String, OAuthError] {
  let jwk = match client.jwks {
    [jwk, ..] => jwk
    [] =>
      return Err(
        oauth_error("server_error", "No registered key to encrypt the token"),
      )
  }
  let modulus = decode_b64url(jwk.n) catch {
    _ => return Err(oauth_error("server_error", "Invalid token encryption key"))
  }
  let exponent = decode_b64url(jwk.e) catch {
    _ => return Err(oauth_error("server_error", "Invalid token encryption key"))
  }
  let key = @rsa.PublicKey::new(modulus, exponent) catch {
    _ => return Err(oauth_error("server_error", "Invalid token encryption key"))
  }
  let enc = match enc_name {
    Some(enc) => enc
    None => "A256GCM"
  }
  let cek = self.random_bytes(jwe_cek_len(enc))
  let iv = self.random_bytes(jwe_iv_len(enc))
  let seed = self.random_bytes(32)
  let headers : Map[String, Json] = {
    "cty": Json::string("JWT"),
    "iss": Json::string(self.provider.issuer),
    "aud": Json::string(aud),
  }
  let sealed_token = seal_jwe(
    @utf8.encode(token),
    key,
    jwk.kid,
    alg,
    enc,
    iv,
    cek,
    seed,
    extra_headers=headers,
  ) catch {
    _ => return Err(oauth_error("server_error", "Cannot encrypt the token"))
  }
  Ok(sealed_token)
}

///|
/// `length` bytes derived from the engine's entropy source. A CBC-HMAC content
/// key is longer than one SHA-256 output, so successive values are chained and
/// then trimmed rather than the key being shortened to fit.
fn AuthorizationServer::random_bytes(
  self : AuthorizationServer,
  length : Int32,
) -> Bytes {
  let pool : Array[Byte] = []
  while pool.length() < length {
    for byte in @sha2.hash(@utf8.encode((self.random)()), kind=Sha256) {
      pool.push(byte)
    }
  }
  let out : Array[Byte] = []
  for i in 0..<length {
    out.push(pool[i])
  }
  Bytes::from_array(out)
}

///|
/// OIDC hash claim: SHA-256, left half, base64url without padding.
fn hash_half(value : String) -> String {
  let digest = @sha2.hash(@utf8.encode(value), kind=Sha256)
  @base64.encode(digest[:digest.length() / 2], padding=false, url_safe=true)
}

///|
/// Whether a stored consent already covers every scope this request asks for.
fn AuthorizationServer::consent_allows(
  self : AuthorizationServer,
  subject : String,
  request : ValidatedAuthorization,
) -> Bool {
  match
    (self.store.get)(store_key("consent", subject + "|" + request.client_id)) {
    Some(Array(approved)) =>
      request.scopes.all(scope => {
        approved.any(item => item is String(value) && value == scope)
      })
    _ => false
  }
}

///|
/// Remember the scopes a user approved for a client, so the next request from
/// that client does not prompt again.
fn AuthorizationServer::remember_consent(
  self : AuthorizationServer,
  subject : String,
  request : ValidatedAuthorization,
) -> Unit {
  let key = subject + "|" + request.client_id
  let approved : Array[String] = []
  match (self.store.get)(store_key("consent", key)) {
    Some(Array(items)) =>
      for item in items {
        if item is String(scope) {
          approved.push(scope)
        }
      }
    _ => ()
  }
  for scope in request.scopes {
    if !approved.contains(scope) {
      approved.push(scope)
    }
  }
  (self.store.put)(
    store_key("consent", key),
    Json::array(approved.map(Json::string)),
  )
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
  session_id~ : String? = None,
) -> Result[AuthorizationResponse, OAuthError] {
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
  self.tell("interaction.ended", data={
    "client_id": Json::string(interaction.request.client_id),
    "subject": Json::string(subject),
  })
  let request = interaction.request
  guard consent else {
    return Ok(self.authorization_error(request, "access_denied"))
  }
  let response = match
    self.authorization_response(request, subject, (self.clock)(), session_id) {
    Ok(response) => response
    Err(error) => return Err(error)
  }
  self.remember_consent(subject, request)
  Ok(response)
}

///|
/// Open a browser session after a successful password login. The host stores the
/// returned sid in an HttpOnly cookie.
pub fn AuthorizationServer::open_session(
  self : AuthorizationServer,
  subject : String,
) -> Session {
  let now = (self.clock)()
  let sid = (self.random)()
  let session = {
    sid,
    subject,
    auth_time: now,
    expires: now + self.ttl().session,
  }
  (self.store.put)(store_key("session", sid), session_entry(session))
  self.tell("session.saved", data={
    "subject": Json::string(subject),
    "sid": Json::string(sid),
  })
  session
}

///|
/// A FAPI deployment only mints sender-constrained access tokens: a token that
/// anyone could replay is exactly what the profile forbids. The caller passes the
/// DPoP key thumbprint or the bound certificate it has already verified.
fn AuthorizationServer::require_sender_constraint(
  self : AuthorizationServer,
  jkt : String?,
  cert : String?,
) -> Result[Unit, OAuthError] {
  guard self.provider.fapi else { return Ok(()) }
  guard jkt is Some(_) || cert is Some(_) else {
    return Err(
      oauth_error(
        "invalid_request", "This deployment requires a sender-constrained access token (DPoP or mTLS)",
      ),
    )
  }
  Ok(())
}

///|
/// The live access-token grant behind `token`, or nothing when the token is
/// unknown, expired, or bound to a browser session that has ended. Callers that
/// already hold a grant test `session_alive` themselves.
fn AuthorizationServer::live_access_grant(
  self : AuthorizationServer,
  token : String,
) -> CodeGrant? {
  let stored = match (self.store.get)(store_key("access", token)) {
    Some(record) => grant_restore(record)
    None => None
  }
  match stored {
    Some(grant) =>
      if grant.expires > (self.clock)() && self.session_alive(grant.sid) {
        Some(grant)
      } else {
        None
      }
    None => None
  }
}

///|
/// Whether a grant that carries a `sid` may still be used. With
/// `session_bound_tokens` on, ending the browser session retires the tokens it
/// earned, even though a signed access token would otherwise live to its own
/// expiry. Grants without a `sid`, and deployments that leave the option off,
/// are unaffected.
fn AuthorizationServer::session_alive(
  self : AuthorizationServer,
  sid : String?,
) -> Bool {
  guard self.provider.session_bound_tokens else { return true }
  match sid {
    None => true
    Some(sid) => self.session(sid) is Some(_)
  }
}

///|
/// Resolve a browser session id, ignoring expired sessions.
pub fn AuthorizationServer::session(
  self : AuthorizationServer,
  sid : String,
) -> Session? {
  let record = (self.store.get)(store_key("session", sid))
  match record {
    Some(json) =>
      match json {
        {
          "sid": String(stored_sid),
          "subject": String(subject),
          "auth_time": Number(auth_time, ..),
          "expires": Number(expires, ..),
          ..
        } =>
          if expires.to_int64() > (self.clock)() {
            Some({
              sid: stored_sid,
              subject,
              auth_time: auth_time.to_int64(),
              expires: expires.to_int64(),
            })
          } else {
            None
          }
        _ => None
      }
    None => None
  }
}

///|
/// End a browser session. Tokens already issued stay valid; logout is not a
/// claim that offline JWTs can be revoked.
pub fn AuthorizationServer::close_session(
  self : AuthorizationServer,
  sid : String,
) -> Unit {
  (self.store.delete)(store_key("session", sid))
  self.tell("session.destroyed", data={ "sid": Json::string(sid) })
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
  Ok((self.sign)(Json::object(claims)))
}

///|
/// Finish a consent-only interaction: the user is already signed in, so this only
/// records the decision and issues a code. The browser binding still applies.
pub fn AuthorizationServer::approve(
  self : AuthorizationServer,
  id : String,
  browser : String,
  consent~ : Bool,
) -> Result[AuthorizationResponse, OAuthError] {
  let interaction = match self.pending.get(id) {
    Some(i) if i.expires > (self.clock)() && i.browser == browser => i
    _ =>
      return Err(
        oauth_error("invalid_request", "Invalid or expired consent interaction"),
      )
  }
  self.pending.remove(id)
  self.tell("interaction.ended", data={
    "client_id": Json::string(interaction.request.client_id),
  })
  let request = interaction.request
  guard consent else {
    return Ok(self.authorization_error(request, "access_denied"))
  }
  let session = match interaction.session {
    Some(sid) => self.session(sid)
    None => None
  }
  guard session is Some(session) else {
    return Err(oauth_error("login_required", "The browser session has ended"))
  }
  let response = match
    self.authorization_response(
      request,
      session.subject,
      session.auth_time,
      Some(session.sid),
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
  expires : Int64
  sid : String?
  resources : Array[String]
  authorization_details : Array[Json]
  /// The `claims` parameter as the client sent it, so the token endpoint mints the ID
  /// Token the authorization promised.
  claims : String?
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
  if grant.request.claims is Some(raw) {
    fields["claims"] = Json::string(raw)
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
      prompt: [],
      max_age: None,
      resources,
      authorization_details,
      claims,
    },
    subject,
    auth_time: auth_time.to_int64(),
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
  Some({
    sid,
    subject,
    auth_time: auth_time.to_int64(),
    expires: expires.to_int64(),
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
  {
    "sid": Json::string(session.sid),
    "subject": Json::string(session.subject),
    "auth_time": Json::number(session.auth_time.to_double()),
    "expires": Json::number(session.expires.to_double()),
  }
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
  {
    "version": Json::number(3),
    "codes": Json::array(codes),
    "access": Json::array(access),
    "used": Json::array(used),
    "refresh": Json::array(refresh),
    "access_family": Json::array(access_family),
    "sessions": Json::array(sessions),
    "consents": Json::array(consents),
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
    (version.to_int() == 1 || version.to_int() == 2 || version.to_int() == 3) else {
    return Err("unsupported state document version or shape")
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
    sid: self.sid,
    resources: self.request.resources,
    authorization_details: self.request.authorization_details.copy(),
    claims: self.request.claims,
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
      prompt: [],
      max_age: None,
      resources: self.resources,
      authorization_details: self.authorization_details.copy(),
      claims: self.claims,
    },
    subject: self.subject,
    auth_time: self.auth_time,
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
  dpop_jkt~ : String? = None,
  mtls_cert~ : String? = None,
  resources~ : Array[String] = [],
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
  // RFC 8707 §2.2: the token request may repeat the audience the user approved,
  // but it may not substitute a different one.
  if !resources.is_empty() &&
    !same_resource_set(resources, ticket.grant().request.resources) {
    return Err(
      oauth_error("invalid_target", "Token request changed the resource"),
    )
  }
  self.cleanup()
  guard self.store.count("access") < 4096 else {
    return Err(oauth_error("temporarily_unavailable", "Too many active grants"))
  }
  let now = (self.clock)()
  let cert = self.bound_cert(mtls_cert)
  // FAPI: no access token leaves this deployment without a sender constraint.
  match self.require_sender_constraint(dpop_jkt, cert) {
    Ok(_) => ()
    Err(error) => return Err(error)
  }
  let claims : Map[String, Json] = {
    "iss": Json::string(self.provider.issuer),
    "sub": Json::string(self.subject_for(client_id, ticket.subject)),
    "aud": Json::string(client_id),
    "iat": Json::number(now.to_double()),
    "exp": Json::number((now + self.ttl().access_token).to_double()),
    "auth_time": Json::number(ticket.auth_time.to_double()),
  }
  if ticket.nonce is Some(nonce) {
    claims["nonce"] = Json::string(nonce)
  }
  if ticket.sid is Some(sid) {
    claims["sid"] = Json::string(sid)
  }
  // Configuration.conformIdTokenClaims at the token endpoint: scope claims stay in
  // UserInfo unless UserInfo is disabled, the token targets a resource, or the
  // deployment asks for them here.
  let include_scope_claims = !self.provider.conform_id_token_claims() ||
    !self.provider.features().userinfo() ||
    !ticket.grant().request.resources.is_empty()
  let available = match self.accounts.claims(ticket.subject, ticket.scopes) {
    Some(available) => available
    None => Map([])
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
    if !requested.id_token.is_empty() {
      match merge_id_token_claims(claims, available, requested.id_token) {
        Ok(_) => ()
        Err(error) => return Err(error)
      }
    }
  }
  let access_token = self.issue_access_token(
    ticket.grant().request,
    ticket.subject,
    ticket.auth_time,
    ticket.sid,
    dpop_jkt,
    cert~,
  )
  let id_token = match
    self.seal_id_token(client_id, (self.sign)(Json::object(claims))) {
    Ok(token) => token
    Err(error) => return Err(error)
  }
  (self.store.put)(store_key("used", ticket.code), Json::string(access_token))
  // Offline access: a rotating refresh token that starts a new family.
  let family = (self.random)()
  let refresh_token = (self.random)()
  let refresh_grant = {
    family,
    client_id,
    subject: ticket.subject,
    auth_time: ticket.auth_time,
    scopes: ticket.scopes.copy(),
    expires: now + self.ttl().refresh_token,
    issued_at: now,
    initial_issued_at: now,
    rotations: 0,
    sid: ticket.sid,
    jkt: dpop_jkt,
    cert,
    resources: ticket.grant().request.resources,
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
  self.tell("refresh_token.saved", data={
    "client_id": Json::string(client_id),
    "subject": Json::string(ticket.subject),
    "grant_id": Json::string(family),
  })
  let token_type = if dpop_jkt is Some(_) { "DPoP" } else { "Bearer" }
  let response : Map[String, Json] = {
    "access_token": access_token,
    "token_type": token_type,
    "id_token": id_token,
    "expires_in": Json::number(self.ttl().access_token.to_double()),
    "refresh_token": refresh_token,
    "scope": ticket.scopes.join(" "),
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
  dpop_jkt~ : String? = None,
  mtls_cert~ : String? = None,
  resources~ : Array[String] = [],
) -> Result[Json, OAuthError] {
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
  dpop_jkt~ : String? = None,
  mtls_cert~ : String? = None,
  resources~ : Array[String] = [],
  scope~ : String? = None,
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
  // RFC 8707 §2.2: a resource-bound refresh keeps its audience.
  if !resources.is_empty() && !same_resource_set(resources, grant.resources) {
    return Err(
      oauth_error("invalid_target", "Refresh asked for a different resource"),
    )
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
  match self.require_sender_constraint(jkt, cert) {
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
      "exp": Json::number((now + self.ttl().id_token).to_double()),
      "auth_time": Json::number(grant.auth_time.to_double()),
    }
    if grant.sid is Some(sid) {
      id_claims["sid"] = Json::string(sid)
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
    let available = match self.accounts.claims(grant.subject, scopes) {
      Some(available) => available
      None => Map([])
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
      if !requested.id_token.is_empty() {
        match merge_id_token_claims(id_claims, available, requested.id_token) {
          Ok(_) => ()
          Err(error) => return Err(error)
        }
      }
    }
    match self.seal_id_token(client_id, (self.sign)(Json::object(id_claims))) {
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
      now + self.ttl().refresh_token
    }
    let rotated_grant = {
      family: grant.family,
      client_id,
      subject: grant.subject,
      auth_time: grant.auth_time,
      scopes: scopes.copy(),
      expires,
      issued_at: now,
      initial_issued_at: grant.initial_issued_at,
      rotations: grant.rotations + 1,
      sid: grant.sid,
      jkt,
      cert,
      resources: grant.resources,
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
    self.tell("refresh_token.saved", data={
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
    resources: grant.resources,
    // The refreshed access token carries the same granted details, so the credential
    // endpoint can still accept what the authorization allowed.
    authorization_details: grant.details.copy(),
    claims: None,
  }
  let access_token = self.issue_access_token(
    request,
    grant.subject,
    grant.auth_time,
    grant.sid,
    jkt,
    cert~,
    act=grant.act,
  )
  (self.store.put)(
    store_key("family", access_token),
    Json::string(grant.family),
  )
  let token_type = if jkt is Some(_) { "DPoP" } else { "Bearer" }
  let response : Map[String, Json] = {
    "access_token": access_token,
    "token_type": token_type,
    "expires_in": Json::number(self.ttl().access_token.to_double()),
    "refresh_token": returned_refresh,
    "scope": scopes.join(" "),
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

///|
/// Introspection answer for the authenticated client only. A token that belongs
/// to another client is reported inactive, so introspection cannot be used to
/// probe other clients' credentials.
pub fn AuthorizationServer::introspect(
  self : AuthorizationServer,
  token : String,
  client_id : String,
) -> Json {
  let now = (self.clock)()
  match (self.store.get)(store_key("access", token)) {
    Some(record) =>
      match grant_restore(record) {
        Some(grant) =>
          if grant.expires > now &&
            grant.request.client_id == client_id &&
            self.session_alive(grant.sid) {
            let response : Map[String, Json] = {
              "active": Json::boolean(true),
              "token_type": Json::string("Bearer"),
              "client_id": Json::string(client_id),
              "sub": Json::string(self.subject_for(client_id, grant.subject)),
              "scope": Json::string(grant.request.scopes.join(" ")),
              "exp": Json::number(grant.expires.to_double()),
              "iss": Json::string(self.provider.issuer),
            }
            if confirmation(grant.jkt, grant.cert) is Some(cnf) {
              response["cnf"] = cnf
            }
            if !grant.request.resources.is_empty() {
              response["aud"] = audience_claim(
                grant.request.resources,
                client_id,
              )
            }
            if grant.act is Some(act) {
              response["act"] = act
            }
            return Json::object(response)
          }
        None => ()
      }
    None => ()
  }
  match (self.store.get)(store_key("refresh", token)) {
    Some(record) =>
      match refresh_restore(record) {
        Some(grant) =>
          if !grant.used &&
            grant.expires > now &&
            grant.client_id == client_id &&
            self.session_alive(grant.sid) {
            let response : Map[String, Json] = {
              "active": Json::boolean(true),
              "token_type": Json::string("refresh_token"),
              "client_id": Json::string(client_id),
              "sub": Json::string(self.subject_for(client_id, grant.subject)),
              "scope": Json::string(grant.scopes.join(" ")),
              "exp": Json::number(grant.expires.to_double()),
              "iss": Json::string(self.provider.issuer),
            }
            if confirmation(grant.jkt, grant.cert) is Some(cnf) {
              response["cnf"] = cnf
            }
            if !grant.resources.is_empty() {
              response["aud"] = audience_claim(grant.resources, client_id)
            }
            if grant.act is Some(act) {
              response["act"] = act
            }
            return Json::object(response)
          }
        None => ()
      }
    None => ()
  }
  { "active": Json::boolean(false) }
}

///|
/// What the UserInfo endpoint should send: the plain OIDC Core 5.3.2 object, or
/// a signed (and optionally encrypted) JWT when the client asked for one.
pub(all) enum UserInfoResponse {
  Plain(Json)
  Jwt(String)
}

///|
/// UserInfo answers come from the injected account adapter, filtered by the
/// scopes this access token was actually granted. An unknown subject is an
/// invalid token, never placeholder profile data.
pub fn AuthorizationServer::userinfo(
  self : AuthorizationServer,
  token : String,
  dpop_jkt~ : String? = None,
  mtls_cert~ : String? = None,
  scope~ : String? = None,
  claims~ : String? = None,
) -> Result[Json, OAuthError] {
  match self.userinfo_claims(token, dpop_jkt~, mtls_cert~, scope~, claims~) {
    Ok((selected, _, _)) => Ok(Json::object(selected))
    Err(error) => Err(error)
  }
}

///|
/// The UserInfo answer in the response shape the client asked for. A client
/// with `userinfo_signed_response_alg` or `userinfo_encrypted_response_alg`
/// gets a JWT (OIDC Core 5.3.2); otherwise the plain JSON object comes back.
pub fn AuthorizationServer::userinfo_response(
  self : AuthorizationServer,
  token : String,
  dpop_jkt~ : String? = None,
  mtls_cert~ : String? = None,
  scope~ : String? = None,
  claims~ : String? = None,
) -> Result[UserInfoResponse, OAuthError] {
  let (selected, expires, client_id) = match
    self.userinfo_claims(token, dpop_jkt~, mtls_cert~, scope~, claims~) {
    Ok(result) => result
    Err(error) => return Err(error)
  }
  let client = match self.provider.client(client_id) {
    Some(client) => client
    None => return Ok(Plain(Json::object(selected)))
  }
  let wants_jwt = self.provider.features().jwt_userinfo() &&
    (
      client.userinfo_signed_response_alg is Some(_) ||
      client.userinfo_encrypted_response_alg is Some(_)
    )
  if !wants_jwt {
    return Ok(Plain(Json::object(selected)))
  }
  let now = (self.clock)()
  let payload : Map[String, Json] = Map([])
  for name, value in selected {
    payload[name] = value
  }
  payload["iss"] = Json::string(self.provider.issuer)
  payload["aud"] = Json::string(client_id)
  payload["iat"] = Json::number(now.to_double())
  payload["exp"] = Json::number(expires.to_double())
  let signed = (self.sign)(Json::object(payload))
  let token = match client.userinfo_encrypted_response_alg {
    Some(alg) =>
      match
        self.encrypt_jwt_for_client(
          client,
          signed,
          alg,
          client.userinfo_encrypted_response_enc,
          client_id,
        ) {
        Ok(token) => token
        Err(error) => return Err(error)
      }
    None => signed
  }
  Ok(Jwt(token))
}

///|
/// Shared UserInfo validation and claim selection; the response shape is decided
/// by the public wrappers above.
fn AuthorizationServer::userinfo_claims(
  self : AuthorizationServer,
  token : String,
  dpop_jkt~ : String? = None,
  mtls_cert~ : String? = None,
  scope~ : String? = None,
  claims~ : String? = None,
) -> Result[(Map[String, Json], Int64, String), OAuthError] {
  let granted = match (self.store.get)(store_key("access", token)) {
    Some(record) => grant_restore(record)
    None => None
  }
  guard granted is Some(grant) && grant.expires > (self.clock)() else {
    return Err(oauth_error("invalid_token", "Invalid or expired access token"))
  }
  // A session-bound token dies with the browser session that earned it.
  guard self.session_alive(grant.sid) else {
    return Err(
      oauth_error(
        "invalid_token", "The browser session that earned this token has ended",
      ),
    )
  }
  if grant.jkt is Some(expected) && dpop_jkt != Some(expected) {
    return Err(
      oauth_error("invalid_token", "A matching DPoP proof is required"),
    )
  }
  if grant.cert is Some(expected) &&
    self.bound_cert(mtls_cert) != Some(expected) {
    return Err(
      oauth_error("invalid_token", "A matching client certificate is required"),
    )
  }
  // OIDC Core 5.3.1: UserInfo is a protected resource of the identity layer,
  // so only a token issued with the `openid` scope may reach it.
  // RFC 8707: a token minted for a resource server is not an identity token,
  // so it cannot be used at UserInfo whatever its scopes say.
  guard grant.request.resources.is_empty() else {
    return Err(
      oauth_error(
        "invalid_token", "Token audience prevents accessing the userinfo endpoint",
      ),
    )
  }
  guard grant.request.scopes.contains("openid") else {
    return Err(
      oauth_error(
        "insufficient_scope", "Access token is missing the openid scope",
      ),
    )
  }
  // OIDC Core 5.3.1: a caller may narrow the answer with `scope`. Asking for
  // something the token was not granted is an error, never a silent partial
  // answer, so the client learns its token is too narrow.
  let requested = match scope {
    Some(raw) => {
      let parts : Array[String] = []
      for part in raw.split(" ") {
        if part.length() == 0 {
          continue
        }
        let value = part.to_owned()
        guard valid_scope_token(value) else {
          return Err(
            oauth_error("invalid_request", "scope contains invalid characters"),
          )
        }
        parts.push(value)
      }
      guard !parts.is_empty() else {
        return Err(oauth_error("invalid_request", "scope must not be empty"))
      }
      parts
    }
    None => grant.request.scopes.copy()
  }
  let missing = requested.filter(item => !grant.request.scopes.contains(item))
  guard missing.is_empty() else {
    return Err(
      oauth_error(
        "insufficient_scope",
        "Access token is missing the requested scope: " + missing.join(" "),
      ),
    )
  }
  // OIDC Core 5.5: the caller may name the claims it wants. The parameter is parsed by the
  // same code the authorization request uses, so both endpoints accept and refuse the same
  // documents; only the `userinfo` member shapes this answer, and `sub` always comes back.
  let wanted = match claims {
    Some(raw) =>
      match parse_claims_parameter(raw) {
        Ok(parsed) => parsed.userinfo
        Err(error) => return Err(error)
      }
    None => []
  }
  match self.accounts.claims(grant.subject, requested) {
    Some(available) =>
      match select_claims(available, wanted) {
        Ok(selected) => {
          // OIDC Core 8: a pairwise client always sees its pairwise `sub`.
          selected["sub"] = Json::string(
            self.subject_for(grant.request.client_id, grant.subject),
          )
          Ok((selected, grant.expires, grant.request.client_id))
        }
        Err(error) => Err(error)
      }
    None =>
      Err(
        oauth_error(
          "invalid_token", "The account for this token is unavailable",
        ),
      )
  }
}

///|
///
fn AuthorizationServer::cleanup(self : AuthorizationServer) -> Unit {
  let now = (self.clock)()
  for (id, item) in self.pending.to_array() {
    if item.expires <= now {
      self.pending.remove(id)
    }
  }
  for key in (self.store.list)("codes") {
    match (self.store.get)(key) {
      Some(record) =>
        match grant_restore(record) {
          Some(grant) => if grant.expires <= now { (self.store.delete)(key) }
          None => (self.store.delete)(key)
        }
      None => ()
    }
  }
  for key in (self.store.list)("access") {
    match (self.store.get)(key) {
      Some(record) =>
        match grant_restore(record) {
          Some(grant) => if grant.expires <= now { (self.store.delete)(key) }
          None => (self.store.delete)(key)
        }
      None => ()
    }
  }
  for key in (self.store.list)("used") {
    match (self.store.get)(key) {
      Some(String(token)) =>
        if !self.store.has(store_key("access", token)) {
          (self.store.delete)(key)
        }
      _ => ()
    }
  }
  for key in (self.store.list)("refresh") {
    match (self.store.get)(key) {
      Some(record) =>
        match refresh_restore(record) {
          Some(grant) =>
            if grant.expires <= now && !grant.used {
              (self.store.delete)(key)
            }
          None => (self.store.delete)(key)
        }
      None => ()
    }
  }
  for key in (self.store.list)("session") {
    match (self.store.get)(key) {
      Some(json) =>
        match session_restore(json) {
          Some(session) =>
            if session.expires <= now {
              (self.store.delete)(key)
            }
          None => (self.store.delete)(key)
        }
      None => ()
    }
  }
  self.cleanup_device()
  self.cleanup_par()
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

///|
/// OIDC Core 3.1.2.1: `max_age` requires active re-authentication once the
/// session's `auth_time` is older than the requested lifetime.
fn auth_too_old(auth_time : Int64, max_age : Int64?, now : Int64) -> Bool {
  match max_age {
    Some(max_age) => now - auth_time > max_age
    None => false
  }
}

///|
/// The `cnf` claim members a token is bound by, if any. Both sender constraints
/// share this member: DPoP keys (RFC 9449) and certificate thumbprints
/// (RFC 8705 §3.1).
fn confirmation(jkt : String?, cert : String?) -> Json? {
  let cnf : Map[String, Json] = Map([])
  if jkt is Some(jkt) {
    cnf["jkt"] = Json::string(jkt)
  }
  if cert is Some(cert) {
    cnf["x5t#S256"] = Json::string(cert)
  }
  if cnf.is_empty() {
    None
  } else {
    Some(Json::object(cnf))
  }
}

///|
/// The client that owns a live access token, for host-level policy decisions such as
/// the default client-based CORS rule on UserInfo. The caller has already validated
/// the token through `userinfo`; this only names the grant's client.
pub fn AuthorizationServer::access_token_client_id(
  self : AuthorizationServer,
  token : String,
) -> String? {
  match (self.store.get)(store_key("access", token)) {
    Some(record) =>
      match grant_restore(record) {
        Some(grant) if grant.expires > (self.clock)() &&
          self.session_alive(grant.sid) => Some(grant.request.client_id)
        _ => None
      }
    None => None
  }
}
