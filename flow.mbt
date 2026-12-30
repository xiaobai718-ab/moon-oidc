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
  /// Signs a JWT access token with its own JOSE type (`at+jwt`, upstream
  /// lib/models/formats/jwt.js). The ID Token uses `sign` and carries no `typ`.
  priv mut sign_access_token : JwtSigner
  priv mut jose_signer : JoseSigner?
  priv mut ciba_hooks : CibaHooks?
  priv ciba_notifying : Map[String, Bool]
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
  /// The structured policy behind those checks (upstream `interactions.policy`), so a
  /// failing prompt reports its own OAuth error.
  priv mut interaction_policy : Array[InteractionPrompt]
  pending : Map[String, Interaction]
  store : Store
  async_claims_cache : Map[String, CachedAccountClaims]
}

///|
pub(all) enum CachedAccountClaims {
  CachedClaimsFound(Map[String, Json])
  CachedClaimsMissing
}

///|
/// A host's answer for a pending interaction (upstream `interactionResult`).
/// Only the fields supplied are meaningful; supplying `error` denies the request.
pub(all) struct InteractionResult {
  login : InteractionLogin?
  consent_result : InteractionConsent?
  subject : String?
  consent : Bool?
  acr : String?
  amr : Array[String]
  error : String?
  error_description : String?
}

///|
pub fn InteractionResult::new(
  subject~ : String? = None,
  consent~ : Bool? = None,
  acr~ : String? = None,
  amr~ : Array[String] = [],
  error~ : String? = None,
  error_description~ : String? = None,
) -> InteractionResult {
  {
    login: None,
    consent_result: None,
    subject,
    consent,
    acr,
    amr: amr.copy(),
    error,
    error_description,
  }
}

///|
fn InteractionResult::copy(self : InteractionResult) -> InteractionResult {
  {
    login: self.login,
    consent_result: self.consent_result,
    subject: self.subject,
    consent: self.consent,
    acr: self.acr,
    amr: self.amr.copy(),
    error: self.error,
    error_description: self.error_description,
  }
}

///|
pub fn InteractionResult::is_empty(self : InteractionResult) -> Bool {
  self.login is None &&
  self.consent_result is None &&
  self.subject is None &&
  self.consent is None &&
  self.acr is None &&
  self.amr.is_empty() &&
  self.error is None &&
  self.error_description is None
}

///|
/// Merge a later submission over the previous one, as upstream
/// `mergeWithLastSubmission` does. A submission carrying an error replaces the
/// previous result instead of merging.
fn merge_interaction_result(
  last : InteractionResult,
  next : InteractionResult,
  merge_with_last_submission : Bool,
) -> InteractionResult {
  if !merge_with_last_submission || next.error is Some(_) {
    return next.copy()
  }
  {
    login: match next.login {
      Some(_) => next.login
      None => last.login
    },
    consent_result: match next.consent_result {
      Some(_) => next.consent_result
      None => last.consent_result
    },
    subject: match next.subject {
      Some(_) => next.subject
      None => last.subject
    },
    consent: match next.consent {
      Some(_) => next.consent
      None => last.consent
    },
    acr: match next.acr {
      Some(_) => next.acr
      None => last.acr
    },
    amr: if next.amr.is_empty() {
      last.amr.copy()
    } else {
      next.amr.copy()
    },
    error: last.error,
    error_description: last.error_description,
  }
}

///|
struct Interaction {
  mut request : ValidatedAuthorization
  mut grant_id : String?
  browser : String
  expires : Int64
  mut attempts : Int32
  session : String?
  /// The policy reasons that put this interaction in front of the user.
  reasons : Array[String]
  mut result : InteractionResult
}

///|
priv struct CodeGrant {
  request : ValidatedAuthorization
  subject : String
  auth_time : Int64
  acr : String?
  amr : Array[String]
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
  acr : String?
  amr : Array[String]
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

///|
/// The lifetime in effect for one artifact, through the deployment's
/// `ttl_callback` when it configured one (upstream `ttl.<Artifact>`).
fn AuthorizationServer::ttl_of(
  self : AuthorizationServer,
  artifact : String,
) -> Int64 {
  let table = self.provider.ttl_for(artifact)
  match artifact {
    "AccessToken" => table.access_token()
    "AuthorizationCode" => table.authorization_code()
    "BackchannelAuthenticationRequest" =>
      table.backchannel_authentication_request()
    "ClientCredentials" => table.client_credentials()
    "DeviceCode" => table.device_code()
    "Grant" => table.grant()
    "IdToken" => table.id_token()
    "Interaction" => table.interaction()
    "PreAuthorizedCode" => table.pre_authorized_code()
    "RefreshToken" => table.refresh_token()
    "Session" => table.session()
    _ => 0L
  }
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
/// Select the account claims released by the granted scopes using the
/// deployment's claim mapping (upstream `configuration.claims`).
fn AuthorizationServer::available_claims_context(
  self : AuthorizationServer,
  subject : String,
  scopes : Array[String],
  purpose~ : String = "id_token",
  client_id~ : String? = None,
  token~ : String? = None,
  requested~ : String? = None,
  rejected~ : Array[String] = [],
  grant_id~ : String? = None,
) -> AccountClaimsContext {
  let rejected = rejected.copy()
  let grant_id = match grant_id {
    Some(_) => grant_id
    None =>
      match token {
        Some(token) => self.bound_grant("access", token)
        None => None
      }
  }
  if grant_id is Some(id) && self.consent_grant(id) is Some(grant) {
    append_unique(
      rejected,
      grant
      .rejected_oidc_claims()
      .filter(c => !["sub", "sid", "auth_time", "acr", "amr", "iss"].contains(c)),
    )
  }
  let requested = match requested {
    Some(raw) =>
      match (@json.parse(raw) catch { _ => Json::null() }) {
        Object(fields) => fields.get(purpose)
        _ => None
      }
    None => None
  }
  {
    subject,
    purpose,
    client_id,
    token,
    scopes: scopes.copy(),
    requested,
    rejected,
  }
}

///|
fn AuthorizationServer::filter_claimed_values(
  self : AuthorizationServer,
  scopes : Array[String],
  all : Map[String, Json],
  rejected : Array[String],
) -> Map[String, Json] {
  let selected : Map[String, Json] = Map([])
  for scope in scopes {
    for claim in self.provider.claims_for_scope(scope) {
      match all.get(claim) {
        Some(value) => if !rejected.contains(claim) { selected[claim] = value }
        None => ()
      }
    }
  }
  selected
}

///|
fn AuthorizationServer::available_claims(
  self : AuthorizationServer,
  subject : String,
  scopes : Array[String],
  purpose~ : String = "id_token",
  client_id~ : String? = None,
  token~ : String? = None,
  requested~ : String? = None,
  rejected~ : Array[String] = [],
  grant_id~ : String? = None,
) -> Map[String, Json]? {
  let context = self.available_claims_context(
    subject,
    scopes,
    purpose~,
    client_id~,
    token~,
    requested~,
    rejected~,
    grant_id~,
  )
  if !self.async_claims_cache.is_empty() {
    let key = account_claims_context_key(context)
    match self.async_claims_cache.get(key) {
      Some(CachedClaimsFound(all)) =>
        return Some(self.filter_claimed_values(scopes, all, context.rejected))
      Some(CachedClaimsMissing) => return None
      None => ()
    }
  }
  let rejected = context.rejected.copy()
  match self.accounts.resolve_claims(context) {
    Some(all) => Some(self.filter_claimed_values(scopes, all, rejected))
    None => None
  }
}

///|
/// Async account claims resolution with the same context and scope/rejected
/// filtering as the synchronous path; backend failures propagate as `Err`.
pub async fn AuthorizationServer::available_claims_async(
  self : AuthorizationServer,
  subject : String,
  scopes : Array[String],
  purpose~ : String = "id_token",
  client_id~ : String? = None,
  token~ : String? = None,
  requested~ : String? = None,
  rejected~ : Array[String] = [],
  grant_id~ : String? = None,
) -> Result[Map[String, Json]?, String] noraise {
  let context = self.available_claims_context(
    subject,
    scopes,
    purpose~,
    client_id~,
    token~,
    requested~,
    rejected~,
    grant_id~,
  )
  let rejected = context.rejected.copy()
  match self.accounts.resolve_claims_async(context) {
    Ok(Some(all)) => Ok(Some(self.filter_claimed_values(scopes, all, rejected)))
    Ok(None) => Ok(None)
    Err(reason) => Err(reason)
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
  interaction_policy~ : Array[InteractionPrompt] = default_interaction_policy(),
) -> AuthorizationServer {
  {
    provider,
    accounts,
    clock,
    random,
    sign,
    sign_response: sign,
    sign_introspection: sign,
    sign_access_token: sign,
    jose_signer: None,
    ciba_hooks: None,
    ciba_notifying: Map([]),
    request_decrypt,
    observe,
    mdoc_sign,
    interaction_checks,
    interaction_policy,
    pending: Map([]),
    store,
    async_claims_cache: Map([]),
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
/// JWT access tokens announce their own JOSE type (`at+jwt`, upstream
/// lib/models/formats/jwt.js). A deployment that needs that header supplies a
/// dedicated signer here; the default keeps using `sign`.
pub fn AuthorizationServer::set_access_token_signer(
  self : AuthorizationServer,
  sign : JwtSigner,
) -> Unit {
  self.sign_access_token = sign
}

///|
/// The per-client authorization recorded inside a browser session (upstream
/// `session.authorizations[clientId]`): the client's stable token `sid` and
/// the grant it belongs to, which logout uses to revoke only what it should.
pub(all) struct SessionAuthorization {
  sid : String
  grant_id : String?
}

///|
/// A browser login session: the user signed in once and can approve further
/// authorization requests without retyping a password. `uid` is the stable
/// internal identifier; `sid` is the rotatable browser identifier stored in the
/// cookie and adapter.
pub(all) struct Session {
  sid : String
  uid : String
  subject : String
  auth_time : Int64
  acr : String?
  amr : Array[String]
  expires : Int64
  transient : Bool
  authorizations : Map[String, SessionAuthorization]
  touched : Bool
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
  pushed~ : Bool = false,
  request_object~ : Bool = false,
) -> Result[AuthorizationOutcome, AuthorizationFailure] {
  let trusted = match self.provider.validate_client_and_redirect(request) {
    Ok(trusted) => trusted
    Err(error) => return Err(Untrusted(error))
  }
  let validated = match
    self.provider.validate_authorization_params(
      trusted,
      request,
      pushed~,
      request_object~,
    ) {
    Ok(validated) => validated
    Err(error) => return Err(self.reported(trusted, error))
  }
  // OIDC Core 5.5: the requested claims are checked here, so a malformed parameter is a
  // request error, and then travel with the grant that shapes the ID Token.
  let raw_claims = if !self.provider.features().claims_parameter() {
    None
  } else {
    match claims {
      Some(raw) => Some(raw)
      None => request.claims
    }
  }
  // OIDC Client Registration 2: `acr_values` and the client's
  // `default_acr_values` are merged into the requested ID Token `acr` claim.
  let effective_claims = match
    apply_acr_values(trusted.client, request.acr_values, raw_claims) {
    Ok(value) => value
    Err(error) => return Err(self.reported(trusted, error))
  }
  let validated = match effective_claims {
    Some(raw) =>
      match parse_claims_parameter(raw) {
        Ok(_) => { ..validated, claims: Some(raw), }
        Err(error) => return Err(self.reported(trusted, error))
      }
    None => validated
  }
  self.tell("authorization.accepted", data={
    "client_id": Json::string(validated.client_id),
  })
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
  match
    self.seal_response(
      plain.redirect_uri,
      trusted.client.client_id,
      plain.mode,
      plain.parameters,
    ) {
    Ok(response) => Reported(response, error)
    Err(error) => Untrusted(error)
  }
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
/// Install a structured interaction policy (upstream `interactions.policy`): prompts,
/// each with its own checks and its own OAuth error. The policy decides which prompt
/// fails and therefore which error `/auth` reports under `prompt=none`; the checks also
/// become the flat list the rest of the engine consults.
pub fn AuthorizationServer::set_interaction_policy(
  self : AuthorizationServer,
  policy : Array[InteractionPrompt],
) -> Unit {
  let checks : Array[InteractionCheck] = []
  for entry in policy {
    for check in entry.checks {
      checks.push(check)
    }
  }
  self.interaction_policy = policy.copy()
  self.interaction_checks = checks
}

///|
/// The structured policy in effect (the default policy until a deployment replaces it).
pub fn AuthorizationServer::interaction_policy(
  self : AuthorizationServer,
) -> Array[InteractionPrompt] {
  self.interaction_policy.copy()
}

///|
/// The policy reasons that put a pending interaction in front of the user, or nothing
/// when the interaction is unknown or already finished.
pub fn AuthorizationServer::interaction_reasons(
  self : AuthorizationServer,
  id : String,
) -> Array[String]? {
  match self.lookup_interaction(id) {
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
  /// Recognized extra request parameters carried by the authorization request.
  extra : Map[String, Json]
  /// The result saved so far, if a host submitted one with `interaction_result`.
  result : InteractionResult?
}

///|
/// Inspect one pending interaction for the browser that started it. Unknown,
/// expired and wrong-browser interactions all fail the same way.
pub fn AuthorizationServer::interaction_details(
  self : AuthorizationServer,
  id : String,
  browser : String,
) -> Result[InteractionDetails, OAuthError] {
  let interaction = match self.lookup_interaction(id) {
    Some(interaction) if interaction.expires > (self.clock)() &&
      interaction.browser == browser => interaction
    _ =>
      return Err(
        oauth_error("invalid_request", "Invalid or expired interaction"),
      )
  }
  let prompt = if interaction.session is Some(_) { "consent" } else { "login" }
  let extra : Map[String, Json] = Map([])
  for name, value in interaction.request.extra {
    extra[name] = value
  }
  Ok({
    id,
    prompt,
    client_id: interaction.request.client_id,
    scopes: interaction.request.scopes.copy(),
    state: interaction.request.state,
    redirect_uri: interaction.request.redirect_uri,
    reasons: interaction.reasons.copy(),
    extra,
    result: if interaction.result.is_empty() {
      None
    } else {
      Some(interaction.result.copy())
    },
  })
}

///|
/// Save an interaction result for a pending interaction, merging it with the
/// previous submission unless `mergeWithLastSubmission` is false (upstream
/// `provider.interactionResult`). Returns the resume URL the host redirects to.
pub fn AuthorizationServer::interaction_result(
  self : AuthorizationServer,
  id : String,
  browser : String,
  result : InteractionResult,
  merge_with_last_submission~ : Bool = true,
) -> Result[String, OAuthError] {
  let interaction = match self.lookup_interaction(id) {
    Some(interaction) if interaction.expires > (self.clock)() &&
      interaction.browser == browser => interaction
    _ =>
      return Err(
        oauth_error("invalid_request", "Invalid or expired interaction"),
      )
  }
  interaction.result = merge_interaction_result(
    interaction.result,
    result,
    merge_with_last_submission,
  )
  self.save_interaction(id)
  Ok(
    match self.provider.url_for("resume", uid=Some(id)) {
      Some(url) => url
      None => "/auth/" + id
    },
  )
}

///|
/// Complete a pending interaction with a result (upstream `interactionFinished`),
/// merging with the last submission as `interactionResult` does and returning the
/// authorization response the host delivers.
pub fn AuthorizationServer::interaction_finished(
  self : AuthorizationServer,
  id : String,
  browser : String,
  result : InteractionResult,
  merge_with_last_submission~ : Bool = true,
  session_id~ : String? = None,
) -> Result[AuthorizationResponse, OAuthError] {
  match
    self.interaction_finished_with_session(
      id,
      browser,
      result,
      merge_with_last_submission~,
      session_id~,
    ) {
    Ok(completed) => Ok(completed.response)
    Err(error) => Err(error)
  }
}

///|
/// The host also receives the newly authenticated session so it can apply the
/// login result's persistence choice when writing its browser cookie.
pub fn AuthorizationServer::interaction_finished_with_session(
  self : AuthorizationServer,
  id : String,
  browser : String,
  result : InteractionResult,
  merge_with_last_submission~ : Bool = true,
  session_id~ : String? = None,
) -> Result[InteractionCompletion, OAuthError] {
  let interaction = match self.lookup_interaction(id) {
    Some(interaction) if interaction.expires > (self.clock)() &&
      interaction.browser == browser => interaction
    _ =>
      return Err(
        oauth_error("invalid_request", "Invalid or expired interaction"),
      )
  }
  let merged = merge_interaction_result(
    interaction.result,
    result,
    merge_with_last_submission,
  )
  interaction.result = merged.copy()
  self.save_interaction(id)
  match merged.error {
    Some(error) => {
      self.remove_interaction(id)
      self.tell("interaction.ended", data={
        "client_id": Json::string(interaction.request.client_id),
      })
      return Ok({
        response: match
          self.authorization_error(
            interaction.request,
            error,
            description=merged.error_description,
          ) {
          Ok(response) => response
          Err(error) => return Err(error)
        },
        session: None,
      })
    }
    None => ()
  }
  match self.apply_interaction_grant(interaction, merged, session_id) {
    Ok(_) => ()
    Err(error) => return Err(error)
  }
  self.save_interaction(id)
  if merged.login is Some(login) {
    if login.account_id.is_empty() || (login.ts is Some(ts) && ts < 0L) {
      return Err(
        oauth_error("invalid_request", "Invalid interaction login result"),
      )
    }
    let session = self.open_session(
      login.account_id,
      acr=login.acr,
      amr=login.amr,
      remember=login.remember,
      auth_time=login.ts,
    )
    match
      self.login(
        id,
        browser,
        Some(login.account_id),
        consent=merged.consent.unwrap_or(true),
        session_id=Some(session.sid),
        acr=login.acr,
        amr=login.amr,
        auth_time=login.ts,
      ) {
      Ok(response) => return Ok({ response, session: Some(session), })
      Err(error) => {
        self.close_session(session.sid)
        return Err(error)
      }
    }
  }
  match merged.subject {
    Some(subject) => {
      let consent = match merged.consent {
        Some(value) => value
        None => true
      }
      match
        self.login(
          id,
          browser,
          Some(subject),
          consent~,
          session_id~,
          acr=merged.acr,
          amr=merged.amr,
        ) {
        Ok(response) => Ok({ response, session: None, })
        Err(error) => Err(error)
      }
    }
    None => {
      let consent = match merged.consent {
        Some(value) => value
        None => true
      }
      match
        self.approve(id, browser, consent~, acr=merged.acr, amr=merged.amr) {
        Ok(response) => Ok({ response, session: None, })
        Err(error) => Err(error)
      }
    }
  }
}

///|
/// Abort a pending interaction: the client receives `access_denied` through its
/// registered redirect_uri and the interaction is consumed.
pub fn AuthorizationServer::abort_interaction(
  self : AuthorizationServer,
  id : String,
  browser : String,
) -> Result[AuthorizationResponse, OAuthError] {
  let interaction = match self.lookup_interaction(id) {
    Some(interaction) if interaction.expires > (self.clock)() &&
      interaction.browser == browser => interaction
    _ =>
      return Err(
        oauth_error("invalid_request", "Invalid or expired interaction"),
      )
  }
  self.remove_interaction(id)
  self.tell("interaction.ended", data={
    "client_id": Json::string(interaction.request.client_id),
  })
  self.authorization_error(interaction.request, "access_denied")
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
    acr: match signed_in {
      Some(session) => session.acr
      None => None
    },
    claims: request.claims,
  }
  let decision = evaluate_interaction(self.interaction_checks, context)
  let reasons = decision.reasons
  let names = decision.names.copy()
  // The structured policy names the prompt that failed and its OAuth error, so a
  // deployment that registered its own prompt reports its own error here.
  let policy = evaluate_policy(self.interaction_policy, context)
  // `prompt=none` forbids any UI, so a request that would need one answers with
  // an error response instead of a form (OIDC Core 3.1.2.6).
  if request.prompt.contains("none") {
    guard signed_in is Some(session) && !reasons_need_login(reasons) else {
      let error = if policy.error.is_empty() {
        "login_required"
      } else {
        policy.error
      }
      return match self.authorization_error(request, error) {
        Ok(response) => Ok(Denied(response))
        Err(error) => Err(error)
      }
    }
    guard !reasons_need_consent(reasons) else {
      let error = if policy.error.is_empty() {
        "consent_required"
      } else {
        policy.error
      }
      return match self.authorization_error(request, error) {
        Ok(response) => Ok(Denied(response))
        Err(error) => Err(error)
      }
    }
    return match
      self.authorization_response(
        request,
        session.subject,
        session.auth_time,
        Some(session.sid),
        acr=session.acr,
        amr=session.amr,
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
        acr=session.acr,
        amr=session.amr,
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
    expires: now + self.ttl_of("Interaction"),
    attempts: 0,
    session: keep,
    reasons: names,
    result: InteractionResult::new(),
    grant_id: None,
  }
  self.save_interaction(id)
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
  acr~ : String? = None,
  amr~ : Array[String] = [],
) -> String {
  let code = (self.random)()
  let expires = (self.clock)() + 60
  let grant = {
    request,
    subject,
    auth_time,
    acr,
    amr: amr.copy(),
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
  artifact~ : String = "AccessToken",
) -> Result[String, OAuthError] {
  let now = (self.clock)()
  let mut lifetime = self.ttl_of(artifact)
  guard request.resources.length() <= 1 else {
    return Err(
      oauth_error(
        "invalid_target", "Only one resource may receive an access token",
      ),
    )
  }
  let mut format = self.provider.formats().access_token()
  let mut audience = audience_claim(request.resources, request.client_id)
  let mut formatter : ((Json) -> Result[String, OAuthError])? = None
  let mut request = request
  if self.provider.resource_server_resolver is Some(_) &&
    !request.resources.is_empty() {
    guard request.resources.length() == 1 else {
      return Err(
        oauth_error(
          "invalid_target", "A resource-bound access token requires one resource",
        ),
      )
    }
    let info = match
      self.provider.resource_server_info(
        request.resources[0],
        request.client_id,
      ) {
      Ok(info) => info
      Err(error) => return Err(error)
    }
    lifetime = info.ttl.unwrap_or(lifetime)
    format = info.format
    formatter = info.format_jwt
    audience = Json::string(info.audience)
    request = {
      ..request,
      scopes: request.scopes.filter(scope => info.scopes.contains(scope)),
    }
  }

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
    "aud": audience,
    "client_id": Json::string(request.client_id),
    "scope": Json::string(request.scopes.join(" ")),
    "iat": Json::number(now.to_double()),
    "exp": Json::number((now + lifetime).to_double()),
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
  let proposed_extra = match self.provider.extra_token_claims {
    Some(extra_claims) => {
      let client = self.provider.client(request.client_id).unwrap()
      match
        extra_claims({
          client,
          subject,
          scopes: request.scopes.copy(),
          resources: request.resources.copy(),
          artifact,
        }) {
        Ok(values) => values
        Err(error) => return Err(error)
      }
    }
    None => Map([])
  }
  let extra : Map[String, Json] = Map([])
  for name, value in proposed_extra {
    if !claims.contains(name) {
      claims[name] = value
      extra[name] = value
    }
  }
  let token = if format == "opaque" {
    // Upstream formatter parity: an opaque token is an unforgeable random string,
    // looked up server-side (the grant below is its only record).
    let bits = self.provider.formats().bits_of_opaque_randomness()
    let needed = (bits + 5) / 6
    let value = (self.random)()
    if value.length() >= needed {
      value[:needed].to_owned()
    } else {
      let builder = StringBuilder()
      builder.write_string(value)
      while builder.to_string().length() < needed {
        builder.write_string((self.random)())
      }
      builder.to_string()[:needed].to_owned()
    }
  } else {
    match formatter {
      Some(format_jwt) =>
        match format_jwt(Json::object(claims)) {
          Ok(jwt) => jwt
          Err(error) => return Err(error)
        }
      None =>
        match self.provider.issuer_jwks() {
          Some(jwks) =>
            match
              jwks.sign_jwt(Json::object(claims), "RS256", typ=Some("at+jwt")) {
              Ok(jwt) => jwt
              Err(error) => return Err(oauth_error("server_error", error))
            }
          None => (self.sign_access_token)(Json::object(claims))
        }
    }
  }
  let grant = {
    request,
    subject,
    auth_time,
    acr: None,
    amr: [],
    expires: now + lifetime,
    sid,
    jkt,
    cert,
    act,
  }
  let record = match grant_entry(grant, "token", token) {
    Object(fields) => {
      fields["extra"] = Json::object(extra)
      fields["resource_audience"] = audience
      Json::object(fields)
    }
    other => other
  }
  (self.store.put)(store_key("access", token), record)
  let event = if format == "opaque" {
    "access_token.saved"
  } else {
    "access_token.issued"
  }
  self.tell(event, data={
    "client_id": Json::string(request.client_id),
    "subject": Json::string(subject),
  })
  Ok(token)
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
  acr~ : String? = None,
  amr~ : Array[String] = [],
  grant_id~ : String? = None,
) -> Result[AuthorizationResponse, OAuthError] {
  // Bind the authorization to the session's per-client container: the client
  // keeps its token `sid` across identifier rotations, and the container records
  // the grant logout must revoke when the session ends.
  let opbs = sid
  let sid = match sid {
    Some(current) =>
      match
        self.ensure_session_authorization(current, request.client_id, grant_id~) {
        Some(authorization) => Some(authorization.sid)
        None => Some(current)
      }
    None => None
  }
  // Implicit (`id_token`) and `none` responses carry no code; issue one only when the
  // response type asks for it.
  let code = if request.has_response_type("code") {
    Some(self.insert_code(request, subject, auth_time, sid, acr~, amr~))
  } else {
    None
  }
  let parameters : Array[(String, String)] = []
  if grant_id is Some(id) && code is Some(code) {
    self.bind_grant("codes", code, id)
  }
  match code {
    Some(code) => parameters.push(("code", code))
    None => ()
  }
  if request.state is Some(state) {
    parameters.push(("state", state))
  }
  // OIDC Session Management 1.0: the RP stores this next to its own session cookie and the
  // iframe notices when this browser's session is no longer the one it remembers.
  if opbs is Some(opbs) {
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
    let token = match
      self.issue_access_token(request, subject, auth_time, sid, None) {
      Ok(token) => token
      Err(error) => return Err(error)
    }
    access_token = Some(token)
    if grant_id is Some(id) {
      self.bind_grant("access", token, id)
    }
    parameters.push(("access_token", token))
    parameters.push(("token_type", "Bearer"))
    parameters.push(("expires_in", self.ttl_of("AccessToken").to_string()))
  }
  if request.has_response_type("id_token") {
    let id_token = match
      self.id_token_for(
        request,
        subject,
        auth_time,
        code,
        access_token,
        sid,
        acr~,
        amr~,
      ) {
      Ok(id_token) => id_token
      Err(error) => return Err(error)
    }
    parameters.push(("id_token", id_token))
  }
  self.tell("authorization.success", data={
    "client_id": Json::string(request.client_id),
  })
  self.seal_response(
    request.redirect_uri,
    request.client_id,
    request.response_mode,
    parameters,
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
) -> Result[AuthorizationResponse, OAuthError] {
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
    return Ok({ redirect_uri, parameters, mode, status, })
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
  let signed = match
    self.sign_for_client(client_id, "authorization", Json::object(claims)) {
    Ok(signed) => signed
    Err(error) => return Err(error)
  }
  let response_token = match self.provider.client(client_id) {
    Some(client) =>
      match client.authorization_encrypted_response_alg {
        Some(alg) =>
          match
            self.encrypt_jwt_for_client(
              client,
              signed,
              alg,
              client.authorization_encrypted_response_enc,
              client_id,
            ) {
            Ok(encrypted) => encrypted
            Err(error) => return Err(error)
          }
        None => signed
      }
    None => signed
  }
  Ok({
    redirect_uri,
    parameters: [("response", response_token)],
    mode: delivery_mode(mode),
    status,
  })
}

///|
/// A denied consent is still an authorization response; the host must deliver it
/// with the request's response mode rather than as a local error page.
fn AuthorizationServer::authorization_error(
  self : AuthorizationServer,
  request : ValidatedAuthorization,
  error : String,
  description~ : String? = None,
) -> Result[AuthorizationResponse, OAuthError] {
  let parameters : Array[(String, String)] = [("error", error)]
  if description is Some(description) {
    parameters.push(("error_description", description))
  }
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
  acr~ : String? = None,
  amr~ : Array[String] = [],
) -> Result[String, OAuthError] {
  let now = (self.clock)()
  let claims : Map[String, Json] = {
    "iss": Json::string(self.provider.issuer),
    "sub": Json::string(self.subject_for(request.client_id, subject)),
    "aud": Json::string(request.client_id),
    "iat": Json::number(now.to_double()),
    "exp": Json::number((now + self.ttl_of("IdToken")).to_double()),
    "auth_time": Json::number(auth_time.to_double()),
  }
  if sid is Some(sid) {
    claims["sid"] = Json::string(sid)
  }
  if request.nonce is Some(nonce) {
    claims["nonce"] = Json::string(nonce)
  }
  if code is Some(code) {
    claims["c_hash"] = Json::string(self.id_token_hash(request.client_id, code))
  }
  if access_token is Some(token) {
    claims["at_hash"] = Json::string(
      self.id_token_hash(request.client_id, token),
    )
  }
  // OIDC Core 5.4 / configuration.conformIdTokenClaims: scope-requested claims are
  // served by UserInfo unless the response is a front-channel `id_token`, the token
  // targets a resource server, UserInfo is disabled, or the deployment asks for them
  // in the ID Token outright.
  let include_scope_claims = !self.provider.conform_id_token_claims() ||
    !self.provider.features().userinfo() ||
    !request.resources.is_empty() ||
    request.response_type == "id_token"
  let available = match
    self.available_claims(
      subject,
      request.scopes,
      client_id=Some(request.client_id),
      requested=request.claims,
      grant_id=match code {
        Some(code) => self.bound_grant("codes", code)
        None =>
          match access_token {
            Some(token) => self.bound_grant("access", token)
            None => None
          }
      },
    ) {
    Some(available) => available
    None => Map([])
  }
  let session_available : Map[String, Json] = Map([])
  for name, value in available {
    session_available[name] = value
  }
  if acr is Some(value) {
    session_available["acr"] = Json::string(value)
  }
  if !amr.is_empty() {
    session_available["amr"] = Json::array(amr.map(Json::string))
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
      match acr {
        Some(value) =>
          if !claims.contains("acr") {
            claims["acr"] = Json::string(value)
          }
        None => ()
      }
    }
    if !has_amr && !amr.is_empty() {
      if !claims.contains("amr") {
        claims["amr"] = Json::array(amr.map(Json::string))
      }
    }
  } else {
    if acr is Some(value) {
      if !claims.contains("acr") {
        claims["acr"] = Json::string(value)
      }
    }
    if !amr.is_empty() {
      if !claims.contains("amr") {
        claims["amr"] = Json::array(amr.map(Json::string))
      }
    }
  }
  self.signed_id_token(request.client_id, Json::object(claims))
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
  self.encrypt_for_client(
    client,
    token,
    alg,
    enc_name.unwrap_or("A128CBC-HS256"),
    {
      "cty": Json::string("JWT"),
      "iss": Json::string(self.provider.issuer),
      "aud": Json::string(aud),
    },
  )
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
  acr~ : String? = None,
  amr~ : Array[String] = [],
  auth_time~ : Int64? = None,
) -> Result[AuthorizationResponse, OAuthError] {
  let interaction = match self.lookup_interaction(id) {
    Some(i) if i.expires > (self.clock)() && i.browser == browser => i
    _ =>
      return Err(
        oauth_error("invalid_request", "Invalid or expired login interaction"),
      )
  }
  interaction.attempts += 1
  self.save_interaction(id)
  if interaction.attempts >= 5 {
    self.remove_interaction(id)
  }
  guard subject is Some(subject) else {
    return Err(oauth_error("access_denied", "Invalid username or password"))
  }
  self.remove_interaction(id)
  self.tell("interaction.ended", data={
    "client_id": Json::string(interaction.request.client_id),
    "subject": Json::string(subject),
  })
  let request = interaction.request
  guard consent else {
    return self.authorization_error(request, "access_denied")
  }
  let (effective_acr, effective_amr) = match session_id {
    Some(sid) =>
      match self.session(sid) {
        Some(current) => {
          let next_acr = match acr {
            Some(_) => acr
            None => current.acr
          }
          let next_amr = if !amr.is_empty() {
            amr.copy()
          } else {
            current.amr.copy()
          }
          if acr is Some(_) || !amr.is_empty() {
            let updated = { ..current, acr: next_acr, amr: next_amr.copy(), }
            self.session_save(updated)
          }
          (next_acr, next_amr)
        }
        None => (acr, amr.copy())
      }
    None => (acr, amr.copy())
  }
  let response = match
    self.authorization_response(
      request,
      subject,
      auth_time.unwrap_or(
        match session_id {
          Some(sid) =>
            self.session(sid).map(s => s.auth_time).unwrap_or((self.clock)())
          None => (self.clock)()
        },
      ),
      session_id,
      acr=effective_acr,
      amr=effective_amr,
      grant_id=interaction.grant_id,
    ) {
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
  acr~ : String? = None,
  amr~ : Array[String] = [],
  remember~ : Bool = true,
  auth_time~ : Int64? = None,
) -> Session {
  let now = (self.clock)()
  let uid = (self.random)()
  let sid = (self.random)()
  let session : Session = {
    sid,
    uid,
    subject,
    auth_time: auth_time.unwrap_or(now),
    acr,
    amr: amr.copy(),
    expires: now + self.ttl_of("Session"),
    transient: !remember,
    authorizations: Map([]),
    touched: false,
  }
  self.session_save(session)
  self.tell("session.saved", data={
    "subject": Json::string(subject),
    "sid": Json::string(sid),
    "uid": Json::string(uid),
  })
  session
}

///|
/// A FAPI deployment only mints sender-constrained access tokens: a token that
/// anyone could replay is exactly what the profile forbids. The caller passes the
/// DPoP key thumbprint or the bound certificate it has already verified.
fn AuthorizationServer::require_sender_constraint(
  self : AuthorizationServer,
  client_id : String,
  jkt : String?,
  cert : String?,
) -> Result[Unit, OAuthError] {
  // Upstream helpers/sender_constraints.js: a client may require its access
  // tokens to be bound to a DPoP key or a certificate even outside FAPI.
  match self.provider.client(client_id) {
    Some(client) => {
      if client.tls_client_certificate_bound_access_tokens && cert is None {
        return Err(
          oauth_error(
            "invalid_grant", "mutual TLS client certificate not provided",
          ),
        )
      }
      if client.dpop_bound_access_tokens && jkt is None {
        return Err(oauth_error("invalid_grant", "DPoP proof JWT not provided"))
      }
    }
    None => ()
  }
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
  guard self.bound_grant_alive("access", token) else { return None }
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
    Some(sid) => self.session_for_token(sid) is Some(_)
  }
}

///|
/// Resolve a browser session id, ignoring expired sessions.
pub fn AuthorizationServer::session(
  self : AuthorizationServer,
  sid : String,
) -> Session? {
  match (self.store.get)(store_key("session", sid)) {
    Some(record) =>
      match session_restore(record) {
        Some(session) if session.expires > (self.clock)() => Some(session)
        _ => None
      }
    None => None
  }
}
