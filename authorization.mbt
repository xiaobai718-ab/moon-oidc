///|
/// JSON input to the development validation endpoint. This does not issue a code.
#derive(Eq, Debug, @json.FromJson)
pub(all) struct AuthorizationRequest {
  client_id : String
  redirect_uri : String
  response_type : String
  response_mode : String?
  scope : String
  code_challenge : String
  code_challenge_method : String
  state : String?
  nonce : String?
  prompt : String?
  max_age : Int64?
  /// `acr_values` authentication context request (OIDC Core 3.1.2.1).
  acr_values : String?
  /// The raw `claims` request parameter (OIDC Core 5.5).
  claims : String?
  resources : Array[String]
  /// RFC 9396 authorization details. This profile understands the one type OID4VCI
  /// defines: `openid_credential` naming a configuration this issuer publishes.
  authorization_details : Array[Json]
  /// Recognized extra request parameters (upstream `extraParams`), keyed by
  /// parameter name. Only names configured by the deployment survive validation.
  extra : Map[String, Json]
}

///|
/// A checked request ready for a future authentication/consent interaction.
#derive(Eq, Debug, @json.ToJson)
pub(all) struct ValidatedAuthorization {
  client_id : String
  redirect_uri : String
  response_type : String
  response_mode : String
  scopes : Array[String]
  code_challenge : String
  state : String?
  nonce : String?
  prompt : Array[String]
  max_age : Int64?
  resources : Array[String]
  authorization_details : Array[Json]
  /// The raw `claims` parameter (OIDC Core 5.5), validated when the request is accepted
  /// and applied when the ID Token is minted.
  claims : String?
  /// Recognized deployment-specific parameters carried through the interaction.
  extra : Map[String, Json]
}

///|
/// Response modes this profile understands. `query` is only legal when no
/// token or ID Token travels in the authorization response.
pub let response_mode_query : String = "query"

///|
pub let response_mode_fragment : String = "fragment"

///|
pub let response_mode_form_post : String = "form_post"

///|
/// OAuth 2.0 Web Message Response Mode: the response is posted to the opener or
/// parent window from a rendered page.
pub let response_mode_web_message : String = "web_message"

///|
/// The JARM form of the web message response mode.
pub let response_mode_web_message_jwt : String = "web_message.jwt"

///|
/// JARM: the whole response is sealed into a signed JWT delivered by the
/// corresponding plain mode.
pub let response_mode_query_jwt : String = "query.jwt"

///|
pub let response_mode_fragment_jwt : String = "fragment.jwt"

///|
pub let response_mode_form_post_jwt : String = "form_post.jwt"

///|
/// Whether this mode carries a signed JWT response (JARM).
fn jwt_response_mode(mode : String) -> Bool {
  mode.has_suffix(".jwt")
}

///|
/// The plain mode that physically carries the response. Only called with modes
/// `resolve_response_mode` already accepted.
fn delivery_mode(mode : String) -> String {
  match response_mode_kind(mode) {
    Some(plain) => plain
    None => response_mode_query
  }
}

///|
/// The plain mode behind a (possibly signed) response mode.
fn response_mode_kind(mode : String) -> String? {
  match mode {
    "query" => Some(response_mode_query)
    "query.jwt" => Some(response_mode_query)
    "fragment" => Some(response_mode_fragment)
    "fragment.jwt" => Some(response_mode_fragment)
    "form_post" => Some(response_mode_form_post)
    "form_post.jwt" => Some(response_mode_form_post)
    "web_message" => Some(response_mode_web_message)
    "web_message.jwt" => Some(response_mode_web_message)
    _ => None
  }
}

///|
/// The response-type set after validation. Only combinations that include
/// `code` are in this profile; `id_token` and `token` select hybrid responses.
priv struct ResponseTypeSpec {
  code : Bool
  id_token : Bool
  token : Bool
  none : Bool
}

///|
#derive(Eq, Debug, @json.ToJson)
pub(all) struct OAuthError {
  error : String
  error_description : String
}

///|
/// The trusted part of an authorization request: this client owns this
/// redirect_uri, which is what makes an error response deliverable at all.
priv struct AuthorizedClient {
  client : Client
  redirect_uri : String
  response_type : String
  response_mode : String?
  state : String?
  web_message_enabled : Bool
  custom_response_modes : Array[String]
}

///|
/// Validate before creating a login interaction. Errors must not be redirected
/// to an unvalidated redirect_uri. PKCE here checks syntax only; verifier hashing
/// belongs to the future token exchange implementation.
pub fn Provider::validate_authorization(
  self : Provider,
  request : AuthorizationRequest,
  pushed~ : Bool = false,
  request_object~ : Bool = false,
) -> Result[ValidatedAuthorization, OAuthError] {
  let trusted = match self.validate_client_and_redirect(request) {
    Ok(trusted) => trusted
    Err(error) => return Err(error)
  }
  self.validate_authorization_params(trusted, request, pushed~, request_object~)
} ///|
/// First validation phase: the client and its redirect_uri, and nothing else.
/// Once these are trusted, a later failure may be reported back to the client
/// instead of shown locally (RFC 6749 §4.1.2.1).

///|
fn Provider::validate_client_and_redirect(
  self : Provider,
  request : AuthorizationRequest,
) -> Result[AuthorizedClient, OAuthError] {
  guard !request.client_id.is_blank() else {
    return Err(oauth_error("invalid_request", "client_id is required"))
  }
  let client = match self.client(request.client_id) {
    Some(client) => client
    None => return Err(oauth_error("invalid_request", "Unknown client_id"))
  }
  let redirect_uri = if !request.redirect_uri.is_blank() {
    request.redirect_uri
  } else if self.allow_omitting_single_registered_redirect_uri() &&
    self.fapi_profile != Some("2.0") &&
    client.redirect_uris.length() == 1 {
    // Configuration.allowOmittingSingleRegisteredRedirectUri: a client with one
    // registered redirect URI may omit it from the authorization request.
    client.redirect_uris[0]
  } else {
    return Err(oauth_error("invalid_request", "redirect_uri is required"))
  }
  guard client.redirect_uris.contains(redirect_uri) else {
    return Err(oauth_error("invalid_request", "Unregistered redirect_uri"))
  }
  Ok({
    client,
    redirect_uri,
    response_type: request.response_type,
    response_mode: request.response_mode,
    state: request.state,
    web_message_enabled: self.features().web_message_response_mode(),
    custom_response_modes: self.custom_response_modes(),
  })
}

///|
/// Second validation phase: everything after the trusted pair, so the caller can
/// tell a request it may answer from one it must not.
fn Provider::validate_authorization_params(
  self : Provider,
  trusted : AuthorizedClient,
  request : AuthorizationRequest,
  pushed~ : Bool = false,
  request_object~ : Bool = false,
) -> Result[ValidatedAuthorization, OAuthError] {
  let client = trusted.client
  // Upstream lib/actions/authorization/process_request_object.js: client
  // metadata may require PAR or a signed request object for every request.
  guard !client.require_pushed_authorization_requests || pushed else {
    return Err(
      oauth_error(
        "invalid_request", "Pushed Authorization Request must be used",
      ),
    )
  }
  guard !client.require_signed_request_object || request_object else {
    return Err(
      oauth_error(
        "invalid_request", "Request Object must be used by this client",
      ),
    )
  }
  // A parameter that is simply absent is a different failure from one that is
  // present but malformed, so the client can be told which it sent.
  guard !request.response_type.is_blank() else {
    return Err(oauth_error("invalid_request", "response_type is required"))
  }
  guard !request.scope.is_blank() else {
    return Err(oauth_error("invalid_request", "scope is required"))
  }
  if self.fapi_profile == Some("1.0 Final") {
    let scope_openid = request.scope
      .split(" ")
      .collect()
      .any(part => part.to_owned() == "openid")
    if scope_openid {
      guard request.nonce is Some(nonce) && !nonce.is_empty() else {
        return Err(oauth_error("invalid_request", "nonce is required"))
      }
    } else {
      guard request.state is Some(state) && !state.is_empty() else {
        return Err(oauth_error("invalid_request", "state is required"))
      }
    }
  }
  // RFC 6749 3.1.1 / OIDC Core 3.1.2.1: parse the response type set first, because PKCE,
  // nonce and FAPI requirements all depend on which components it asks for.
  let response_type = match parse_response_type(request.response_type) {
    Some(response_type) => response_type
    None =>
      return Err(
        oauth_error(
          "unsupported_response_type", "unsupported response_type requested",
        ),
      )
  }
  // Upstream response_parameters.js#checkResponseType: the response type must be
  // one this deployment configured, and one this client registered.
  guard self.response_types.contains(response_type.value()) else {
    return Err(
      oauth_error(
        "unsupported_response_type", "unsupported response_type requested",
      ),
    )
  }
  guard client.response_types.contains(response_type.value()) else {
    return Err(
      oauth_error(
        "invalid_request", "requested response_type is not allowed for this client",
      ),
    )
  }
  // RFC 7636 + RFC 9700 §2.1.1: PKCE protects the code exchange. It applies when a code
  // is requested; a public client must send a challenge, a confidential client may omit
  // PKCE entirely unless the deployment's policy says otherwise. A challenge that *is*
  // present is always validated below, required or not.
  let pkce_required = self.requires_pkce(client, pushed~)
  if response_type.code && pkce_required {
    guard !request.code_challenge.is_blank() else {
      return Err(oauth_error("invalid_request", "code_challenge is required"))
    }
  }
  let has_challenge = response_type.code && !request.code_challenge.is_blank()
  if has_challenge {
    guard !request.code_challenge_method.is_blank() else {
      return Err(
        oauth_error("invalid_request", "code_challenge_method is required"),
      )
    }
  }
  // A FAPI deployment takes the plain code response type only: the front channel
  // carries nothing but the code.
  guard !self.fapi ||
    (response_type.code && !response_type.id_token && !response_type.token) else {
    return Err(
      oauth_error(
        "invalid_request", "This deployment requires the code response type",
      ),
    )
  }
  let response_mode = match
    resolve_response_mode(
      request.response_mode,
      response_type,
      web_message_enabled=self.features().web_message_response_mode(),
      custom_modes=self.custom_response_modes(),
    ) {
    Some(response_mode) => response_mode
    None => {
      // Upstream `checkResponseMode`: a response mode that is not registered
      // (or whose feature is disabled) is `unsupported_response_mode`; a known
      // mode that is illegal for this response type is `invalid_request`.
      let registered = match request.response_mode {
        None => true
        Some("jwt") => true
        Some(
          "query"
          | "fragment"
          | "form_post"
          | "query.jwt"
          | "fragment.jwt"
          | "form_post.jwt",
        ) => true
        Some("web_message" | "web_message.jwt") =>
          self.features().web_message_response_mode()
        Some(mode) => self.custom_response_modes().contains(mode)
      }
      if registered {
        return Err(
          oauth_error(
            "invalid_request", "response_mode is not valid for this response_type",
          ),
        )
      } else {
        return Err(
          oauth_error(
            "unsupported_response_mode", "unsupported response_mode requested",
          ),
        )
      }
    }
  }
  guard !jwt_response_mode(response_mode) ||
    self.features().jwt_response_modes() else {
    return Err(
      oauth_error(
        "unsupported_response_mode", "JWT response modes are not enabled",
      ),
    )
  }
  guard client.response_modes.is_empty() ||
    client.response_modes.contains(response_mode) ||
    client.response_modes.contains(delivery_mode(response_mode)) else {
    return Err(
      oauth_error(
        "invalid_request", "response_mode is not allowed for this client",
      ),
    )
  }
  if self.fapi_profile == Some("1.0 Final") &&
    !response_type.id_token &&
    !response_mode.has_suffix(".jwt") {
    return Err(
      oauth_error(
        "invalid_request", "requested response_mode is not allowed for this client or request",
      ),
    )
  }
  guard (!response_type.id_token && !response_type.token) ||
    (request.nonce is Some(nonce) && !nonce.is_empty()) else {
    return Err(
      oauth_error(
        "invalid_request", "OpenID Connect nonce is required for hybrid responses",
      ),
    )
  }
  let mut scopes = request.scope.split(" ").map(s => s.to_owned()).collect()
  guard scopes.contains("openid") &&
    scopes.all(scope => {
      valid_scope_token(scope) && client.scopes.contains(scope)
    }) else {
    return Err(oauth_error("invalid_scope", "Request registered OIDC scopes"))
  }
  let prompt = match parse_prompt(request.prompt) {
    Ok(prompt) => prompt
    Err(error) => return Err(error)
  }
  // Upstream lib/actions/authorization/scopes.js: a request for `offline_access` is
  // ignored unless the response type returns a code, the request prompts for
  // consent, and the client is allowed the refresh_token grant.
  if scopes.contains("offline_access") {
    let response_type_value = response_type.value()
    let keeps_offline = response_type_requests(response_type_value, "code") &&
      prompt.contains("consent") &&
      client.grant_types.contains("refresh_token")
    if !keeps_offline {
      scopes = scopes.filter(scope => scope != "offline_access")
    }
  }
  let max_age = match request.max_age {
    Some(value) if value >= 0L => Some(value)
    Some(_) =>
      return Err(oauth_error("invalid_request", "max_age must not be negative"))
    None => client.default_max_age
  }
  if has_challenge {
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
  } else {
    guard request.code_challenge_method.is_blank() else {
      return Err(
        oauth_error(
          "invalid_request", "code_challenge_method without a challenge",
        ),
      )
    }
  }
  // RFC 8707: every audience is only ever a resource this deployment registered.
  let resources = match
    normalize_resources(
      self,
      request.resources,
      client_id=Some(request.client_id),
    ) {
    Ok(resources) => resources
    Err(error) => return Err(error)
  }
  let authorization_details = match
    self.validate_authorization_details(request.authorization_details) {
    Ok(details) => details
    Err(error) => return Err(error)
  }
  let extra : Map[String, Json] = Map([])
  for name in self.extra_params {
    match request.extra.get(name) {
      Some(value) => extra[name] = value
      None => ()
    }
  }
  // Upstream checkExtraParams invokes validators even when the parameter is absent.
  // The typed context retains the complete logical request and authenticated client.
  for name in self.extra_params {
    match self.extra_param_validators.get(name) {
      Some(validate) =>
        match validate(request, request.extra.get(name), client) {
          Ok(_) => ()
          Err(error) => return Err(error)
        }
      None => ()
    }
  }
  Ok({
    client_id: request.client_id,
    redirect_uri: trusted.redirect_uri,
    response_type: response_type.value(),
    response_mode,
    scopes,
    code_challenge: request.code_challenge,
    state: request.state,
    nonce: request.nonce,
    prompt,
    max_age,
    resources,
    authorization_details,
    claims: None,
    extra,
  })
}

///|
/// Merge `acr_values` (or the client's `default_acr_values` when the request
/// names none and the claims parameter does not already select an ACR) into the
/// requested ID Token claims, as upstream `assignDefaults`/`assignClaims` do.
fn apply_acr_values(
  client : Client,
  request_acr_values : String?,
  raw_claims : String?,
) -> Result[String?, OAuthError] {
  let mut acr_values : Array[String] = []
  let mut from_parameter = false
  match request_acr_values {
    Some(raw) if !raw.is_blank() => {
      from_parameter = true
      for part in raw.split(" ") {
        if part.length() > 0 {
          acr_values.push(part.to_owned())
        }
      }
    }
    _ => ()
  }
  if !from_parameter && !client.default_acr_values.is_empty() {
    let overridden = match raw_claims {
      Some(raw) =>
        match parse_claims_parameter(raw) {
          Ok(parsed) =>
            parsed.id_token.any(claim => {
              claim.name == "acr" &&
              (claim.value is Some(_) || !claim.values.is_empty())
            })
          Err(_) => false
        }
      None => false
    }
    if !overridden {
      acr_values = client.default_acr_values.copy()
    }
  }
  guard !acr_values.is_empty() else { return Ok(raw_claims) }
  let root_json = match raw_claims {
    Some(raw) =>
      @json.parse(raw) catch {
        _ =>
          return Err(oauth_error("invalid_request", "claims is not valid JSON"))
      }
    None => Json::object(Map([]))
  }
  let root_fields : Map[String, Json] = match root_json {
    Object(fields) => {
      let copy : Map[String, Json] = Map([])
      for name, value in fields {
        copy[name] = value
      }
      copy
    }
    _ =>
      return Err(oauth_error("invalid_request", "claims must be a JSON object"))
  }
  let id_token_fields : Map[String, Json] = match root_fields.get("id_token") {
    Some(Object(fields)) => {
      let copy : Map[String, Json] = Map([])
      for name, value in fields {
        copy[name] = value
      }
      copy
    }
    Some(_) =>
      return Err(
        oauth_error("invalid_request", "claims members must be JSON objects"),
      )
    None => Map([])
  }
  let acr : Map[String, Json] = Map([])
  acr["values"] = Json::array(acr_values.map(Json::string))
  id_token_fields["acr"] = Json::object(acr)
  root_fields["id_token"] = Json::object(id_token_fields)
  Ok(Some(Json::object(root_fields).stringify()))
}

///|
/// RFC 9396 §2, read narrowly: this profile understands exactly one authorization
/// detail type — the one OID4VCI defines for asking for a credential by configuration
/// — and refuses anything else rather than ignoring it, so a wallet never believes it
/// asked for something it did not get.
fn Provider::validate_authorization_details(
  self : Provider,
  details : Array[Json],
) -> Result[Array[Json], OAuthError] {
  if !self.features().rich_authorization_requests() {
    return Ok([])
  }
  let accepted : Array[Json] = []
  for detail in details {
    let kind = match detail {
      { "type": String(kind), .. } => kind
      _ =>
        return Err(
          oauth_error(
            "invalid_authorization_details", "Each authorization detail needs a type",
          ),
        )
    }
    if kind == "openid_credential" {
      let configuration = match detail {
        { "credential_configuration_id": String(id), .. } => id
        _ =>
          return Err(
            oauth_error(
              "invalid_authorization_details", "Each authorization detail needs a type and a credential_configuration_id",
            ),
          )
      }
      guard self.credential(configuration) is Some(_) else {
        return Err(
          oauth_error(
            "invalid_authorization_details", "Unknown credential configuration",
          ),
        )
      }
      accepted.push(detail)
    } else if self.allows_authorization_detail(kind, detail) {
      accepted.push(detail)
    } else {
      return Err(
        oauth_error(
          "invalid_authorization_details",
          "Unsupported authorization detail type: " + kind,
        ),
      )
    }
  }
  Ok(accepted)
}

///|
/// Whether an `openid_credential` authorization detail names this configuration. A
/// token grants a credential either by scope or by the details the wallet asked for,
/// and the credential endpoint has to accept both.
pub fn authorization_details_grant(
  details : Array[Json],
  configuration : String,
) -> Bool {
  details.any(detail => {
    match detail {
      { "type": String(kind), "credential_configuration_id": String(id), .. } =>
        kind == "openid_credential" && id == configuration
      _ => false
    }
  })
}

///|
/// Parse an OIDC response_type as an order-independent set. `code`, `id_token` and
/// `token` combine freely; `none` must stand alone; a duplicate or unknown value is a
/// request error. Bare `token` (no code, no ID Token) is not in this profile.
fn parse_response_type(value : String) -> ResponseTypeSpec? {
  let mut code = false
  let mut id_token = false
  let mut token = false
  let mut none = false
  let mut parts = 0
  for part in value.split(" ") {
    parts += 1
    match part.to_owned() {
      "code" => if code { return None } else { code = true }
      "id_token" => if id_token { return None } else { id_token = true }
      "token" => if token { return None } else { token = true }
      "none" => if none { return None } else { none = true }
      _ => return None
    }
  }
  // RFC 6749 3.1.1: `none` is the absence of a response; it cannot be combined.
  guard !none || parts == 1 else { return None }
  guard code || id_token || none else { return None }
  Some({ code, id_token, token, none, })
}

///|
fn ResponseTypeSpec::value(self : ResponseTypeSpec) -> String {
  if self.none {
    return "none"
  }
  let parts : Array[String] = []
  if self.code {
    parts.push("code")
  }
  if self.id_token {
    parts.push("id_token")
  }
  if self.token {
    parts.push("token")
  }
  parts.join(" ")
}

///|
/// Resolve the effective response mode. A hybrid response defaults to fragment;
/// query is refused when an access token or ID Token would land in the URL.
/// JARM's bare `jwt` means the signed form of that same default, and the signed
/// modes follow the same query restriction.
fn resolve_response_mode(
  requested : String?,
  response_type : ResponseTypeSpec,
  web_message_enabled~ : Bool = true,
  custom_modes~ : Array[String] = [],
) -> String? {
  let hybrid = response_type.id_token || response_type.token
  let mode = match requested {
    Some("jwt") =>
      if hybrid {
        response_mode_fragment_jwt
      } else {
        response_mode_query_jwt
      }
    Some(mode) => mode
    None => if hybrid { response_mode_fragment } else { response_mode_query }
  }
  match response_mode_kind(mode) {
    Some(plain) => {
      guard !(plain == response_mode_web_message && !web_message_enabled) else {
        return None
      }
      guard plain != response_mode_query || !hybrid else { return None }
      Some(mode)
    }
    None => if custom_modes.contains(mode) { Some(mode) } else { None }
  }
}

///|
fn oauth_error(error : String, error_description : String) -> OAuthError {
  { error, error_description, }
}

///|
/// `prompt` is a space-delimited set (OIDC Core 3.1.2.1). `none` must stand
/// alone, and an unknown value is a request error rather than silently ignored.
fn parse_prompt(raw : String?) -> Result[Array[String], OAuthError] {
  let raw = match raw {
    Some(raw) => raw
    None => return Ok([])
  }
  let values : Array[String] = []
  for item in raw.split(" ") {
    if item.length() == 0 {
      continue
    }
    let value = item.to_owned()
    guard known_prompt(value) else {
      return Err(oauth_error("invalid_request", "Unsupported prompt value"))
    }
    if !values.contains(value) {
      values.push(value)
    }
  }
  guard !values.is_empty() else {
    return Err(oauth_error("invalid_request", "prompt must not be empty"))
  }
  guard !(values.length() > 1 && values.contains("none")) else {
    return Err(oauth_error("invalid_request", "prompt=none cannot be combined"))
  }
  Ok(values)
}

///|
fn known_prompt(value : String) -> Bool {
  value == "none" ||
  value == "login" ||
  value == "consent" ||
  value == "select_account"
}

///|
/// Report an error for a request whose client and redirect_uri are trusted but whose
/// authorization parameters could not be parsed — a malformed request object, for
/// example. Upstream answers `invalid_request_object` through the client's
/// registered redirect_uri (lib/shared/authorization_error_handler.js), and this is
/// the entry a host uses to do the same. `None` means the client or the redirect
/// could not be trusted, so the caller must answer locally.
pub fn Provider::trusted_error_response(
  self : Provider,
  request : AuthorizationRequest,
  error : String,
) -> AuthorizationResponse? {
  match self.validate_client_and_redirect(request) {
    Err(_) => None
    // The host renders the response (including sealing it for a JARM client), the
    // same way it renders every other authorization response.
    Ok(trusted) => Some(trusted.error_response(error))
  }
}

///|
/// The client-facing error response for a request that passed the first phase.
/// A malformed request must not dictate where its own error is delivered, so the
/// mode is re-resolved and falls back to this response type's default.
fn AuthorizedClient::error_response(
  self : AuthorizedClient,
  error : String,
) -> AuthorizationResponse {
  let parameters : Array[(String, String)] = [("error", error)]
  if self.state is Some(state) {
    parameters.push(("state", state))
  }
  let status = if error == "server_error" { 500 } else { 400 }
  {
    redirect_uri: self.redirect_uri,
    parameters,
    mode: self.error_mode(),
    status,
  }
}

///|
/// Whether the client asked for a JARM response, so a rejection can keep that
/// channel instead of silently downgrading it.
fn AuthorizedClient::wants_jwt(self : AuthorizedClient) -> Bool {
  match self.response_mode {
    Some("jwt") => true
    Some(mode) => jwt_response_mode(mode)
    None => false
  }
}

///|
fn AuthorizedClient::error_mode(self : AuthorizedClient) -> String {
  let spec = match parse_response_type(self.response_type) {
    Some(spec) => spec
    None =>
      return if self.wants_jwt() {
        response_mode_query_jwt
      } else {
        response_mode_query
      }
  }
  match
    resolve_response_mode(
      self.response_mode,
      spec,
      web_message_enabled=self.web_message_enabled,
      custom_modes=self.custom_response_modes,
    ) {
    Some(mode) => mode
    None =>
      // The requested mode is illegal for this response type: fall back to the
      // default, keeping the client's JARM expectation when it asked for one.
      if self.wants_jwt() {
        if spec.id_token || spec.token {
          response_mode_fragment_jwt
        } else {
          response_mode_query_jwt
        }
      } else if spec.id_token || spec.token {
        response_mode_fragment
      } else {
        response_mode_query
      }
  }
}
