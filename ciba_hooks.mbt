///|
pub(all) struct CibaContext {
  client : Client
  parameters : Map[String, Json]
  account_id : String?
  auth_req_id : String?
}

///|
pub type CibaHintResolver = async (CibaContext, String, String) -> Result[
  String?,
  OAuthError,
]

///|
pub type CibaValidator = async (CibaContext) -> Result[Unit, OAuthError]

///|
pub type CibaTrigger = async (CibaContext, Account) -> Result[Unit, OAuthError]

///|
pub type CibaNotifier = async (String, String, Json) -> Result[Unit, OAuthError]

///|
/// Host boundaries for account identification, request policy, device delivery,
/// and client notification. Callbacks run before their corresponding protocol
/// response completes; their failures propagate as OAuth errors.
pub struct CibaHooks {
  priv resolve_hint : CibaHintResolver?
  priv validate : CibaValidator?
  priv verify_user_code : CibaValidator?
  priv trigger : CibaTrigger?
  priv notify : CibaNotifier?
}

///|
pub fn CibaHooks::new(
  resolve_hint~ : CibaHintResolver? = None,
  validate~ : CibaValidator? = None,
  verify_user_code~ : CibaValidator? = None,
  trigger~ : CibaTrigger? = None,
  notify~ : CibaNotifier? = None,
) -> CibaHooks {
  { resolve_hint, validate, verify_user_code, trigger, notify, }
}

///|
pub fn AuthorizationServer::set_ciba_hooks(
  self : AuthorizationServer,
  hooks : CibaHooks,
) -> Unit {
  self.ciba_hooks = Some(hooks)
}

///|
fn default_binding_message(value : String?) -> Bool {
  match value {
    None => true
    Some(value) =>
      value.length() >= 1 &&
      value.length() <= 20 &&
      value
      .iter()
      .all(c => {
        (c >= 'a' && c <= 'z') ||
        (c >= 'A' && c <= 'Z') ||
        (c >= '0' && c <= '9') ||
        "-._+/!?#".contains(c.to_string())
      })
  }
}

///|
pub async fn AuthorizationServer::backchannel_authenticate_async(
  self : AuthorizationServer,
  client_id : String,
  scope : String?,
  login_hint~ : String? = None,
  login_hint_token~ : String? = None,
  id_token_hint~ : String? = None,
  binding_message~ : String? = None,
  requested_expiry~ : Int64? = None,
  client_notification_token~ : String? = None,
  request_context~ : String? = None,
  user_code~ : String? = None,
  nonce~ : String? = None,
  claims~ : String? = None,
  authorization_details~ : Array[Json] = [],
  resources~ : Array[String] = [],
) -> Result[Json, OAuthError] {
  let client = match self.provider.client(client_id) {
    Some(client) => client
    None => return Err(oauth_error("invalid_client", "Unknown client"))
  }
  guard self.provider.features().ciba() else {
    return Err(
      oauth_error("invalid_request", "Backchannel authentication is disabled"),
    )
  }
  guard client.grant_types.contains(grant_type_ciba) else {
    return Err(
      oauth_error("invalid_request", "CIBA is not allowed for this client"),
    )
  }
  guard scope is Some(scope) && !scope.is_empty() else {
    return Err(oauth_error("invalid_request", "scope is required"))
  }
  let scope = Some(scope)
  let hints : Array[(String, String)] = []
  for
    (name, value) in [
      ("login_hint", login_hint),
      ("login_hint_token", login_hint_token),
      ("id_token_hint", id_token_hint),
    ] {
    if value is Some(value) && !value.is_empty() {
      hints.push((name, value))
    }
  }
  guard hints.length() == 1 && !hints[0].1.is_empty() else {
    return Err(
      oauth_error(
        "invalid_request", "Exactly one non-empty account hint must be provided",
      ),
    )
  }
  let parameters : Map[String, Json] = Map([])
  for
    (name, value) in [
      ("scope", scope),
      ("binding_message", binding_message),
      ("request_context", request_context),
      ("user_code", user_code),
      ("nonce", nonce),
      ("claims", claims),
    ] {
    if value is Some(value) {
      parameters[name] = Json::string(value)
    }
  }
  if !authorization_details.is_empty() {
    parameters["authorization_details"] = Json::array(authorization_details)
  }
  parameters[hints[0].0] = Json::string(hints[0].1)
  let context : CibaContext = {
    client,
    parameters,
    account_id: None,
    auth_req_id: None,
  }
  let hooks = self.ciba_hooks.unwrap_or(CibaHooks::new())
  if hooks.validate is Some(validate) {
    match validate(context) {
      Ok(_) => ()
      Err(error) => return Err(error)
    }
  } else {
    guard default_binding_message(binding_message) else {
      return Err(
        oauth_error(
          "invalid_binding_message", "binding_message must use 1 to 20 basic characters",
        ),
      )
    }
    if request_context is Some(_) {
      return Err(
        oauth_error(
          "invalid_request", "Request context and user code need a configured policy validator",
        ),
      )
    }
  }
  let account_id = match hooks.resolve_hint {
    Some(resolve) =>
      match resolve(context, hints[0].0, hints[0].1) {
        Ok(id) => id
        Err(error) => return Err(error)
      }
    None if hints[0].0 == "login_hint" => {
      let matched = match self.accounts.account_async(hints[0].1) {
        Ok(account) => account
        Err(reason) => return Err(oauth_error("server_error", reason))
      }
      match matched {
        Some(account) => Some(account.subject)
        None =>
          self.accounts
          .resolve_login_hint(hints[0].1)
          .map(account => account.subject)
      }
    }
    None => None
  }
  let account = match account_id {
    Some(id) =>
      match self.accounts.account_async(id) {
        Ok(account) => account
        Err(reason) => return Err(oauth_error("server_error", reason))
      }
    None => None
  }
  guard account is Some(account) else {
    return Err(
      oauth_error(
        "unknown_user_id", "No account could be identified from the supplied hint",
      ),
    )
  }
  match hooks.verify_user_code {
    Some(verify) =>
      match verify({ ..context, account_id: Some(account.subject), }) {
        Ok(_) => ()
        Err(error) => return Err(error)
      }
    None if client.ciba.user_code_parameter || user_code is Some(_) =>
      return Err(
        oauth_error("invalid_request", "Configure a CIBA user-code verifier"),
      )
    None => ()
  }
  let trigger = match hooks.trigger {
    Some(trigger) => trigger
    None =>
      return Err(
        oauth_error(
          "server_error", "Configure a CIBA authentication-device trigger",
        ),
      )
  }
  let document = match
    self.backchannel_authenticate(
      client_id,
      scope,
      login_hint=Some(account.subject),
      binding_message~,
      requested_expiry~,
      client_notification_token~,
      nonce~,
      claims~,
      authorization_details~,
      resources~,
    ) {
    Ok(document) => document
    Err(error) => return Err(error)
  }
  guard document is { "auth_req_id": String(id), .. } else {
    return Err(
      oauth_error("server_error", "Missing backchannel request identifier"),
    )
  }
  if (self.store.get)(ciba_key(id)) is Some(Object(record)) {
    record["account_id"] = Json::string(account.subject)
    (self.store.put)(ciba_key(id), Json::object(record))
  }
  match
    trigger(
      { ..context, account_id: Some(account.subject), auth_req_id: Some(id), },
      account,
    ) {
    Ok(_) =>
      match self.mirror_ciba_request(id) {
        Ok(_) => ()
        Err(reason) => {
          (self.store.delete)(ciba_key(id))
          return Err(oauth_error("server_error", reason))
        }
      }
    Err(error) => {
      (self.store.delete)(ciba_key(id))
      return Err(error)
    }
  }

  guard document is { "expires_in": expires_in, .. } else {
    return Err(
      oauth_error("server_error", "Missing backchannel request expiry"),
    )
  }
  Ok({ "auth_req_id": Json::string(id), "expires_in": expires_in })
}

///|
pub async fn AuthorizationServer::deliver_ciba_notification(
  self : AuthorizationServer,
  auth_req_id : String,
) -> Result[Bool, OAuthError] {
  let key = store_key("ciba_notification", auth_req_id)
  if self.ciba_notifying.contains(key) {
    return Ok(false)
  }
  self.ciba_notifying[key] = true
  defer self.ciba_notifying.remove(key)
  let record = (self.store.get)(key)
  guard record
    is Some(
      {
        "endpoint": String(endpoint),
        "token": String(token),
        "body": body,
        "expires": Number(expires, ..),
        ..
      },
    ) else {
    return Ok(false)
  }
  if expires.to_int64() <= (self.clock)() {
    (self.store.delete)(key)
    return Ok(false)
  }
  let notify = match self.ciba_hooks {
    Some({ notify: Some(notify), .. }) => notify
    _ =>
      return Err(
        oauth_error(
          "server_error", "CIBA notification transport is not configured",
        ),
      )
  }
  match notify(endpoint, token, body) {
    Ok(_) => {
      (self.store.delete)(key)
      self.tell("backchannel.notification_success")
      Ok(true)
    }
    Err(error) => {
      if record is Some(Object(fields)) {
        let attempts = match fields.get("attempts") {
          Some(Number(n, ..)) => n.to_int()
          _ => 0
        }
        fields["attempts"] = Json::number((attempts + 1).to_double())
        let delay = [2L, 4L, 8L, 16L, 32L, 60L][if attempts < 5 {
            attempts
          } else {
            5
          }]
        fields["next_attempt"] = Json::number(
          ((self.clock)() + delay).to_double(),
        )
        (self.store.put)(key, Json::object(fields))
      }
      self.tell("backchannel.notification_error")
      Err(error)
    }
  }
}

///|
/// Retry due notifications in bounded batches. The host persists the updated
/// store after this call; each notification retains its original expiry.
pub async fn AuthorizationServer::retry_ciba_notifications(
  self : AuthorizationServer,
  limit~ : Int32 = 16,
) -> Int32 {
  let mut processed = 0
  for key in (self.store.list)("ciba_notification") {
    if processed >= limit {
      break
    }
    let next = match (self.store.get)(key) {
      Some({ "next_attempt": Number(n, ..), .. }) => n.to_int64()
      _ => 0L
    }
    if next > (self.clock)() {
      continue
    }
    let id = key["ciba_notification:".length():].to_owned()
    self.deliver_ciba_notification(id) |> ignore
    processed += 1
  }
  processed
}

///|
pub async fn AuthorizationServer::ciba_approve_async(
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
  // When a BackchannelAuthenticationRequest adapter is configured it is the
  // authority for the request record: an externally deleted or consumed request
  // cannot be approved, and a request created by another engine sharing the
  // adapter is restored into the local store before the synchronous decision.
  match self.adapter_for(adapter_model_backchannel_authentication_request) {
    Some(adapter) =>
      match (adapter.find)(auth_req_id) {
        Err(reason) => return Err(oauth_error("server_error", reason))
        Ok(None) => {
          (self.store.delete)(ciba_key(auth_req_id))
          return Err(
            oauth_error(
              "expired_token", "Unknown backchannel authentication request",
            ),
          )
        }
        Ok(Some(payload)) =>
          if adapter_payload_consumed(payload) ||
            !self.hydrate_local_ciba(auth_req_id, payload) {
            (self.store.delete)(ciba_key(auth_req_id))
            return Err(
              oauth_error(
                "expired_token", "Unknown backchannel authentication request",
              ),
            )
          }
      }
    None => ()
  }
  let expires = match (self.store.get)(ciba_key(auth_req_id)) {
    Some({ "expires": Number(expires, ..), .. }) => expires
    _ => return Err(oauth_error("expired_token", "Unknown backchannel request"))
  }
  defer self.clear_account_claims_cache()
  // Push delivery issues tokens synchronously inside `ciba_approve`, so resolve
  // async account claims for the approving subject beforehand.
  match (self.store.get)(ciba_key(auth_req_id)) {
    Some(record) =>
      match ciba_restore(record) {
        Some(request) =>
          if request.delivery == "push" {
            match
              self.prefetch_account_claims_async(
                subject,
                request.scopes.copy(),
                client_id=Some(request.client_id),
                requested=request.claims,
              ) {
              Ok(_) => ()
              Err(reason) => return Err(oauth_error("server_error", reason))
            }
          }
        None => ()
      }
    None => ()
  }
  let delivery = match
    self.ciba_approve(
      auth_req_id,
      subject,
      auth_time,
      consent~,
      acr~,
      amr~,
      session_uid~,
      rar~,
      scopes~,
      resources~,
    ) {
    Ok(delivery) => delivery
    Err(error) => return Err(error)
  }
  match self.mirror_ciba_request(auth_req_id) {
    Ok(_) => ()
    Err(reason) => return Err(oauth_error("server_error", reason))
  }
  let (endpoint, token, body) = match delivery {
    PollOnly => return Ok(delivery)
    Ping(endpoint, token) =>
      (
        endpoint,
        token,
        Json::object({ "auth_req_id": Json::string(auth_req_id) }),
      )
    Push(endpoint, token, body) => (endpoint, token, body)
  }
  (self.store.put)(store_key("ciba_notification", auth_req_id), {
    "endpoint": Json::string(endpoint),
    "token": Json::string(token),
    "body": body,
    "expires": Json::number(expires),
  })
  match self.deliver_ciba_notification(auth_req_id) {
    Ok(_) => Ok(delivery)
    Err(error) => Err(error)
  }
}
