///|
/// Provider access to the injected async adapter factory.
pub fn Provider::adapter_factory(self : Provider) -> AdapterFactory? {
  self.adapter_factory
}

///|
pub fn Provider::adapter(self : Provider, model : String) -> AsyncAdapter? {
  match self.adapter_factory {
    Some(factory) => Some(factory(model))
    None => None
  }
}

///|
fn AuthorizationServer::adapter_for(
  self : AuthorizationServer,
  model : String,
) -> AsyncAdapter? {
  self.provider.adapter(model)
}

///|
fn adapter_ttl_seconds(expires : Int64, now : Int64) -> Int32 {
  let remaining = expires - now
  if remaining <= 0L {
    0
  } else if remaining > 2147483647L {
    2147483647
  } else {
    remaining.to_int()
  }
}

///|
fn adapter_record_ttl(record : Json, now : Int64) -> Int32? {
  match record {
    Object(fields) =>
      match fields.get("expires") {
        Some(Number(value, ..)) =>
          Some(adapter_ttl_seconds(value.to_int64(), now))
        _ => None
      }
    _ => None
  }
}

///|
/// Persist a newly opened session through the Session adapter when one is
/// configured, so the host login flow actually awaits the adapter.
pub async fn AuthorizationServer::save_session_adapter(
  self : AuthorizationServer,
  sid : String,
) -> Result[Unit, String] {
  let adapter = match self.adapter_for(adapter_model_session) {
    Some(adapter) => adapter
    None => return Ok(())
  }
  let session = match self.session(sid) {
    Some(session) => session
    None => return Ok(())
  }
  let expires_in = adapter_ttl_seconds(session.expires, (self.clock)())
  (adapter.upsert)(session.sid, session_entry(session), Some(expires_in))
}

///|
/// Session lookup/touch through the Session adapter when configured, keeping
/// the existing synchronous session state as the protocol authority.
pub async fn AuthorizationServer::touch_session_adapter(
  self : AuthorizationServer,
  sid : String,
) -> Result[Session?, String] {
  let adapter = match self.adapter_for(adapter_model_session) {
    Some(adapter) => adapter
    None => return Ok(self.touch_session(sid))
  }
  let payload = match (adapter.find)(sid) {
    Err(reason) => return Err(reason)
    Ok(None) => {
      // The adapter is the authority: an externally deleted session is gone
      // and must not be resurrected from the local snapshot.
      self.purge_local_session(sid)
      return Ok(None)
    }
    Ok(Some(payload)) => payload
  }
  let restored = match session_restore(payload) {
    Some(session) if session.expires > (self.clock)() => session
    _ => {
      self.purge_local_session(sid)
      return Ok(None)
    }
  }
  // Prefer the local working copy when both exist (it may carry newer
  // per-client authorization state not yet mirrored); otherwise adopt the
  // adapter record so a fresh engine sharing the adapter sees the session.
  let base = match self.session(sid) {
    Some(current) => current
    None => {
      self.session_save(restored)
      restored
    }
  }
  let expires = (self.clock)() + self.ttl_of("Session")
  let touched = { ..base, expires, touched: false, }
  self.session_save(touched)
  let expires_in = adapter_ttl_seconds(touched.expires, (self.clock)())
  match
    (adapter.upsert)(touched.sid, session_entry(touched), Some(expires_in)) {
    Ok(_) => Ok(Some(touched))
    Err(reason) => Err(reason)
  }
}

///|
/// Mirror an issued authorization code into the AuthorizationCode adapter.
pub async fn AuthorizationServer::mirror_authorization_code(
  self : AuthorizationServer,
  code : String,
) -> Result[Unit, String] {
  let adapter = match self.adapter_for(adapter_model_authorization_code) {
    Some(adapter) => adapter
    None => return Ok(())
  }
  let record = match (self.store.get)(store_key("codes", code)) {
    Some(record) => record
    None => return Ok(())
  }
  let expires_in = adapter_record_ttl(record, (self.clock)())
  let payload = adapter_payload_field(
    record,
    "grantId",
    self.bound_grant("codes", code),
  )
  (adapter.upsert)(code, payload, expires_in)
}

///|
/// Mirror an issued access token into the AccessToken adapter.
pub async fn AuthorizationServer::mirror_access_token(
  self : AuthorizationServer,
  token : String,
) -> Result[Unit, String] {
  let adapter = match self.adapter_for(adapter_model_access_token) {
    Some(adapter) => adapter
    None => return Ok(())
  }
  let record = match (self.store.get)(store_key("access", token)) {
    Some(record) => record
    None => return Ok(())
  }
  let expires_in = adapter_record_ttl(record, (self.clock)())
  let payload = adapter_payload_field(
    record,
    "grantId",
    self.bound_grant("access", token),
  )
  (adapter.upsert)(token, payload, expires_in)
}

///|
/// Mirror an issued refresh token into the RefreshToken adapter.
pub async fn AuthorizationServer::mirror_refresh_token(
  self : AuthorizationServer,
  token : String,
) -> Result[Unit, String] {
  let adapter = match self.adapter_for(adapter_model_refresh_token) {
    Some(adapter) => adapter
    None => return Ok(())
  }
  let record = match (self.store.get)(store_key("refresh", token)) {
    Some(record) => record
    None => return Ok(())
  }
  let expires_in = adapter_record_ttl(record, (self.clock)())
  let payload = adapter_payload_field(
    record,
    "grantId",
    self.bound_grant("refresh", token),
  )
  (adapter.upsert)(token, payload, expires_in)
}

///|
/// Mirror every token in a token-endpoint response object.
pub async fn AuthorizationServer::mirror_tokens_adapter(
  self : AuthorizationServer,
  tokens : Json,
) -> Result[Unit, String] {
  match tokens {
    Object(fields) => {
      match fields.get("access_token") {
        Some(String(token)) =>
          match self.mirror_access_token(token) {
            Ok(_) => ()
            Err(reason) => return Err(reason)
          }
        _ => ()
      }
      match fields.get("refresh_token") {
        Some(String(token)) =>
          match self.mirror_refresh_token(token) {
            Ok(_) => ()
            Err(reason) => return Err(reason)
          }
        _ => ()
      }
    }
    _ => ()
  }
  Ok(())
}

///|
/// Mirror codes and front-channel access tokens from an authorization response.
pub async fn AuthorizationServer::mirror_authorization_response(
  self : AuthorizationServer,
  response : AuthorizationResponse,
) -> Result[Unit, String] {
  match response.parameter("code") {
    Some(code) =>
      match self.mirror_authorization_code(code) {
        Ok(_) => ()
        Err(reason) => return Err(reason)
      }
    None => ()
  }
  match response.parameter("access_token") {
    Some(token) =>
      match self.mirror_access_token(token) {
        Ok(_) => ()
        Err(reason) => return Err(reason)
      }
    None => ()
  }
  Ok(())
}

///|
fn adapter_payload_consumed(payload : Json) -> Bool {
  match payload {
    Object(fields) =>
      match fields.get("consumed") {
        Some(Null) | None => false
        _ => true
      }
    _ => false
  }
}

///|
/// Consume an authorization code through the async adapter when configured.
/// The adapter marks consumption atomically before the synchronous engine takes
/// the code, so concurrent requests cannot both redeem it, and backend errors
/// propagate as `Err`.
pub async fn AuthorizationServer::consume_code_adapter(
  self : AuthorizationServer,
  code : String,
) -> Result[CodeTicket?, String] {
  let adapter = match self.adapter_for(adapter_model_authorization_code) {
    Some(adapter) => adapter
    None => return Ok(self.consume(code))
  }
  guard self.bound_grant_alive("codes", code) else {
    self.purge_local_code(code)
    return Ok(None)
  }
  let payload = match (adapter.find)(code) {
    Err(reason) => return Err(reason)
    Ok(None) => {
      self.purge_local_code(code)
      return Ok(None)
    }
    Ok(Some(payload)) =>
      if adapter_payload_consumed(payload) {
        self.purge_local_code(code)
        return Ok(None)
      } else {
        payload
      }
  }
  match (adapter.consume)(code) {
    Ok(_) => ()
    Err(reason) =>
      if reason == "already consumed" {
        self.purge_local_code(code)
        return Ok(None)
      } else {
        return Err(reason)
      }
  }
  self.purge_local_code(code)
  // The adapter payload is the grant snapshot; rebuild the ticket from it so a
  // fresh engine sharing the adapter can redeem a code it never stored locally.
  match grant_restore(payload) {
    Some(grant) => {
      self.tell("authorization_code.consumed", data={
        "client_id": Json::string(grant.request.client_id),
        "subject": Json::string(grant.subject),
      })
      Ok(Some(grant.ticket(code)))
    }
    None => Ok(None)
  }
}

///|
/// Gate a refresh token through the RefreshToken adapter when configured.
/// `Ok(false)` means the token is unknown or was already consumed; the host
/// turns that into `invalid_grant`. Backend failures propagate as `Err`.
pub async fn AuthorizationServer::check_refresh_adapter(
  self : AuthorizationServer,
  token : String,
) -> Result[Bool, String] {
  let adapter = match self.adapter_for(adapter_model_refresh_token) {
    Some(adapter) => adapter
    None => return Ok(true)
  }
  let payload = match (adapter.find)(token) {
    Err(reason) => return Err(reason)
    Ok(None) => {
      self.purge_local_refresh(token)
      return Ok(false)
    }
    Ok(Some(payload)) =>
      if adapter_payload_consumed(payload) {
        self.purge_local_refresh(token)
        return Ok(false)
      } else {
        payload
      }
  }
  // Hydrate the local refresh record from the authoritative adapter payload so
  // cross-engine refreshes can proceed after the one-time adapter consume.
  match refresh_restore(payload) {
    Some(_) => (self.store.put)(store_key("refresh", token), payload)
    None => {
      self.purge_local_refresh(token)
      return Ok(false)
    }
  }
  match (adapter.consume)(token) {
    Ok(_) => Ok(true)
    Err(reason) =>
      if reason == "already consumed" {
        self.purge_local_refresh(token)
        Ok(false)
      } else {
        Err(reason)
      }
  }
}

///|
fn adapter_payload_field(
  payload : Json,
  field : String,
  value : String?,
) -> Json {
  match payload {
    Object(fields) => {
      let out : Map[String, Json] = Map([])
      for (name, item) in fields {
        out[name] = item
      }
      match value {
        Some(value) => out[field] = Json::string(value)
        None => ()
      }
      Json::object(out)
    }
    other => other
  }
}

///|
async fn AuthorizationServer::adapter_destroy_record(
  self : AuthorizationServer,
  model : String,
  id : String,
) -> Result[Unit, String] {
  match self.adapter_for(model) {
    Some(adapter) => (adapter.destroy)(id)
    None => Ok(())
  }
}

///|
/// Mirror an interaction record into the Interaction adapter (or remove the
/// adapter record once the synchronous store no longer has it).
pub async fn AuthorizationServer::mirror_interaction(
  self : AuthorizationServer,
  id : String,
) -> Result[Unit, String] {
  let adapter = match self.adapter_for(adapter_model_interaction) {
    Some(adapter) => adapter
    None => return Ok(())
  }
  match (self.store.get)(store_key("interaction", id)) {
    Some(record) => {
      let expires_in = adapter_record_ttl(record, (self.clock)())
      (adapter.upsert)(id, record, expires_in)
    }
    None => (adapter.destroy)(id)
  }
}

///|
/// Mirror the current CIBA request record.
pub async fn AuthorizationServer::mirror_ciba_request(
  self : AuthorizationServer,
  id : String,
) -> Result[Unit, String] {
  let adapter = match
    self.adapter_for(adapter_model_backchannel_authentication_request) {
    Some(adapter) => adapter
    None => return Ok(())
  }
  match (self.store.get)(ciba_key(id)) {
    Some(record) => {
      let expires_in = adapter_record_ttl(record, (self.clock)())
      (adapter.upsert)(id, record, expires_in)
    }
    None => (adapter.destroy)(id)
  }
}

///|
/// Consume and remove a completed CIBA request through the adapter and mirror
/// the issued tokens.
pub async fn AuthorizationServer::finish_ciba_token_adapter(
  self : AuthorizationServer,
  id : String,
  tokens : Json,
) -> Result[Unit, String] {
  match self.adapter_for(adapter_model_backchannel_authentication_request) {
    Some(adapter) => {
      match (adapter.consume)(id) {
        Ok(_) => ()
        Err(reason) => return Err(reason)
      }
      match (adapter.destroy)(id) {
        Ok(_) => ()
        Err(reason) => return Err(reason)
      }
    }
    None => ()
  }
  self.mirror_tokens_adapter(tokens)
}

///|
/// Start a device authorization and mirror the DeviceCode record (including the
/// `userCode` index field) through the async adapter when configured.
pub async fn AuthorizationServer::device_authorize_adapter(
  self : AuthorizationServer,
  client_id : String,
  scope : String?,
  resources~ : Array[String] = [],
) -> Result[Json, OAuthError] {
  let document = match self.device_authorize(client_id, scope, resources~) {
    Ok(document) => document
    Err(error) => return Err(error)
  }
  match self.adapter_for(adapter_model_device_code) {
    Some(adapter) => {
      let (device_code, user_code) = match document {
        {
          "device_code": String(device_code),
          "user_code": String(user_code),
          ..
        } => (device_code, user_code)
        _ => return Ok(document)
      }
      let record = match (self.store.get)(device_key(device_code)) {
        Some(record) => record
        None => return Ok(document)
      }
      let payload = adapter_payload_field(
        adapter_payload_field(record, "userCode", Some(user_code)),
        "device_code",
        Some(device_code),
      )
      let expires_in = adapter_record_ttl(record, (self.clock)())
      match (adapter.upsert)(device_code, payload, expires_in) {
        Ok(_) => Ok(document)
        Err(reason) => Err(oauth_error("server_error", reason))
      }
    }
    None => Ok(document)
  }
}

///|
/// Look up a user code through the DeviceCode adapter when configured.
pub async fn AuthorizationServer::device_info_adapter(
  self : AuthorizationServer,
  user_code : String,
) -> Result[DeviceAuthorization?, String] {
  let adapter = match self.adapter_for(adapter_model_device_code) {
    Some(adapter) => adapter
    None => return Ok(self.device_info(user_code))
  }
  let normalized = normalize_user_code(user_code)
  let payload = match (adapter.find_by_user_code)(normalized) {
    Err(reason) => return Err(reason)
    Ok(None) => {
      self.purge_local_device_by_user_code(user_code)
      return Ok(None)
    }
    Ok(Some(payload)) => payload
  }
  let grant = match device_restore(payload) {
    Some(grant) if grant.expires > (self.clock)() => grant
    _ => {
      self.purge_local_device_by_user_code(user_code)
      return Ok(None)
    }
  }
  match adapter_payload_string(payload, "device_code") {
    Some(device_code) => ignore(self.hydrate_local_device(device_code, payload))
    None => ()
  }
  Ok(
    Some({
      client_id: grant.client_id,
      user_code: grant.user_code,
      scopes: grant.scopes.copy(),
      status: grant.status,
      expires: grant.expires,
    }),
  )
}

///|
/// Approve a device request and mirror the updated DeviceCode record.
pub async fn AuthorizationServer::device_approve_adapter(
  self : AuthorizationServer,
  user_code : String,
  subject : String,
  auth_time : Int64,
  consent~ : Bool,
) -> Result[Unit, OAuthError] {
  match self.adapter_for(adapter_model_device_code) {
    Some(adapter) => {
      let normalized = normalize_user_code(user_code)
      match (adapter.find_by_user_code)(normalized) {
        Err(reason) => return Err(oauth_error("server_error", reason))
        Ok(None) => {
          self.purge_local_device_by_user_code(user_code)
          return Err(
            oauth_error("expired_token", "Unknown or expired user code"),
          )
        }
        Ok(Some(payload)) =>
          match adapter_payload_string(payload, "device_code") {
            Some(device_code) =>
              if !self.hydrate_local_device(device_code, payload) {
                self.purge_local_device_by_user_code(user_code)
                return Err(
                  oauth_error("expired_token", "Unknown or expired user code"),
                )
              }
            None => ()
          }
      }
    }
    None => ()
  }
  let result = self.device_approve(user_code, subject, auth_time, consent~)
  match result {
    Err(error) => return Err(error)
    Ok(_) => ()
  }
  match self.adapter_for(adapter_model_device_code) {
    Some(adapter) =>
      match self.device_by_user_code(user_code) {
        Some((device_code, grant)) => {
          let record = device_entry(grant)
          let payload = adapter_payload_field(
            adapter_payload_field(record, "userCode", Some(grant.user_code)),
            "device_code",
            Some(device_code),
          )
          let expires_in = adapter_record_ttl(record, (self.clock)())
          match (adapter.upsert)(device_code, payload, expires_in) {
            Ok(_) => Ok(())
            Err(reason) => Err(oauth_error("server_error", reason))
          }
        }
        None => Ok(())
      }
    None => Ok(())
  }
}

///|
/// Consume/clean a device code through the adapter and mirror issued tokens.
pub async fn AuthorizationServer::finish_device_token_adapter(
  self : AuthorizationServer,
  device_code : String,
  tokens : Json,
) -> Result[Unit, String] {
  match self.adapter_for(adapter_model_device_code) {
    Some(adapter) => {
      match (adapter.consume)(device_code) {
        Ok(_) => ()
        Err(reason) => return Err(reason)
      }
      match (adapter.destroy)(device_code) {
        Ok(_) => ()
        Err(reason) => return Err(reason)
      }
    }
    None => ()
  }
  self.mirror_tokens_adapter(tokens)
}

///|
/// Store a pushed authorization request and mirror the PushedAuthorizationRequest
/// adapter record when configured.
pub async fn AuthorizationServer::push_authorization_adapter(
  self : AuthorizationServer,
  request : AuthorizationRequest,
  client_id : String,
  request_object~ : Bool = false,
) -> Result[Json, OAuthError] {
  let document = match
    self.push_authorization(request, client_id, request_object~) {
    Ok(document) => document
    Err(error) => return Err(error)
  }
  match self.adapter_for(adapter_model_pushed_authorization_request) {
    Some(adapter) => {
      let request_uri = match document {
        { "request_uri": String(uri), .. } => uri
        _ => return Ok(document)
      }
      let prefix = par_prefix()
      let id = if request_uri.has_prefix(prefix) {
        request_uri[prefix.length():].to_owned()
      } else {
        return Ok(document)
      }
      let record = match (self.store.get)(store_key("par", id)) {
        Some(record) => record
        None => return Ok(document)
      }
      let expires_in = adapter_record_ttl(record, (self.clock)())
      match (adapter.upsert)(id, record, expires_in) {
        Ok(_) => Ok(document)
        Err(reason) => Err(oauth_error("server_error", reason))
      }
    }
    None => Ok(document)
  }
}

///|
/// Consume a pushed authorization request through the async adapter before the
/// synchronous one-time store deletion, then remove the adapter record.
pub async fn AuthorizationServer::consume_pushed_authorization_adapter(
  self : AuthorizationServer,
  request_uri : String,
  client_id : String?,
) -> Result[AuthorizationRequest, OAuthError] {
  let adapter = match
    self.adapter_for(adapter_model_pushed_authorization_request) {
    Some(adapter) => adapter
    None => return self.consume_pushed_authorization(request_uri, client_id)
  }
  let prefix = par_prefix()
  if !request_uri.has_prefix(prefix) {
    return Err(oauth_error("invalid_request", "Unknown request_uri"))
  }
  let id = request_uri[prefix.length():].to_owned()
  let payload = match (adapter.find)(id) {
    Err(reason) => return Err(oauth_error("server_error", reason))
    Ok(None) => {
      (self.store.delete)(store_key("par", id))
      return Err(oauth_error("invalid_request", "Unknown request_uri"))
    }
    Ok(Some(payload)) =>
      if adapter_payload_consumed(payload) {
        (self.store.delete)(store_key("par", id))
        return Err(oauth_error("invalid_request", "Unknown request_uri"))
      } else {
        payload
      }
  }
  let entry = match pushed_authorization_restore(payload) {
    Some(entry) => entry
    None => {
      ignore((adapter.destroy)(id))
      (self.store.delete)(store_key("par", id))
      return Err(oauth_error("invalid_request", "Malformed request_uri"))
    }
  }
  if entry.expires <= (self.clock)() {
    ignore((adapter.destroy)(id))
    (self.store.delete)(store_key("par", id))
    return Err(oauth_error("invalid_request", "Expired request_uri"))
  }
  if client_id is Some(expected) && expected != entry.client_id {
    return Err(
      oauth_error("invalid_request", "request_uri was issued to another client"),
    )
  }
  match (adapter.consume)(id) {
    Ok(_) => ()
    Err(reason) =>
      if reason == "already consumed" {
        (self.store.delete)(store_key("par", id))
        return Err(oauth_error("invalid_request", "Unknown request_uri"))
      } else {
        return Err(oauth_error("server_error", reason))
      }
  }
  (self.store.delete)(store_key("par", id))
  self.tell("pushed_authorization_request.consumed", data={
    "client_id": Json::string(entry.client_id),
  })
  match (adapter.destroy)(id) {
    Ok(_) => Ok(entry.request)
    Err(reason) => Err(oauth_error("server_error", reason))
  }
}

///|
/// Save an initial access token and mirror it through the adapter when present.
pub async fn AuthorizationServer::save_initial_access_token_async(
  self : AuthorizationServer,
  policies~ : Array[String]? = None,
  ttl~ : Int64? = None,
) -> Result[InitialAccessToken, String] {
  let token = match self.save_initial_access_token(policies~, ttl~) {
    Ok(token) => token
    Err(reason) => return Err(reason)
  }
  match self.adapter_for(adapter_model_initial_access_token) {
    Some(adapter) =>
      match
        (adapter.upsert)(
          token.token,
          initial_access_token_entry(token),
          Some(adapter_ttl_seconds(token.expires, (self.clock)())),
        ) {
        Ok(_) => Ok(token)
        Err(reason) => Err(reason)
      }
    None => Ok(token)
  }
}

///|
/// Find an initial access token through the async adapter when configured, then
/// validate its policies/expiry with the synchronous model.
pub async fn AuthorizationServer::find_initial_access_token_async(
  self : AuthorizationServer,
  token : String,
  ignore_expiration~ : Bool = false,
) -> Result[InitialAccessToken?, String] {
  match self.adapter_for(adapter_model_initial_access_token) {
    Some(adapter) => {
      match (adapter.find)(token) {
        Err(reason) => return Err(reason)
        Ok(None) => {
          (self.store.delete)(store_key("initial_access", token))
          return Ok(None)
        }
        Ok(Some(payload)) =>
          (self.store.put)(store_key("initial_access", token), payload)
      }
      self.find_initial_access_token(token, ignore_expiration~)
    }
    None => self.find_initial_access_token(token, ignore_expiration~)
  }
}

///|
pub async fn AuthorizationServer::destroy_initial_access_token_async(
  self : AuthorizationServer,
  token : String,
) -> Result[Bool, String] {
  let existed = self.destroy_initial_access_token(token)
  match self.adapter_for(adapter_model_initial_access_token) {
    Some(adapter) =>
      match (adapter.destroy)(token) {
        Ok(_) => Ok(existed)
        Err(reason) => Err(reason)
      }
    None => Ok(existed)
  }
}

///|
async fn AuthorizationServer::mirror_session_adapter_record(
  self : AuthorizationServer,
  session : Session,
) -> Result[Unit, String] {
  match self.adapter_for(adapter_model_session) {
    Some(adapter) => {
      let expires_in = adapter_ttl_seconds(session.expires, (self.clock)())
      (adapter.upsert)(session.sid, session_entry(session), Some(expires_in))
    }
    None => Ok(())
  }
}

///|
/// Close a session through the adapter path: remove its Session adapter record
/// and, when session-bound tokens are enabled, revoke each authorization's grant
/// through every token adapter's `revokeByGrantId`.
pub async fn AuthorizationServer::close_session_adapter(
  self : AuthorizationServer,
  sid : String,
) -> Result[Unit, String] {
  let session = match self.session(sid) {
    Some(session) => Some(session)
    None =>
      match (self.store.get)(store_key("session_alias", sid)) {
        Some(String(uid)) => self.session_by_uid(uid)
        _ => None
      }
  }
  let grants : Array[String] = []
  match session {
    Some(session) =>
      for _, authorization in session.authorizations {
        match authorization.grant_id {
          Some(grant_id) if !grants.contains(grant_id) => grants.push(grant_id)
          _ => ()
        }
      }
    None => ()
  }
  self.close_session(sid)
  match session {
    Some(session) => {
      match self.adapter_destroy_record(adapter_model_session, session.sid) {
        Ok(_) => ()
        Err(reason) => return Err(reason)
      }
      if session.sid != sid {
        match self.adapter_destroy_record(adapter_model_session, sid) {
          Ok(_) => ()
          Err(reason) => return Err(reason)
        }
      }
    }
    None =>
      match self.adapter_destroy_record(adapter_model_session, sid) {
        Ok(_) => ()
        Err(reason) => return Err(reason)
      }
  }
  if self.provider.session_bound_tokens {
    for grant_id in grants {
      match self.revoke_grant_adapter(grant_id) {
        Ok(_) => ()
        Err(reason) => return Err(reason)
      }
    }
  }
  Ok(())
}

///|
/// Single-client logout through the adapter path: rotate the Session adapter
/// identifier, remove the client's adapter grant tokens and re-mirror the
/// rotated session.
pub async fn AuthorizationServer::logout_session_client_adapter(
  self : AuthorizationServer,
  sid : String,
  client_id : String,
) -> Result[Session?, String] {
  match self.adapter_for(adapter_model_session) {
    Some(adapter) =>
      match (adapter.find)(sid) {
        Err(reason) => return Err(reason)
        Ok(None) =>
          if (self.store.get)(store_key("session", sid)) is Some(_) {
            // The session was externally deleted; do not rotate or re-upsert.
            self.purge_local_session(sid)
            return Ok(None)
          }
        Ok(Some(payload)) =>
          if self.session(sid) is None {
            match session_restore(payload) {
              Some(restored) if restored.expires > (self.clock)() =>
                self.session_save(restored)
              _ => ()
            }
          }
      }
    None => ()
  }
  let before = self.session(sid)
  let grant_id = match before {
    Some(session) =>
      match session.authorizations.get(client_id) {
        Some(authorization) => authorization.grant_id
        None => None
      }
    None => None
  }
  let updated = self.logout_session_client(sid, client_id)
  match updated {
    Some(updated) => {
      match self.adapter_destroy_record(adapter_model_session, sid) {
        Ok(_) => ()
        Err(reason) => return Err(reason)
      }
      if sid != updated.sid {
        match self.adapter_destroy_record(adapter_model_session, sid) {
          Ok(_) => ()
          Err(reason) => return Err(reason)
        }
      }
      match self.mirror_session_adapter_record(updated) {
        Ok(_) => ()
        Err(reason) => return Err(reason)
      }
      match grant_id {
        Some(grant_id) =>
          match self.revoke_grant_adapter(grant_id) {
            Ok(_) => ()
            Err(reason) => return Err(reason)
          }
        None => ()
      }
      Ok(Some(updated))
    }
    None => Ok(None)
  }
}

///|
/// Revoke one grant across every adapter model that can hold grant members.
pub async fn AuthorizationServer::revoke_grant_adapter(
  self : AuthorizationServer,
  grant_id : String,
) -> Result[Unit, String] {
  if self.provider.adapter_factory is None {
    return Ok(())
  }
  for
    model in [
      adapter_model_authorization_code, adapter_model_access_token, adapter_model_refresh_token,
      adapter_model_device_code, adapter_model_backchannel_authentication_request,
      adapter_model_pre_authorized_code, adapter_model_client_credentials,
    ] {
    match self.adapter_for(model) {
      Some(adapter) =>
        match (adapter.revoke_by_grant_id)(grant_id) {
          Ok(_) => ()
          Err(reason) => return Err(reason)
        }
      None => ()
    }
  }
  match self.adapter_for(adapter_model_grant) {
    Some(adapter) =>
      match (adapter.destroy)(grant_id) {
        Ok(_) => ()
        Err(reason) => return Err(reason)
      }
    None => ()
  }
  Ok(())
}

///|
/// Revoke a token through the host revocation endpoint and clean the adapter
/// records (including the whole refresh family grant when applicable).
pub async fn AuthorizationServer::revoke_token_adapter(
  self : AuthorizationServer,
  token : String,
  client_id : String,
) -> Result[Unit, String] {
  let is_access = (self.store.get)(store_key("access", token)) is Some(_)
  let is_refresh = (self.store.get)(store_key("refresh", token)) is Some(_)
  let is_code = (self.store.get)(store_key("codes", token)) is Some(_)
  let grant_id = if is_refresh {
    self.bound_grant("refresh", token)
  } else if is_access {
    self.bound_grant("access", token)
  } else {
    None
  }
  self.revoke(token, client_id)
  if is_access {
    match self.adapter_destroy_record(adapter_model_access_token, token) {
      Ok(_) => ()
      Err(reason) => return Err(reason)
    }
  }
  if is_refresh {
    match self.adapter_destroy_record(adapter_model_refresh_token, token) {
      Ok(_) => ()
      Err(reason) => return Err(reason)
    }
  }
  if is_code {
    match self.adapter_destroy_record(adapter_model_authorization_code, token) {
      Ok(_) => ()
      Err(reason) => return Err(reason)
    }
  }
  match grant_id {
    Some(grant_id) if is_refresh =>
      match self.revoke_grant_adapter(grant_id) {
        Ok(_) => ()
        Err(reason) => return Err(reason)
      }
    _ => ()
  }
  Ok(())
}

///|
/// Mirror the dynamic client record and its registration access token (when the
/// plaintext token is known) into the adapters.
pub async fn mirror_dynamic_client_adapter(
  provider : Provider,
  client_id : String,
  rat_token : String?,
) -> Result[Unit, String] {
  match provider.adapter(adapter_model_client) {
    Some(adapter) => {
      let record = match
        (provider.dynamic_clients.get)(store_key("client", client_id)) {
        Some(record) => record
        None => Json::null()
      }
      match record {
        Object(entries) =>
          if !entries.is_empty() {
            match (adapter.upsert)(client_id, record, None) {
              Ok(_) => ()
              Err(reason) => return Err(reason)
            }
          }
        _ => ()
      }
    }
    None => ()
  }
  match provider.adapter(adapter_model_registration_access_token) {
    Some(adapter) =>
      match rat_token {
        Some(token) => {
          let registration = match
            (provider.dynamic_clients.get)(store_key("registration", client_id)) {
            Some(record) => record
            None => Json::null()
          }
          let policies = match registration {
            Object(entries) =>
              match entries.get("policies") {
                Some(Array(items)) => items
                _ => []
              }
            _ => []
          }
          let payload : Json = {
            "jti": Json::string(token),
            "kind": Json::string("RegistrationAccessToken"),
            "clientId": Json::string(client_id),
            "policies": Json::array(policies),
          }
          match (adapter.upsert)(token, payload, None) {
            Ok(_) => Ok(())
            Err(reason) => Err(reason)
          }
        }
        None => Ok(())
      }
    None => Ok(())
  }
}

///|
pub async fn destroy_dynamic_client_adapter(
  provider : Provider,
  client_id : String,
  rat_token : String?,
) -> Result[Unit, String] {
  match provider.adapter(adapter_model_client) {
    Some(adapter) =>
      match (adapter.destroy)(client_id) {
        Ok(_) => ()
        Err(reason) => return Err(reason)
      }
    None => ()
  }
  match provider.adapter(adapter_model_registration_access_token) {
    Some(adapter) =>
      match rat_token {
        Some(token) =>
          match (adapter.destroy)(token) {
            Ok(_) => ()
            Err(reason) => return Err(reason)
          }
        None => ()
      }
    None => ()
  }
  Ok(())
}

///|
/// Verify a management bearer token through the RegistrationAccessToken adapter
/// when configured. `Ok(false)` means the adapter did not know the token.
pub async fn registration_rat_adapter_verify(
  provider : Provider,
  client_id : String,
  token : String,
) -> Result[Bool, String] {
  let adapter = match
    provider.adapter(adapter_model_registration_access_token) {
    Some(adapter) => adapter
    None => return Ok(true)
  }
  match (adapter.find)(token) {
    Err(reason) => Err(reason)
    Ok(None) => Ok(false)
    Ok(Some(payload)) =>
      match payload {
        Object(fields) =>
          match fields.get("clientId") {
            Some(String(found)) => Ok(found == client_id)
            _ => Ok(true)
          }
        _ => Ok(true)
      }
  }
}

///|
pub async fn destroy_registration_rat_adapter(
  provider : Provider,
  token : String,
) -> Result[Unit, String] {
  match provider.adapter(adapter_model_registration_access_token) {
    Some(adapter) => (adapter.destroy)(token)
    None => Ok(())
  }
}

///|
/// Persist and mirror a consent grant into the Grant adapter (used by hosts
/// that create grants programmatically before approving an interaction).
pub async fn AuthorizationServer::save_grant_adapter(
  self : AuthorizationServer,
  grant : ConsentGrant,
) -> Result[String, OAuthError] {
  let id = match self.save_grant(grant) {
    Ok(id) => id
    Err(error) => return Err(error)
  }
  match self.adapter_for(adapter_model_grant) {
    Some(adapter) => {
      let record = match (self.store.get)(store_key("grant", id)) {
        Some(record) => record
        None => return Ok(id)
      }
      let expires_in = adapter_record_ttl(record, (self.clock)())
      match (adapter.upsert)(id, record, expires_in) {
        Ok(_) => Ok(id)
        Err(reason) => Err(oauth_error("server_error", reason))
      }
    }
    None => Ok(id)
  }
}
