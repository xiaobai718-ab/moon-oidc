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
  match (adapter.find)(sid) {
    Err(reason) => return Err(reason)
    Ok(_) => ()
  }
  let session = self.touch_session(sid)
  match session {
    Some(session) => {
      let expires_in = adapter_ttl_seconds(session.expires, (self.clock)())
      match
        (adapter.upsert)(session.sid, session_entry(session), Some(expires_in)) {
        Ok(_) => Ok(Some(session))
        Err(reason) => Err(reason)
      }
    }
    None => Ok(None)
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
  (adapter.upsert)(code, record, expires_in)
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
  (adapter.upsert)(token, record, expires_in)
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
  (adapter.upsert)(token, record, expires_in)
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
  match (adapter.find)(code) {
    Err(reason) => return Err(reason)
    Ok(None) => return Ok(None)
    Ok(Some(payload)) =>
      if adapter_payload_consumed(payload) {
        return Ok(None)
      }
  }
  match (adapter.consume)(code) {
    Ok(_) => ()
    Err(reason) =>
      if reason == "already consumed" {
        return Ok(None)
      } else {
        return Err(reason)
      }
  }
  Ok(self.consume(code))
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
  match (adapter.find)(token) {
    Err(reason) => return Err(reason)
    Ok(None) => return Ok(false)
    Ok(Some(payload)) =>
      if adapter_payload_consumed(payload) {
        return Ok(false)
      }
  }
  match (adapter.consume)(token) {
    Ok(_) => Ok(true)
    Err(reason) =>
      if reason == "already consumed" {
        Ok(false)
      } else {
        Err(reason)
      }
  }
}
