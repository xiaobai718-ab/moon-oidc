///|
/// Model-name separated async Adapter boundary, mirroring node-oidc-provider's
/// adapter contract. Each adapter instance is bound to one model name and
/// exposes the operations upstream calls: `upsert(id, payload, expiresIn)`,
/// `find`, `findByUid`, `findByUserCode`, `consume`, `destroy` and
/// `revokeByGrantId`. Operations are async and return `Result` so a host can
/// suspend on I/O and propagate backend errors.
pub(all) struct AsyncAdapter {
  model : String
  upsert : async (String, Json, Int32?) -> Result[Unit, String]
  find : async (String) -> Result[Json?, String]
  find_by_uid : async (String) -> Result[Json?, String]
  find_by_user_code : async (String) -> Result[Json?, String]
  consume : async (String) -> Result[Unit, String]
  destroy : async (String) -> Result[Unit, String]
  revoke_by_grant_id : async (String) -> Result[Unit, String]
}

///|
/// Builds an adapter for one model name (upstream `new Adapter(Model.name)`).
pub type AdapterFactory = (String) -> AsyncAdapter

///|
pub let adapter_model_access_token : String = "AccessToken"

///|
pub let adapter_model_authorization_code : String = "AuthorizationCode"

///|
pub let adapter_model_backchannel_authentication_request : String = "BackchannelAuthenticationRequest"

///|
pub let adapter_model_client : String = "Client"

///|
pub let adapter_model_client_credentials : String = "ClientCredentials"

///|
pub let adapter_model_device_code : String = "DeviceCode"

///|
pub let adapter_model_grant : String = "Grant"

///|
pub let adapter_model_initial_access_token : String = "InitialAccessToken"

///|
pub let adapter_model_interaction : String = "Interaction"

///|
pub let adapter_model_pre_authorized_code : String = "PreAuthorizedCode"

///|
pub let adapter_model_pushed_authorization_request : String = "PushedAuthorizationRequest"

///|
pub let adapter_model_refresh_token : String = "RefreshToken"

///|
pub let adapter_model_registration_access_token : String = "RegistrationAccessToken"

///|
pub let adapter_model_replay_detection : String = "ReplayDetection"

///|
pub let adapter_model_session : String = "Session"

///|
fn adapter_grantable(model : String) -> Bool {
  [
    adapter_model_access_token, adapter_model_authorization_code, adapter_model_refresh_token,
    adapter_model_device_code, adapter_model_backchannel_authentication_request,
    adapter_model_pre_authorized_code, adapter_model_client_credentials,
  ].contains(model)
}

///|
priv struct AdapterRecord {
  model : String
  id : String
  payload : Json
  expires_at : Int64?
  consumed_at : Int64?
  uid : String?
  user_code : String?
  grant_id : String?
}

///|
/// Shared in-process storage for the memory async adapters. It keeps TTLs,
/// secondary indexes (Session uid, DeviceCode/CIBA userCode) and grant
/// membership (revokeByGrantId), and can be snapshotted/restored so restart
/// recovery and expiry survive a fresh adapter.
pub struct AdapterSpace {
  priv entries : Map[String, AdapterRecord]
  priv uid_index : Map[String, String]
  priv user_code_index : Map[String, String]
  priv grant_members : Map[String, Array[String]]
}

///|
pub fn AdapterSpace::new() -> AdapterSpace {
  {
    entries: Map([]),
    uid_index: Map([]),
    user_code_index: Map([]),
    grant_members: Map([]),
  }
}

///|
fn adapter_key(model : String, id : String) -> String {
  model + ":" + id
}

///|
fn AdapterSpace::adapter_record_index(
  self : AdapterSpace,
  record : AdapterRecord,
  key : String,
) -> Unit {
  match record.uid {
    Some(uid) => self.uid_index[uid] = record.id
    None => ()
  }
  match record.user_code {
    Some(code) => self.user_code_index[code] = record.id
    None => ()
  }
  match record.grant_id {
    Some(grant_id) => {
      let members = match self.grant_members.get(grant_id) {
        Some(members) => members
        None => {
          let fresh : Array[String] = []
          self.grant_members[grant_id] = fresh
          fresh
        }
      }
      if !members.contains(key) {
        members.push(key)
      }
    }
    None => ()
  }
}

///|
fn AdapterSpace::adapter_record_unindex(
  self : AdapterSpace,
  record : AdapterRecord,
  key : String,
) -> Unit {
  match record.uid {
    Some(uid) =>
      if self.uid_index.get(uid) == Some(record.id) {
        self.uid_index.remove(uid)
      }
    None => ()
  }
  match record.user_code {
    Some(code) =>
      if self.user_code_index.get(code) == Some(record.id) {
        self.user_code_index.remove(code)
      }
    None => ()
  }
  match record.grant_id {
    Some(grant_id) =>
      match self.grant_members.get(grant_id) {
        Some(members) => {
          let kept : Array[String] = members.filter(item => item != key)
          if kept.is_empty() {
            self.grant_members.remove(grant_id)
          } else {
            self.grant_members[grant_id] = kept
          }
        }
        None => ()
      }
    None => ()
  }
}

///|
fn AdapterSpace::adapter_live_record(
  self : AdapterSpace,
  key : String,
  now : Int64,
) -> AdapterRecord? {
  let record = match self.entries.get(key) {
    Some(record) => record
    None => return None
  }
  match record.expires_at {
    Some(expires_at) =>
      if expires_at <= now {
        self.adapter_remove_entry(key, record)
        None
      } else {
        Some(record)
      }
    None => Some(record)
  }
}

///|
fn AdapterSpace::adapter_remove_entry(
  self : AdapterSpace,
  key : String,
  record : AdapterRecord,
) -> Unit {
  self.entries.remove(key)
  self.adapter_record_unindex(record, key)
}

///|
fn AdapterSpace::upsert_sync(
  self : AdapterSpace,
  model : String,
  id : String,
  payload : Json,
  expires_in : Int32?,
  now : Int64,
) -> Result[Unit, String] {
  if id.is_empty() {
    return Err("adapter id must not be empty")
  }
  guard payload is Object(fields) else {
    return Err("adapter payload must be a JSON object")
  }
  let key = adapter_key(model, id)
  // ReplayDetection upserts are insert-if-absent while an unexpired entry
  // exists; a concurrent replay must be rejected atomically, not overwrite.
  if model == adapter_model_replay_detection {
    match self.entries.get(key) {
      Some(previous) =>
        match previous.expires_at {
          Some(expires_at) if expires_at > now => return Err("replay detected")
          _ => ()
        }
      None => ()
    }
  }
  match self.entries.get(key) {
    Some(previous) => self.adapter_remove_entry(key, previous)
    None => ()
  }
  let uid = if model == adapter_model_session {
    match fields.get("uid") {
      Some(String(uid)) if !uid.is_empty() => Some(uid)
      _ => None
    }
  } else {
    None
  }
  let user_code = match fields.get("userCode") {
    Some(String(code)) if !code.is_empty() => Some(code)
    _ => None
  }
  let grant_id = if adapter_grantable(model) {
    match fields.get("grantId") {
      Some(String(grant_id)) if !grant_id.is_empty() => Some(grant_id)
      _ => None
    }
  } else {
    None
  }
  let expires_at = match expires_in {
    Some(seconds) => Some(now + seconds.to_int64())
    None => None
  }
  let record : AdapterRecord = {
    model,
    id,
    payload,
    expires_at,
    consumed_at: None,
    uid,
    user_code,
    grant_id,
  }
  self.entries[key] = record
  self.adapter_record_index(record, key)
  Ok(())
}

///|
fn AdapterSpace::find_sync(
  self : AdapterSpace,
  model : String,
  id : String,
  now : Int64,
) -> Result[Json?, String] {
  let key = adapter_key(model, id)
  let record = match self.adapter_live_record(key, now) {
    Some(record) => record
    None => return Ok(None)
  }
  match record.consumed_at {
    Some(consumed_at) =>
      match record.payload {
        Object(fields) => {
          let out : Map[String, Json] = Map([])
          for name, value in fields {
            out[name] = value
          }
          out["consumed"] = Json::number(consumed_at.to_double())
          Ok(Some(Json::object(out)))
        }
        other => Ok(Some(other))
      }
    None => Ok(Some(record.payload))
  }
}

///|
fn AdapterSpace::find_by_uid_sync(
  self : AdapterSpace,
  model : String,
  uid : String,
  now : Int64,
) -> Result[Json?, String] {
  match self.uid_index.get(uid) {
    Some(id) => self.find_sync(model, id, now)
    None => Ok(None)
  }
}

///|
fn AdapterSpace::find_by_user_code_sync(
  self : AdapterSpace,
  model : String,
  user_code : String,
  now : Int64,
) -> Result[Json?, String] {
  match self.user_code_index.get(user_code) {
    Some(id) => self.find_sync(model, id, now)
    None => Ok(None)
  }
}

///|
fn AdapterSpace::consume_sync(
  self : AdapterSpace,
  model : String,
  id : String,
  now : Int64,
) -> Result[Unit, String] {
  let key = adapter_key(model, id)
  let record = match self.adapter_live_record(key, now) {
    Some(record) => record
    None => return Err("not found")
  }
  match record.consumed_at {
    Some(_) => Err("already consumed")
    None => {
      let updated = { ..record, consumed_at: Some(now), }
      self.entries[key] = updated
      Ok(())
    }
  }
}

///|
fn AdapterSpace::destroy_sync(
  self : AdapterSpace,
  model : String,
  id : String,
  now : Int64,
) -> Result[Unit, String] {
  let key = adapter_key(model, id)
  let record = match self.entries.get(key) {
    Some(record) => record
    None => return Ok(())
  }
  self.adapter_remove_entry(key, record)
  let _ = now
  Ok(())
}

///|
fn AdapterSpace::revoke_by_grant_id_sync(
  self : AdapterSpace,
  grant_id : String,
) -> Result[Unit, String] {
  let keys = match self.grant_members.get(grant_id) {
    Some(members) => members.copy()
    None => []
  }
  for key in keys {
    match self.entries.get(key) {
      Some(record) => self.adapter_remove_entry(key, record)
      None => ()
    }
  }
  self.grant_members.remove(grant_id)
  Ok(())
}

///|
/// An adapter factory over this space. `now` is the provider clock in seconds.
pub fn AdapterSpace::factory(
  self : AdapterSpace,
  now : () -> Int64,
) -> AdapterFactory {
  fn(model : String) -> AsyncAdapter {
    {
      model,
      upsert: fn(id, payload, expires_in) {
        self.upsert_sync(model, id, payload, expires_in, now())
      },
      find: fn(id) { self.find_sync(model, id, now()) },
      find_by_uid: fn(uid) { self.find_by_uid_sync(model, uid, now()) },
      find_by_user_code: fn(user_code) {
        self.find_by_user_code_sync(model, user_code, now())
      },
      consume: fn(id) { self.consume_sync(model, id, now()) },
      destroy: fn(id) { self.destroy_sync(model, id, now()) },
      revoke_by_grant_id: fn(grant_id) {
        self.revoke_by_grant_id_sync(grant_id)
      },
    }
  }
}

///|
fn adapter_optional_number(
  json : Json,
  name : String,
) -> Result[Int64?, String] {
  match json {
    Object(fields) =>
      match fields.get(name) {
        None | Some(Null) => Ok(None)
        Some(Number(value, ..)) if value == value.round() =>
          Ok(Some(value.to_int64()))
        _ => Err("malformed adapter snapshot: " + name)
      }
    _ => Err("malformed adapter snapshot")
  }
}

///|
fn adapter_optional_string(
  json : Json,
  name : String,
) -> Result[String?, String] {
  match json {
    Object(fields) =>
      match fields.get(name) {
        None | Some(Null) => Ok(None)
        Some(String(value)) => Ok(Some(value))
        _ => Err("malformed adapter snapshot: " + name)
      }
    _ => Err("malformed adapter snapshot")
  }
}

///|
/// Serialize every stored entry, including TTLs, consumed markers and indexes.
pub fn AdapterSpace::snapshot(self : AdapterSpace) -> Json {
  let items : Array[Json] = []
  for key, record in self.entries {
    let _ = key
    items.push({
      "model": Json::string(record.model),
      "id": Json::string(record.id),
      "payload": record.payload,
      "expiresAt": match record.expires_at {
        Some(value) => Json::number(value.to_double())
        None => Json::null()
      },
      "consumedAt": match record.consumed_at {
        Some(value) => Json::number(value.to_double())
        None => Json::null()
      },
      "uid": match record.uid {
        Some(value) => Json::string(value)
        None => Json::null()
      },
      "userCode": match record.user_code {
        Some(value) => Json::string(value)
        None => Json::null()
      },
      "grantId": match record.grant_id {
        Some(value) => Json::string(value)
        None => Json::null()
      },
    })
  }
  { "version": Json::number(1.0), "entries": Json::array(items) }
}

///|
/// Restore a snapshot atomically: all entries are validated before the current
/// state is replaced, so a corrupt snapshot never partially installs state.
pub fn AdapterSpace::restore(
  self : AdapterSpace,
  json : Json,
) -> Result[Unit, String] {
  let items = match json {
    { "entries": Array(items), .. } => items
    _ => return Err("malformed adapter snapshot")
  }
  let staged : Map[String, AdapterRecord] = Map([])
  for item in items {
    guard item is Object(fields) else {
      return Err("malformed adapter snapshot entry")
    }
    let model = match fields.get("model") {
      Some(String(value)) if !value.is_empty() => value
      _ => return Err("malformed adapter snapshot entry")
    }
    let id = match fields.get("id") {
      Some(String(value)) if !value.is_empty() => value
      _ => return Err("malformed adapter snapshot entry")
    }
    let payload = match fields.get("payload") {
      Some(Object(_) as payload) => payload
      _ => return Err("malformed adapter snapshot entry")
    }
    let expires_at = match adapter_optional_number(item, "expiresAt") {
      Ok(value) => value
      Err(reason) => return Err(reason)
    }
    let consumed_at = match adapter_optional_number(item, "consumedAt") {
      Ok(value) => value
      Err(reason) => return Err(reason)
    }
    let uid = match adapter_optional_string(item, "uid") {
      Ok(value) => value
      Err(reason) => return Err(reason)
    }
    let user_code = match adapter_optional_string(item, "userCode") {
      Ok(value) => value
      Err(reason) => return Err(reason)
    }
    let grant_id = match adapter_optional_string(item, "grantId") {
      Ok(value) => value
      Err(reason) => return Err(reason)
    }
    let key = adapter_key(model, id)
    guard !staged.contains(key) else {
      return Err("malformed adapter snapshot: duplicate entry")
    }
    staged[key] = {
      model,
      id,
      payload,
      expires_at,
      consumed_at,
      uid,
      user_code,
      grant_id,
    }
  }
  // Replace only after the whole snapshot validated.
  for key in self.entries.keys().collect() {
    self.entries.remove(key)
  }
  self.uid_index.clear()
  self.user_code_index.clear()
  self.grant_members.clear()
  for key, record in staged {
    self.entries[key] = record
    self.adapter_record_index(record, key)
  }
  Ok(())
}
