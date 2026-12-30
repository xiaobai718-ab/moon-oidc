///|
/// Authority helpers for configured async adapters. When a host supplies an
/// adapter factory, the adapter record (not the synchronous local store) is the
/// source of truth for that model: reads hydrate the local store from the
/// adapter payload, and absence of an adapter record removes any stale local
/// copy so other engines sharing the adapter observe the same state.

///|
fn AuthorizationServer::purge_local_session(
  self : AuthorizationServer,
  sid : String,
) -> Unit {
  match (self.store.get)(store_key("session", sid)) {
    Some(record) => {
      let uid = match session_restore(record) {
        Some(session) => Some(session.uid)
        None => None
      }
      (self.store.delete)(store_key("session", sid))
      match uid {
        Some(uid) =>
          // Clear uid/alias indexes only when no other live session owns them.
          if self.session_by_uid(uid) is None {
            self.session_remove_indexes(uid)
          }
        None => ()
      }
    }
    None => ()
  }
}

///|
fn AuthorizationServer::purge_local_code(
  self : AuthorizationServer,
  code : String,
) -> Unit {
  match (self.store.take)(store_key("codes", code)) {
    _ => ()
  }
}

///|
fn AuthorizationServer::purge_local_access(
  self : AuthorizationServer,
  token : String,
) -> Unit {
  (self.store.delete)(store_key("access", token))
}

///|
fn AuthorizationServer::purge_local_refresh(
  self : AuthorizationServer,
  token : String,
) -> Unit {
  (self.store.delete)(store_key("refresh", token))
}

///|
/// Resolve an access token grant through the AccessToken adapter when one is
/// configured; otherwise read the local store. A consumed or missing adapter
/// record invalidates the token and purges the local copy.
async fn AuthorizationServer::authority_access_grant(
  self : AuthorizationServer,
  token : String,
) -> Result[CodeGrant?, String] noraise {
  match self.adapter_for(adapter_model_access_token) {
    Some(adapter) => {
      let found = (adapter.find)(token) catch {
        _ => return Err("access token adapter failed")
      }
      match found {
        Err(reason) => Err(reason)
        Ok(None) => {
          self.purge_local_access(token)
          Ok(None)
        }
        Ok(Some(payload)) =>
          if adapter_payload_consumed(payload) {
            self.purge_local_access(token)
            Ok(None)
          } else {
            match grant_restore(payload) {
              Some(grant) => {
                (self.store.put)(store_key("access", token), payload)
                Ok(Some(grant))
              }
              None => {
                self.purge_local_access(token)
                Ok(None)
              }
            }
          }
      }
    }
    None => {
      let stored = match (self.store.get)(store_key("access", token)) {
        Some(record) => grant_restore(record)
        None => None
      }
      Ok(stored)
    }
  }
}

///|
fn adapter_payload_string(json : Json, name : String) -> String? {
  match json {
    Object(fields) =>
      match fields.get(name) {
        Some(String(value)) if !value.is_empty() => Some(value)
        _ => None
      }
    _ => None
  }
}

///|
fn AuthorizationServer::purge_local_device(
  self : AuthorizationServer,
  device_code : String,
) -> Unit {
  match (self.store.take)(device_key(device_code)) {
    Some(record) =>
      match device_restore(record) {
        Some(grant) => (self.store.delete)(user_code_key(grant.user_code))
        None => ()
      }
    None => ()
  }
}

///|
fn AuthorizationServer::purge_local_device_by_user_code(
  self : AuthorizationServer,
  user_code : String,
) -> Unit {
  let normalized = normalize_user_code(user_code)
  match (self.store.get)(user_code_key(normalized)) {
    Some(String(device_code)) => self.purge_local_device(device_code)
    _ => ()
  }
  (self.store.delete)(user_code_key(normalized))
}

///|
fn AuthorizationServer::hydrate_local_device(
  self : AuthorizationServer,
  device_code : String,
  payload : Json,
) -> Bool {
  let remote = match device_restore(payload) {
    Some(grant) => grant
    None => return false
  }
  // Keep local polling pacing while both sides still await the user; adopt the
  // adapter record once it carries a decision made by another engine.
  let keep_local = match (self.store.get)(device_key(device_code)) {
    Some(record) =>
      match device_restore(record) {
        Some(current) =>
          current.status == "pending" && remote.status == "pending"
        None => false
      }
    None => false
  }
  if !keep_local {
    (self.store.put)(device_key(device_code), payload)
  }
  (self.store.put)(user_code_key(remote.user_code), Json::string(device_code))
  true
}

///|
fn AuthorizationServer::hydrate_local_ciba(
  self : AuthorizationServer,
  auth_req_id : String,
  payload : Json,
) -> Bool {
  let remote = match ciba_restore(payload) {
    Some(request) => request
    None => return false
  }
  let keep_local = match (self.store.get)(ciba_key(auth_req_id)) {
    Some(record) =>
      match ciba_restore(record) {
        Some(current) =>
          current.status == "pending" && remote.status == "pending"
        None => false
      }
    None => false
  }
  if !keep_local {
    (self.store.put)(ciba_key(auth_req_id), payload)
  }
  true
}

///|
/// Resolve a consent grant through the Grant adapter when one is configured,
/// hydrating or purging the local copy from the adapter record.
pub async fn AuthorizationServer::consent_grant_adapter(
  self : AuthorizationServer,
  id : String,
) -> Result[ConsentGrant?, String] {
  match self.adapter_for(adapter_model_grant) {
    Some(adapter) =>
      match (adapter.find)(id) {
        Err(reason) => Err(reason)
        Ok(None) => {
          (self.store.delete)(store_key("grant", id))
          Ok(None)
        }
        Ok(Some(payload)) =>
          match consent_grant_restore(payload) {
            Some(grant) if grant.expires > (self.clock)() => {
              (self.store.put)(store_key("grant", id), payload)
              Ok(Some(grant))
            }
            _ => {
              (self.store.delete)(store_key("grant", id))
              Ok(None)
            }
          }
      }
    None => Ok(self.consent_grant(id))
  }
}

///|
/// Resolve a dynamic client through the Client adapter when configured. Returns
/// whether the dynamic client exists; the local registry is hydrated on
/// presence and purged on absence so a fresh engine sharing the adapter sees
/// the same client set.
pub async fn authority_dynamic_client_async(
  provider : Provider,
  client_id : String,
) -> Result[Bool, String] {
  match provider.adapter(adapter_model_client) {
    Some(adapter) =>
      match (adapter.find)(client_id) {
        Err(reason) => Err(reason)
        Ok(None) => {
          (provider.dynamic_clients.delete)(store_key("client", client_id))
          (provider.dynamic_clients.delete)(
            store_key("registration", client_id),
          )
          Ok(false)
        }
        Ok(Some(payload)) =>
          match client_restore(payload) {
            Some(_) => {
              (provider.dynamic_clients.put)(
                store_key("client", client_id),
                payload,
              )
              Ok(true)
            }
            None => {
              (provider.dynamic_clients.delete)(store_key("client", client_id))
              Ok(false)
            }
          }
      }
    None => Ok(provider.client(client_id) is Some(_))
  }
}
