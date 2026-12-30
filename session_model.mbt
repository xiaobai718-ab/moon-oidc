///|
/// Session persistence helpers. The browser identifier (`sid`) is the adapter
/// key and cookie value; `uid` is the stable internal identifier. Per-client
/// authorizations keep each client's token `sid` so rotating the browser
/// identifier does not retire tokens that should stay valid.
fn AuthorizationServer::session_save(
  self : AuthorizationServer,
  session : Session,
) -> Unit {
  (self.store.put)(store_key("session", session.sid), session_entry(session))
  (self.store.put)(
    store_key("session_uid", session.uid),
    Json::string(session.sid),
  )
  let valid_aliases : Array[String] = []
  for client_id, authorization in session.authorizations {
    let _ = client_id
    if !valid_aliases.contains(authorization.sid) {
      valid_aliases.push(authorization.sid)
    }
  }
  let stale : Array[String] = []
  for key in (self.store.list)("session_alias") {
    match (self.store.get)(key) {
      Some(String(uid)) if uid == session.uid => {
        let alias_sid = match key.split(":").collect() {
          parts if parts.length() > 1 => parts[1:].join(":")
          _ => ""
        }
        if !valid_aliases.contains(alias_sid) {
          stale.push(key)
        }
      }
      _ => ()
    }
  }
  for key in stale {
    (self.store.delete)(key)
  }
  for alias_sid in valid_aliases {
    (self.store.put)(
      store_key("session_alias", alias_sid),
      Json::string(session.uid),
    )
  }
}

///|
fn AuthorizationServer::session_remove_indexes(
  self : AuthorizationServer,
  uid : String,
) -> Unit {
  (self.store.delete)(store_key("session_uid", uid))
  let aliases : Array[String] = []
  for key in (self.store.list)("session_alias") {
    match (self.store.get)(key) {
      Some(String(value)) if value == uid => aliases.push(key)
      _ => ()
    }
  }
  for key in aliases {
    (self.store.delete)(key)
  }
}

///|
/// Look up the live browser session by its stable internal uid.
pub fn AuthorizationServer::session_by_uid(
  self : AuthorizationServer,
  uid : String,
) -> Session? {
  match (self.store.get)(store_key("session_uid", uid)) {
    Some(String(sid)) => self.session(sid)
    _ => None
  }
}

///|
/// Resolve a token-bound `sid` to the live session. Tokens carry the client's
/// authorization `sid`, which survives browser identifier rotation; the alias
/// index maps it to the session's stable uid.
fn AuthorizationServer::session_for_token(
  self : AuthorizationServer,
  sid : String,
) -> Session? {
  match self.session(sid) {
    Some(session) => Some(session)
    None =>
      match (self.store.get)(store_key("session_alias", sid)) {
        Some(String(uid)) => self.session_by_uid(uid)
        _ => None
      }
  }
}

///|
/// Return (creating or updating) the per-client authorization container for a
/// session. The first authorization's `sid` starts equal to the current session
/// id, which keeps the token `sid` stable across later identifier rotation.
pub fn AuthorizationServer::ensure_session_authorization(
  self : AuthorizationServer,
  sid : String,
  client_id : String,
  grant_id~ : String? = None,
) -> SessionAuthorization? {
  let session = match self.session(sid) {
    Some(session) => session
    None => return None
  }
  let existing = session.authorizations.get(client_id)
  let auth_sid = match existing {
    Some(authorization) => authorization.sid
    None => session.sid
  }
  let next_grant = match grant_id {
    Some(id) => Some(id)
    None =>
      match existing {
        Some(authorization) => authorization.grant_id
        None => None
      }
  }
  let changed = match existing {
    Some(authorization) =>
      authorization.sid != auth_sid || authorization.grant_id != next_grant
    None => true
  }
  let authorization : SessionAuthorization = {
    sid: auth_sid,
    grant_id: next_grant,
  }
  if changed {
    let authorizations : Map[String, SessionAuthorization] = Map([])
    for id, value in session.authorizations {
      authorizations[id] = value
    }
    authorizations[client_id] = authorization
    let updated = { ..session, authorizations, touched: false, }
    self.session_save(updated)
  }
  Some(authorization)
}

///|
/// Read the recorded authorization for one client without modifying the session.
pub fn AuthorizationServer::session_authorization(
  self : AuthorizationServer,
  sid : String,
  client_id : String,
) -> SessionAuthorization? {
  match self.session(sid) {
    Some(session) => session.authorizations.get(client_id)
    None => None
  }
}

///|
/// Upstream `Session#resetIdentifier`: rotate the browser identifier, destroy
/// the old adapter record, and keep `uid` and per-client authorizations intact.
pub fn AuthorizationServer::reset_session_identifier(
  self : AuthorizationServer,
  sid : String,
) -> Session? {
  let session = match self.session(sid) {
    Some(session) => session
    None => return None
  }
  let old_sid = session.sid
  let mut new_sid = (self.random)()
  while new_sid == old_sid ||
        (self.store.get)(store_key("session", new_sid)) is Some(_) {
    new_sid = (self.random)()
  }
  (self.store.delete)(store_key("session", old_sid))
  let updated = { ..session, sid: new_sid, touched: false, }
  self.session_save(updated)
  Some(updated)
}

///|
/// Refresh a session's lifetime, modelling the session middleware touching and
/// persisting the record on activity.
pub fn AuthorizationServer::touch_session(
  self : AuthorizationServer,
  sid : String,
) -> Session? {
  let session = match self.session(sid) {
    Some(session) => session
    None => return None
  }
  let expires = (self.clock)() + self.ttl_of("Session")
  let updated = { ..session, expires, touched: false, }
  self.session_save(updated)
  Some(updated)
}

///|
/// Upstream single-client logout: drop that client's authorization entry and
/// rotate the browser identifier. Other clients' authorizations and tokens
/// remain bound to the same stable uid.
pub fn AuthorizationServer::logout_session_client(
  self : AuthorizationServer,
  sid : String,
  client_id : String,
) -> Session? {
  let session = match self.session(sid) {
    Some(session) => session
    None =>
      match self.session_for_token(sid) {
        Some(session) => session
        None => return None
      }
  }
  let authorizations : Map[String, SessionAuthorization] = Map([])
  for id, value in session.authorizations {
    if id != client_id {
      authorizations[id] = value
    }
  }
  let updated = { ..session, authorizations, touched: false, }
  self.session_save(updated)
  self.reset_session_identifier(updated.sid)
}
