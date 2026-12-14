///|
/// OIDC Session Management 1.0: `session_state` and the check behind the RP's iframe.
///
/// The RP keeps a `session_state` next to its own session cookie and asks this deployment
/// through a hidden iframe whether the browser session it remembers is still the one in
/// use. The value is `hash(client_id + origin + opbs + salt).salt`, where `opbs` is this
/// deployment's browser state — here the browser session id, which is what a session in
/// this design is.

///|
/// What the check answers: the RP may keep its state, must drop it, or asked something
/// malformed.
pub(all) enum SessionStatus {
  Unchanged
  Changed
  Error
}

///|
pub fn SessionStatus::name(self : SessionStatus) -> String {
  match self {
    Unchanged => "unchanged"
    Changed => "changed"
    Error => "error"
  }
}

///|
/// The origin of a redirect URI: scheme, host and port, which is the part the
/// `session_state` hash covers.
pub fn origin_of(url : String) -> String {
  let scheme_end = match url.find("://") {
    Some(index) => index + 3
    None => return ""
  }
  let rest = url[scheme_end:].to_owned()
  let path_start = match rest.find("/") {
    Some(index) => index
    None => rest.length()
  }
  url[:scheme_end].to_owned() + rest[:path_start].to_owned()
}

///|
/// `session_state` as the RP will store it: the base64url SHA-256 of
/// `client_id + origin + opbs + salt`, a dot, and the salt.
pub fn session_state(
  client_id : String,
  origin : String,
  opbs : String,
  salt : String,
) -> String {
  let digest = @sha2.hash(
    @utf8.encode(client_id + origin + opbs + salt),
    kind=Sha256,
  )
  @base64.encode(digest, padding=false, url_safe=true) + "." + salt
}

///|
/// Answer an RP's check: recompute the hash with the browser state this deployment knows
/// now. A client that is no longer signed in cannot match anything, so an absent `opbs`
/// means the session changed.
pub fn check_session_state(
  state : String,
  client_id : String,
  origin : String,
  opbs : String?,
) -> SessionStatus {
  let parts = state.split(".").collect()
  guard parts.length() == 2 else { return Error }
  let digest = parts[0].to_owned()
  let salt = parts[1].to_owned()
  guard !digest.is_empty() && !salt.is_empty() else { return Error }
  let current = match opbs {
    Some(opbs) => session_state(client_id, origin, opbs, salt)
    None => return Changed
  }
  if current == state {
    Unchanged
  } else {
    Changed
  }
}
