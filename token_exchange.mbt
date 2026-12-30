///|
/// Token exchange (RFC 8693). A client presents an access token it already holds
/// and receives a narrower one: the requested scope must be a subset of what the
/// subject token carries, and a named audience must be a resource this deployment
/// registered. The exchanged token is always an access token — this profile issues
/// no refresh token for it, so a chain of exchanges cannot outlive the original
/// grant.

///|
pub let grant_type_token_exchange : String = "urn:ietf:params:oauth:grant-type:token-exchange"

///|
pub let token_type_access : String = "urn:ietf:params:oauth:token-type:access_token"

///|
/// Exchange a subject token for a narrower access token.
pub fn AuthorizationServer::token_exchange(
  self : AuthorizationServer,
  client_id : String,
  subject_token : String,
  subject_token_type : String,
  requested_token_type~ : String? = None,
  scope~ : String? = None,
  audience~ : String? = None,
  actor_token~ : String? = None,
  actor_token_type~ : String? = None,
  client_secret~ : String? = None,
  client_assertion~ : String? = None,
  client_assertion_type~ : String? = None,
  tls_client_subject~ : String? = None,
  tls_context~ : MtlsContext? = None,
  attestation~ : String? = None,
  attestation_pop~ : String? = None,
  dpop_proof~ : String? = None,
  dpop_jkt~ : String? = None,
  mtls_cert~ : String? = None,
) -> Result[Json, OAuthError] {
  let mtls_cert = mtls_binding(tls_context, mtls_cert)
  guard self.provider.features().token_exchange() else {
    return Err(
      oauth_error("unsupported_grant_type", "Token exchange is not enabled"),
    )
  }
  match
    self.provider.authenticate_client(
      client_id,
      secret=client_secret,
      assertion=client_assertion,
      assertion_type=client_assertion_type,
      tls_subject=tls_client_subject,
      tls_context~,
      attestation~,
      attestation_pop~,
      dpop_jkt~,
      dpop_proof~,
      audience=self.provider.issuer() + "/token",
      now=(self.clock)(),
    ) {
    Ok(_) => ()
    Err(error) => return Err(error)
  }
  // §2.1: the only subject token this profile understands is an access token, and
  // the only thing it can ask for in return is another access token.
  guard subject_token_type == token_type_access else {
    return Err(
      oauth_error(
        "invalid_request", "subject_token_type must be an access token",
      ),
    )
  }
  if requested_token_type is Some(requested) && requested != token_type_access {
    return Err(
      oauth_error(
        "invalid_request", "requested_token_type must be an access token",
      ),
    )
  }
  let grant = match self.live_access_grant(subject_token) {
    Some(grant) => grant
    None =>
      return Err(
        oauth_error("invalid_grant", "Unknown, expired or session-ended token"),
      )
  }
  // §2.1: only the client the token was issued to may exchange it, or a client
  // could mint tokens for someone else's user.
  guard grant.request.client_id == client_id else {
    return Err(
      oauth_error(
        "invalid_grant", "The subject token belongs to another client",
      ),
    )
  }
  let scopes = match scope {
    None => grant.request.scopes.copy()
    Some(requested) => {
      let wanted : Array[String] = []
      for part in requested.split(" ") {
        let value = part.to_owned()
        if !value.is_empty() && !wanted.contains(value) {
          wanted.push(value)
        }
      }
      guard !wanted.is_empty() &&
        wanted.all(item => grant.request.scopes.contains(item)) else {
        return Err(
          oauth_error(
            "invalid_scope", "An exchange cannot widen the granted scope",
          ),
        )
      }
      wanted
    }
  }
  // §2.2.2: a named audience must be a resource server this deployment serves.
  let resources = match audience {
    Some(value) =>
      match
        normalize_resources(self.provider, [value], client_id=Some(client_id)) {
        Ok(resources) => resources
        Err(error) => return Err(error)
      }
    None => grant.request.resources.copy()
  }
  guard self.store.count("access") < 4096 else {
    return Err(oauth_error("temporarily_unavailable", "Too many active grants"))
  }
  // §2.1/§4.1: an actor token names who is acting for the subject. Both halves
  // have to arrive together, and the actor has to be a live token of this client.
  let act = match (actor_token, actor_token_type) {
    (None, None) => None
    (Some(_), None) | (None, Some(_)) =>
      return Err(
        oauth_error(
          "invalid_request", "actor_token and actor_token_type must be given together",
        ),
      )
    (Some(token), Some(token_type)) => {
      guard token_type == token_type_access else {
        return Err(
          oauth_error(
            "invalid_request", "actor_token_type must be an access token",
          ),
        )
      }
      let actor = match self.live_access_grant(token) {
        Some(actor) => actor
        None =>
          return Err(
            oauth_error("invalid_grant", "The actor token is not usable"),
          )
      }
      guard actor.request.client_id == client_id else {
        return Err(
          oauth_error(
            "invalid_grant", "The actor token belongs to another client",
          ),
        )
      }
      // The new hop names the actor; anything the actor was already acting for
      // sits underneath it, so a chain of exchanges reads as one nested claim.
      let hop : Map[String, Json] = {
        "sub": Json::string(self.subject_for(client_id, actor.subject)),
      }
      let previous = match actor.act {
        Some(chain) => Some(chain)
        None => grant.act
      }
      if previous is Some(chain) {
        hop["act"] = chain
      }
      Some(Json::object(hop))
    }
  }
  let request : ValidatedAuthorization = {
    client_id,
    redirect_uri: "",
    response_type: "code",
    response_mode: response_mode_query,
    scopes,
    code_challenge: "",
    state: None,
    nonce: None,
    prompt: [],
    max_age: None,
    resources,
    authorization_details: [],
    claims: None,
    extra: Map([]),
  }
  match
    self.require_sender_constraint(
      client_id,
      dpop_jkt,
      self.bound_cert(mtls_cert),
    ) {
    Ok(_) => ()
    Err(error) => return Err(error)
  }
  let access_token = match
    self.issue_access_token(
      request,
      grant.subject,
      grant.auth_time,
      grant.sid,
      dpop_jkt,
      cert=self.bound_cert(mtls_cert),
      act~,
    ) {
    Ok(token) => token
    Err(error) => return Err(error)
  }
  self.tell("grant.success", data={ "client_id": Json::string(client_id) })
  Ok({
    "access_token": Json::string(access_token),
    "issued_token_type": Json::string(token_type_access),
    "token_type": Json::string(
      if dpop_jkt is Some(_) {
        "DPoP"
      } else {
        "Bearer"
      },
    ),
    "expires_in": Json::number(
      self.issued_token_lifetime(access_token).to_double(),
    ),
    "scope": Json::string(self.issued_token_scope(access_token)),
  })
}
