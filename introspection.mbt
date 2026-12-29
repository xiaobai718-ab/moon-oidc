///|
/// Introspection answers in the shape the client asked for (upstream's
/// `features.jwtIntrospection`).
///
/// RFC 7662 answers with a JSON object. A deployment that wants the answer signed — so a
/// resource server can tell it came from this issuer — registers the algorithm on the
/// client, and the host serves the JWT instead (RFC 9701: a compact JWT with
/// `typ=token-introspection+jwt` whose `token_introspection` member is the RFC 7662
/// object, and `iss`/`aud`/`iat` sit next to it). The client may also require the JWT
/// encrypted to its registered key.

///|
/// What the introspection endpoint should send.
pub(all) enum IntrospectionResponse {
  /// The plain RFC 7662 object, served as `application/json`.
  Plain(Json)
  /// A compact JWT whose payload carries the introspection object; served as
  /// `application/token-introspection+jwt`.
  Signed(String)
}

///|
/// The algorithms this build can sign an introspection answer with: the one it
/// also signs ID Tokens with. Published in the discovery document and enforced
/// when a client registers the algorithm, so a client never names an algorithm
/// the deployment would then have to ignore.
pub fn introspection_signing_alg_values() -> Array[String] {
  ["RS256"]
}

///|
/// The introspection answer in the response shape the client negotiated. When the
/// client registered a signed or encrypted response and the request asks for
/// `Accept: application/token-introspection+jwt`, the answer is wrapped in the
/// introspection JWT; a client that requires encryption is refused without that
/// Accept value (upstream does the same).
pub fn AuthorizationServer::introspect_response(
  self : AuthorizationServer,
  token : String,
  client_id : String,
  accept_jwt~ : Bool = true,
) -> Result[IntrospectionResponse, OAuthError] {
  let answer = self.introspect(token, client_id)
  let client = match self.provider.client(client_id) {
    Some(client) => client
    None => return Ok(Plain(answer))
  }
  let signed_alg = client.introspection_signed_response_alg
  let enc_alg = client.introspection_encrypted_response_alg
  if !self.provider.features().jwt_introspection() ||
    (signed_alg is None && enc_alg is None) {
    return Ok(Plain(answer))
  }
  if enc_alg is Some(_) && !accept_jwt {
    return Err(
      oauth_error(
        "invalid_request", "introspection must be requested with Accept: application/token-introspection+jwt for this client",
      ),
    )
  }
  if !accept_jwt {
    return Ok(Plain(answer))
  }
  let alg = signed_alg.unwrap_or("RS256")
  guard self.provider
    .enabled_jwa()
    .introspection_signing_alg_values()
    .contains(alg) else {
    return Err(
      oauth_error("server_error", "Unsupported introspection signing algorithm"),
    )
  }
  let now = (self.clock)()
  let payload : Map[String, Json] = {
    "token_introspection": answer,
    "iss": Json::string(self.provider.issuer),
    "aud": Json::string(client_id),
    "iat": Json::number(now.to_double()),
  }
  let signed = match
    self.sign_for_client(client_id, "introspection", Json::object(payload)) {
    Ok(signed) => signed
    Err(error) => return Err(error)
  }
  match enc_alg {
    Some(enc_alg_name) =>
      match
        self.encrypt_jwt_for_client(
          client,
          signed,
          enc_alg_name,
          client.introspection_encrypted_response_enc,
          client_id,
        ) {
        Ok(jwt) => Ok(Signed(jwt))
        Err(error) => Err(error)
      }
    None => Ok(Signed(signed))
  }
}

///|
/// Convenience wrapper for callers that always want the signed shape when the
/// client registered one.
pub fn AuthorizationServer::introspect_for(
  self : AuthorizationServer,
  token : String,
  client_id : String,
) -> IntrospectionResponse {
  match self.introspect_response(token, client_id) {
    Ok(response) => response
    Err(_) => Plain(self.introspect(token, client_id))
  }
}
