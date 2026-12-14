///|
/// Introspection answers in the shape the client asked for (upstream's
/// `features.jwtIntrospection`).
///
/// RFC 7662 answers with a JSON object. A deployment that wants the answer signed — so a
/// resource server can tell it came from this issuer — registers the algorithm on the
/// client, and the host serves the JWT instead. The payload is the same introspection
/// object, so a reader that understands one understands the other.

///|
/// What the introspection endpoint should send.
pub(all) enum IntrospectionResponse {
  /// The plain RFC 7662 object, served as `application/json`.
  Plain(Json)
  /// A compact JWT whose payload is that object, served as `application/jwt`.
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
/// The introspection answer for this client, signed when it registered
/// `introspection_signed_response_alg` with an algorithm this build signs.
pub fn AuthorizationServer::introspect_for(
  self : AuthorizationServer,
  token : String,
  client_id : String,
) -> IntrospectionResponse {
  let answer = self.introspect(token, client_id)
  let alg = match self.provider.client(client_id) {
    Some(client) => client.introspection_signed_response_alg
    None => None
  }
  match alg {
    Some(name) if introspection_signing_alg_values().contains(name) =>
      Signed((self.sign)(answer))
    _ => Plain(answer)
  }
}
