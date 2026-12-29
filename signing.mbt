///|
/// The host selects its signing key by algorithm and purpose. Claims and the
/// JOSE type are separate so KMS-backed hosts can produce the same wire format.
pub type JoseSigner = (Json, String, String?) -> Result[String, String]

///|
pub fn AuthorizationServer::set_jose_signer(
  self : AuthorizationServer,
  sign : JoseSigner,
) -> Unit {
  self.jose_signer = Some(sign)
}

///|
fn AuthorizationServer::sign_for_client(
  self : AuthorizationServer,
  client_id : String,
  purpose : String,
  claims : Json,
) -> Result[String, OAuthError] {
  let client = match self.provider.client(client_id) {
    Some(client) => client
    None => return Err(oauth_error("server_error", "Signing client is unknown"))
  }
  let alg = match purpose {
    "userinfo" => client.userinfo_signed_response_alg.unwrap_or("RS256")
    "introspection" =>
      client.introspection_signed_response_alg.unwrap_or("RS256")
    "authorization" =>
      client.authorization_signed_response_alg.unwrap_or("RS256")
    _ => client.jose.id_token_alg()
  }
  let typ = match purpose {
    "authorization" => Some("oauth-authz-resp+jwt")
    "introspection" => Some("token-introspection+jwt")
    _ => None
  }
  let result = if alg.has_prefix("HS") {
    match client.jwt_secret {
      Some(secret) =>
        match
          JoseKey::new({
            "kty": "oct",
            "k": Json::string(
              @base64.encode(@utf8.encode(secret), padding=false, url_safe=true),
            ),
          }) {
          Ok(key) => key.sign(claims, alg, typ~)
          Err(error) => Err(error)
        }
      None => Err("Client has no symmetric signing secret")
    }
  } else {
    match self.provider.issuer_jwks() {
      Some(jwks) => jwks.sign_jwt(claims, alg, typ~)
      None =>
        match self.jose_signer {
          Some(sign) => sign(claims, alg, typ)
          None if alg == "RS256" =>
            Ok(
              match purpose {
                "authorization" => (self.sign_response)(claims)
                "introspection" => (self.sign_introspection)(claims)
                _ => (self.sign)(claims)
              },
            )
          None => Err("No issuer key supports the requested signing algorithm")
        }
    }
  }
  match result {
    Ok(token) => Ok(token)
    Err(reason) => Err(oauth_error("server_error", reason))
  }
}

///|
fn AuthorizationServer::signed_id_token(
  self : AuthorizationServer,
  client_id : String,
  claims : Json,
) -> Result[String, OAuthError] {
  match self.sign_for_client(client_id, "id_token", claims) {
    Ok(signed) => self.seal_id_token(client_id, signed)
    Err(error) => Err(error)
  }
}

///|
fn AuthorizationServer::id_token_hash(
  self : AuthorizationServer,
  client_id : String,
  value : String,
) -> String {
  let alg = self.provider
    .client(client_id)
    .map(c => c.jose.id_token_alg())
    .unwrap_or("RS256")
  let kind = if alg == "Ed25519" || alg == "EdDSA" {
    @sha2.Sha512
  } else {
    jose_hash(alg)
  }
  let digest = @sha2.hash(@utf8.encode(value), kind~)
  @base64.encode(digest[:digest.length() / 2], padding=false, url_safe=true)
}
