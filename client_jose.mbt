///|
/// Algorithm preferences and general public JWKs for a client. Legacy RSA-only
/// Client.jwks remains source-compatible; a configured general key set supersedes
/// that fallback so key-use and algorithm restrictions cannot be bypassed.
#derive(Eq, Debug)
pub struct ClientJose {
  priv keys : Array[Json]
  priv id_token_alg : String
  priv auth_alg : String?
}

///|
pub fn ClientJose::default() -> ClientJose {
  { keys: [], id_token_alg: "RS256", auth_alg: None, }
}

///|

///|
/// RFC 7518 JWK EC coordinates are fixed-length octet strings. Some producers
/// trim leading zero octets (emitting a shorter base64url value), which the
/// curve point parser rejects; pad them back to the curve size.
fn normalized_ec_coordinate(
  value : String,
  size : Int32,
) -> Result[String, String] {
  let bytes = decode_b64url(value) catch {
    _ => return Err("Invalid EC coordinate")
  }
  if bytes.length() == size {
    return Ok(value)
  }
  if bytes.length() == 0 || bytes.length() > size {
    return Err("Invalid EC coordinate")
  }
  let padded : Array[Byte] = []
  let pad = size - bytes.length()
  let mut index = 0
  while index < pad {
    padded.push((0).to_byte())
    index += 1
  }
  for byte in bytes {
    padded.push(byte)
  }
  Ok(@base64.encode(Bytes::from_array(padded), url_safe=true, padding=false))
}

///|
fn normalized_public_jwk(json : Json) -> Result[Json, String] {
  guard json is Object(fields) else {
    return Err("Client JWK must be an object")
  }
  let copy : Map[String, Json] = Map([])
  for name, value in fields {
    copy[name] = value
  }
  if !copy.contains("kty") {
    copy["kty"] = Json::string("RSA")
  }
  guard !["d", "p", "q", "dp", "dq", "qi", "oth", "k"].any(name => {
    copy.contains(name)
  }) else {
    return Err("Client JWKS must contain only public keys")
  }
  match copy.get("kty") {
    Some(String("EC")) =>
      match copy.get("crv") {
        Some(String(crv)) => {
          let size = match crv {
            "P-256" => 32
            "P-384" => 48
            "P-521" => 66
            _ => 0
          }
          if size > 0 {
            let x = match copy.get("x") {
              Some(String(value)) =>
                match normalized_ec_coordinate(value, size) {
                  Ok(padded) => padded
                  Err(reason) => return Err(reason)
                }
              _ => return Err("Client JWK is missing x")
            }
            let y = match copy.get("y") {
              Some(String(value)) =>
                match normalized_ec_coordinate(value, size) {
                  Ok(padded) => padded
                  Err(reason) => return Err(reason)
                }
              _ => return Err("Client JWK is missing y")
            }
            copy["x"] = Json::string(x)
            copy["y"] = Json::string(y)
          }
        }
        _ => ()
      }
    _ => ()
  }
  match JoseKey::new(Json::object(copy)) {
    Ok(_) => Ok(Json::object(copy))
    Err(error) => Err(error)
  }
}

///|
pub fn ClientJose::new(
  keys~ : Array[Json] = [],
  id_token_alg~ : String = "RS256",
  auth_alg~ : String? = None,
) -> Result[ClientJose, String] {
  guard jose_signing_algorithms().contains(id_token_alg) &&
    (match auth_alg {
      Some(alg) => jose_signing_algorithms().contains(alg)
      None => true
    }) else {
    return Err("Unsupported client signing algorithm")
  }
  let public_keys : Array[Json] = []
  for key in keys {
    match normalized_public_jwk(key) {
      Ok(key) => public_keys.push(key)
      Err(error) => return Err(error)
    }
  }
  Ok({ keys: public_keys, id_token_alg, auth_alg, })
}

///|
pub fn ClientJose::id_token_alg(self : ClientJose) -> String {
  self.id_token_alg
}

///|
pub fn ClientJose::auth_alg(self : ClientJose) -> String? {
  self.auth_alg
}

///|
pub fn Client::jose_public_keys(self : Client) -> Array[Json] {
  if self.jose.keys.is_empty() {
    self.jwks.map(jwk_entry)
  } else {
    self.jose.keys.copy()
  }
}

///|
fn Client::verify_jose(self : Client, token : String, alg : String) -> Bool {
  if alg.has_prefix("HS") {
    let secret = match self.jwt_secret {
      Some(secret) => secret
      None => return false
    }
    let key = JoseKey::new({
      "kty": "oct",
      "k": Json::string(
        @base64.encode(@utf8.encode(secret), url_safe=true, padding=false),
      ),
    })
    return match key {
      Ok(key) => key.verify(token, [alg], check_kid=false) is Ok(_)
      _ => false
    }
  }
  self
  .jose_public_keys()
  .any(json => {
    match JoseKey::new(json) {
      Ok(key) => key.verify(token, [alg]) is Ok(_)
      _ => false
    }
  })
}

///|
fn valid_client_jose(client : Client, enabled : EnabledJwa) -> Bool {
  enabled.id_token_signing_alg_values().contains(client.jose.id_token_alg) &&
  (match client.jose.auth_alg {
    None => true
    Some(alg) =>
      enabled.client_auth_signing_alg_values().contains(alg) &&
      (
        (client.auth_method == client_auth_secret_jwt && alg.has_prefix("HS")) ||
        (
          client.auth_method == client_auth_private_key_jwt &&
          !alg.has_prefix("HS")
        )
      )
  })
}

///|
fn client_jose_from_fields(
  fields : Map[String, Json],
  keys : Array[Json],
) -> Result[ClientJose, String] {
  let id_token_alg = match
    registration_optional_string(fields, "id_token_signed_response_alg") {
    Ok(value) => value.unwrap_or("RS256")
    Err(error) => return Err(error)
  }
  let auth_alg = match
    registration_optional_string(fields, "token_endpoint_auth_signing_alg") {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  ClientJose::new(keys~, id_token_alg~, auth_alg~)
}
