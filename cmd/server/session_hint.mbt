///|
let issuer_verification_keys : Ref[Array[Json]] = Ref([])

///|
/// Logout hints may be expired (upstream IdToken.validate), but their issuer,
/// subject, audience, registered algorithm and signature must still be valid.
fn verify_logout_hint(
  token : String,
  provider : @oidc.Provider,
  now : Int64,
) -> Json raise BadInput {
  let parts = token.split(".").collect()
  guard parts.length() == 3 else { raise BadInput("Malformed id_token_hint") }
  let header = hint_json(parts[0])
  let payload = hint_json(parts[1])
  guard payload is Object(fields) && header is { "alg": String(alg), .. } else {
    raise BadInput("Malformed id_token_hint")
  }
  let client_id = id_token_audience(payload).unwrap_or("")
  let client = match provider.client(client_id) {
    Some(client) => client
    None => raise BadInput("Unrecognized id_token_hint audience")
  }
  guard alg == client.jose.id_token_alg() &&
    fields.get("iss") == Some(Json::string(provider.issuer())) &&
    fields.get("sub") is Some(String(subject)) &&
    !subject.is_empty() else {
    raise BadInput("id_token_hint claims or algorithm mismatch")
  }
  if fields.get("nbf") is Some(Number(n, ..)) &&
    n.to_int64() > now + provider.clock_tolerance() {
    raise BadInput("id_token_hint not active yet")
  }
  let keys = if alg.has_prefix("HS") {
    match client.jwt_secret {
      Some(secret) =>
        [
          Json::object({
            "kty": "oct",
            "k": Json::string(
              @base64.encode(@utf8.encode(secret), padding=false, url_safe=true),
            ),
          }),
        ]
      None => []
    }
  } else {
    issuer_verification_keys.val
  }
  guard keys.any(json => {
    match @oidc.JoseKey::new(json) {
      Ok(key) =>
        key.verify(token, [alg], check_kid=!alg.has_prefix("HS")) is Ok(_)
      _ => false
    }
  }) else {
    raise BadInput("Invalid id_token_hint signature")
  }
  payload
}

///|
fn decode_hint_part(part : StringView) -> Bytes raise BadInput {
  let sb = StringBuilder()
  sb.write_string(part.to_owned())
  while sb.to_string().length() % 4 != 0 {
    sb.write_char('=')
  }
  @base64.decode(sb.to_string(), url_safe=true) catch {
    _ => raise BadInput("Malformed id_token_hint")
  }
}

///|
fn hint_json(part : StringView) -> Json raise BadInput {
  let bytes = decode_hint_part(part)
  let text = @utf8.decode(bytes) catch {
    _ => raise BadInput("Malformed id_token_hint")
  }
  @json.parse(text) catch {
    _ => raise BadInput("Malformed id_token_hint")
  }
}

///|
fn id_token_audience(payload : Json) -> String? {
  match payload {
    Object(fields) =>
      match fields.get("aud") {
        Some(String(value)) => Some(value)
        Some(Array(items)) =>
          match items {
            [String(value), ..] => Some(value)
            _ => None
          }
        _ => None
      }
    _ => None
  }
}

///|
fn id_token_string_claim(payload : Json, name : String) -> String? {
  match payload {
    Object(fields) =>
      match fields.get(name) {
        Some(String(value)) => Some(value)
        _ => None
      }
    _ => None
  }
}

///|
/// Deliver a signed logout token to every client that registered a back-channel
/// logout URI. Network failures are isolated per client.
async fn send_backchannel_logouts(
  provider : @oidc.Provider,
  engine : @oidc.AuthorizationServer,
  sid : String,
  subject : String,
  only_client_id~ : String? = None,
) -> Unit {
  // Upstream features.backchannelLogout gates the tokens as well as discovery.
  if !provider.features().backchannel_logout() {
    return
  }
  for client_id in provider.client_ids() {
    if only_client_id is Some(wanted) && client_id != wanted {
      continue
    }
    match provider.client(client_id) {
      Some(client) =>
        if client.backchannel_logout_uri is Some(uri) {
          match engine.logout_token(client_id, sid, subject) {
            Ok(token) => {
              let body = "logout_token=" + @oidc.form_encode(token)
              let failed = Ref(false)
              let _ = (@http.post_text(uri, body, headers={
                "Content-Type": "application/x-www-form-urlencoded",
              })
              |> ignore) catch {
                _ => failed.val = true
              }
              if failed.val {
                metrics.record("backchannel.error")
              } else {
                metrics.record("backchannel.success")
              }
            }
            Err(_) => ()
          }
        }
      None => ()
    }
  }
}
