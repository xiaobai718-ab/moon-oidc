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
/// Verify an `id_token_hint` against the active signing key and return its
/// claims. A hint is only an optimisation; a bad signature is a request error.
fn verify_id_token_hint(
  token : String,
  key : @rsa.PublicKey,
  issuer : String,
  now : Int64,
) -> Json raise BadInput {
  let parts = token.split(".").collect()
  guard parts.length() == 3 else { raise BadInput("Malformed id_token_hint") }
  let header = hint_json(parts[0])
  guard header is { "alg": String("RS256"), .. } else {
    raise BadInput("Unsupported id_token_hint algorithm")
  }
  let signature = decode_hint_part(parts[2])
  let input = parts[0].to_owned() + "." + parts[1].to_owned()
  guard key.verify(@utf8.encode(input), signature) else {
    raise BadInput("Invalid id_token_hint signature")
  }
  let payload = hint_json(parts[1])
  guard payload is Object(fields) else {
    raise BadInput("Malformed id_token_hint")
  }
  guard fields.get("iss") == Some(Json::string(issuer)) else {
    raise BadInput("id_token_hint issuer mismatch")
  }
  let expires = match fields.get("exp") {
    Some(Number(value, ..)) => value.to_int64()
    _ => raise BadInput("id_token_hint has no expiry")
  }
  guard expires > now else { raise BadInput("Expired id_token_hint") }
  payload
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
