///|
#derive(Eq, Debug)
pub(all) struct CibaClient {
  delivery_mode : String?
  user_code_parameter : Bool
  request_signing_alg : String?
}

///|
pub fn CibaClient::default() -> CibaClient {
  {
    delivery_mode: None,
    user_code_parameter: false,
    request_signing_alg: None,
  }
}

///|
pub fn CibaClient::new(
  delivery_mode~ : String? = None,
  user_code_parameter~ : Bool = false,
  request_signing_alg~ : String? = None,
) -> Result[CibaClient, String] {
  guard delivery_mode is None ||
    ["poll", "ping"].any(mode => Some(mode) == delivery_mode) else {
    return Err("Unsupported backchannel_token_delivery_mode")
  }
  guard request_signing_alg is None ||
    jose_signing_algorithms().any(alg => {
      !alg.has_prefix("HS") && Some(alg) == request_signing_alg
    }) else {
    return Err("Unsupported backchannel_authentication_request_signing_alg")
  }
  Ok({ delivery_mode, user_code_parameter, request_signing_alg, })
}

///|
fn ciba_client_from_fields(
  fields : Map[String, Json],
) -> Result[CibaClient, String] {
  let delivery_mode = match
    registration_optional_string(fields, "backchannel_token_delivery_mode") {
    Ok(mode) => mode
    Err(reason) => return Err(reason)
  }
  let request_signing_alg = match
    registration_optional_string(
      fields, "backchannel_authentication_request_signing_alg",
    ) {
    Ok(alg) => alg
    Err(reason) => return Err(reason)
  }
  let user_code_parameter = match
    fields.get("backchannel_user_code_parameter") {
    None | Some(False) => false
    Some(True) => true
    _ => return Err("backchannel_user_code_parameter must be boolean")
  }
  CibaClient::new(delivery_mode~, request_signing_alg~, user_code_parameter~)
}

///|
fn valid_ciba_client(
  client : Client,
  modes : Array[String],
  enabled : EnabledJwa,
) -> Bool {
  if !client.grant_types.contains(grant_type_ciba) {
    return true
  }
  guard client.ciba.delivery_mode is Some(mode) && modes.contains(mode) else {
    return false
  }
  if mode != "poll" && client.client_notification_endpoint is None {
    return false
  }
  match client.ciba.request_signing_alg {
    Some(alg) =>
      enabled.request_object_signing_alg_values().contains(alg) &&
      !alg.has_prefix("HS")
    None => true
  }
}

///|
fn valid_notification_bearer(token : String) -> Bool {
  guard !token.is_empty() && token.length() <= 1024 else { return false }
  let mut padding = false
  let mut characters = 0
  for char in token {
    if char == '=' {
      padding = true
      continue
    }
    if padding {
      return false
    }
    guard (char >= 'a' && char <= 'z') ||
      (char >= 'A' && char <= 'Z') ||
      (char >= '0' && char <= '9') ||
      "._~+/-".contains(char.to_string()) else {
      return false
    }
    characters += 1
  }
  characters > 0
}
