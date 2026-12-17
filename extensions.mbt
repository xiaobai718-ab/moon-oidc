///|
/// Extension points mirroring upstream `Provider::registerGrantType` and
/// `Provider::registerResponseMode`.

///|
/// A custom token-endpoint grant handler. The host authenticates the client
/// before calling it and passes an immutable copy of the request's form fields.
pub type CustomGrantHandler = (AuthorizationServer, Client, Map[String, String]) -> Result[
  Json,
  OAuthError,
]

///|
pub(all) struct CustomGrantRegistration {
  parameters : Array[String]
  handler : CustomGrantHandler
}

///|
/// What a custom response mode handler asks the host to deliver.
pub(all) enum CustomResponseModeResult {
  /// A redirect with a Location header.
  Redirect(String)
  /// An HTML document (`text/html; charset=utf-8`).
  Html(String)
  /// A body with an explicit content type.
  Text(String, String)
  /// A JSON document.
  Json(Json)
}

///|
pub type CustomResponseModeHandler = (String, Array[(String, String)]) -> CustomResponseModeResult

///|
pub fn Provider::register_grant_type(
  self : Provider,
  grant_type : String,
  handler : CustomGrantHandler,
  parameters~ : Array[String] = [],
) -> Provider {
  let normalized : Array[String] = []
  for name in parameters {
    if !normalized.contains(name) {
      normalized.push(name)
    }
  }
  self.custom_grants[grant_type] = { parameters: normalized, handler, }
  self
}

///|
pub fn Provider::custom_grant(
  self : Provider,
  grant_type : String,
) -> CustomGrantRegistration? {
  self.custom_grants.get(grant_type)
}

///|
pub fn Provider::custom_grant_types(self : Provider) -> Array[String] {
  let names : Array[String] = []
  for name, _ in self.custom_grants {
    names.push(name)
  }
  names.sort()
  names
}

///|
pub fn Provider::register_response_mode(
  self : Provider,
  name : String,
  handler : CustomResponseModeHandler,
) -> Provider {
  self.custom_response_modes[name] = handler
  self
}

///|
pub fn Provider::custom_response_mode(
  self : Provider,
  name : String,
) -> CustomResponseModeHandler? {
  self.custom_response_modes.get(name)
}

///|
pub fn Provider::custom_response_modes(self : Provider) -> Array[String] {
  let names : Array[String] = []
  for name, _ in self.custom_response_modes {
    names.push(name)
  }
  names.sort()
  names
}
