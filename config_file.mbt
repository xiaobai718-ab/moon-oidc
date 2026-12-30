///|
/// A loaded application configuration: the validated provider registry plus the
/// account adapter records from the same file. Hosts never hardcode either.
pub struct AppConfig {
  priv provider : Provider
  priv accounts : AccountStore
}

///|
pub fn AppConfig::provider(self : AppConfig) -> Provider {
  self.provider
}

///|
pub fn AppConfig::accounts(self : AppConfig) -> AccountStore {
  self.accounts
}

///|
fn config_object(json : Json) -> Result[Map[String, Json], ConfigError] {
  match json {
    Object(fields) => Ok(fields)
    _ => Err(InvalidConfig("the configuration must be a JSON object"))
  }
}

///|
fn require_string(
  fields : Map[String, Json],
  name : String,
) -> Result[String, ConfigError] {
  match fields.get(name) {
    Some(String(value)) if !value.is_empty() => Ok(value)
    Some(String(_)) => Err(InvalidConfig("empty value for " + name))
    Some(_) => Err(InvalidConfig(name + " must be a string"))
    None => Err(InvalidConfig("missing " + name))
  }
}

///|
fn optional_string(
  fields : Map[String, Json],
  name : String,
) -> Result[String?, ConfigError] {
  match fields.get(name) {
    Some(String(value)) => Ok(Some(value))
    Some(Null) => Ok(None)
    Some(_) => Err(InvalidConfig(name + " must be a string"))
    None => Ok(None)
  }
}

///|
/// A boolean client-metadata member, absent means no value was registered.
fn optional_bool(
  fields : Map[String, Json],
  name : String,
) -> Result[Bool?, ConfigError] {
  match fields.get(name) {
    Some(True) => Ok(Some(true))
    Some(False) => Ok(Some(false))
    Some(Null) => Ok(None)
    Some(_) => Err(InvalidConfig(name + " must be a boolean"))
    None => Ok(None)
  }
}

///|
/// A string option that defaults to "" — a credential names its type either with a
/// `vct` or with an mdoc document type, and the engine decides which one is
/// required, so the parser leaves that judgement to validation.
fn optional_string_or_empty(
  fields : Map[String, Json],
  name : String,
) -> Result[String, ConfigError] {
  match optional_string(fields, name) {
    Ok(Some(value)) => Ok(value)
    Ok(None) => Ok("")
    Err(error) => Err(error)
  }
}

///|
fn require_bool(
  fields : Map[String, Json],
  name : String,
  default~ : Bool,
) -> Result[Bool, ConfigError] {
  match fields.get(name) {
    Some(True) => Ok(true)
    Some(False) => Ok(false)
    Some(_) => Err(InvalidConfig(name + " must be a boolean"))
    None => Ok(default)
  }
}

///|
fn require_string_array(
  fields : Map[String, Json],
  name : String,
) -> Result[Array[String], ConfigError] {
  match fields.get(name) {
    Some(Array(items)) => {
      let values : Array[String] = []
      for item in items {
        match item {
          String(value) => values.push(value)
          _ => return Err(InvalidConfig(name + " must contain only strings"))
        }
      }
      Ok(values)
    }
    Some(_) => Err(InvalidConfig(name + " must be an array of strings"))
    None => Err(InvalidConfig("missing " + name))
  }
}

///|
fn optional_string_array(
  fields : Map[String, Json],
  name : String,
) -> Result[Array[String], ConfigError] {
  match fields.get(name) {
    Some(Array(_)) => require_string_array(fields, name)
    Some(_) => Err(InvalidConfig(name + " must be an array of strings"))
    None => Ok([])
  }
}

///|
/// Inline public JWKs for `private_key_jwt`. Only RSA keys are in this profile;
/// malformed entries fail configuration rather than degrading to no auth.
fn parse_jwks(
  fields : Map[String, Json],
  name : String,
) -> Result[Array[Jwk], ConfigError] {
  match fields.get(name) {
    Some(Array(items)) => {
      let keys : Array[Jwk] = []
      for item in items {
        let entry = match config_object(item) {
          Ok(entry) => entry
          Err(error) => return Err(error)
        }
        let kty = match optional_string(entry, "kty") {
          Ok(Some(kty)) => kty
          Ok(None) => "RSA"
          Err(error) => return Err(error)
        }
        if kty != "RSA" {
          match normalized_public_jwk(item) {
            Ok(_) => ()
            Err(error) => return Err(InvalidConfig(error))
          }
          continue
        }
        let kid = match require_string(entry, "kid") {
          Ok(value) => value
          Err(error) => return Err(error)
        }
        let n = match require_string(entry, "n") {
          Ok(value) => value
          Err(error) => return Err(error)
        }
        let e = match require_string(entry, "e") {
          Ok(value) => value
          Err(error) => return Err(error)
        }
        keys.push({ kid, n, e, })
      }
      Ok(keys)
    }
    Some(_) => Err(InvalidConfig(name + " must be an array"))
    None => Ok([])
  }
}

///|
/// Parse the optional `features` table (upstream `configuration.features`). Accepts both
/// upstream shapes: `"userinfo": false` and `"userinfo": { "enabled": false }`.
fn parse_features(fields : Map[String, Json]) -> Result[Features, ConfigError] {
  let table = match fields.get("features") {
    None =>
      match Features::new() {
        Ok(features) => return Ok(features)
        Err(reason) => return Err(InvalidConfig(reason))
      }
    Some(Object(table)) => table
    Some(_) => return Err(InvalidConfig("features must be an object"))
  }
  let read = fn(name : String) -> Result[Bool?, ConfigError] {
    match table.get(name) {
      None => Ok(None)
      Some(True) => Ok(Some(true))
      Some(False) => Ok(Some(false))
      Some(Object(entry)) =>
        match entry.get("enabled") {
          None => Ok(None)
          Some(True) => Ok(Some(true))
          Some(False) => Ok(Some(false))
          Some(_) =>
            Err(InvalidConfig("features.\{name}.enabled must be a boolean"))
        }
      Some(_) =>
        Err(
          InvalidConfig(
            "features.\{name} must be a boolean or an object with enabled",
          ),
        )
    }
  }
  let known = [
    "userinfo", "introspection", "revocation", "deviceFlow", "ciba", "pushedAuthorizationRequests",
    "registration", "registrationManagement", "rpInitiatedLogout", "backchannelLogout",
    "jwtUserinfo", "jwtIntrospection", "webMessageResponseMode", "attestClientAuth",
    "clientIdMetadataDocument", "openid4vci", "claimsParameter", "clientCredentials",
    "devInteractions", "dPoP", "encryption", "fapi", "jwtResponseModes", "requestObjects",
    "resourceIndicators", "richAuthorizationRequests", "rpMetadataChoices", "externalSigningSupport",
    "tokenExchange", "mTLS",
  ]
  for name, _ in table {
    guard known.contains(name) else {
      return Err(InvalidConfig("unknown feature: " + name))
    }
  }
  let userinfo = match read("userinfo") {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let introspection = match read("introspection") {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let revocation = match read("revocation") {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let device_flow = match read("deviceFlow") {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let ciba = match read("ciba") {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let pushed_authorization_requests = match
    read("pushedAuthorizationRequests") {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let require_pushed_authorization_requests = match
    table.get("pushedAuthorizationRequests") {
    Some(Object(entry)) =>
      match entry.get("requirePushedAuthorizationRequests") {
        None | Some(False) => false
        Some(True) => true
        Some(_) =>
          return Err(
            InvalidConfig(
              "features.pushedAuthorizationRequests.requirePushedAuthorizationRequests must be a boolean",
            ),
          )
      }
    _ => false
  }
  let registration = match read("registration") {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let (registration_initial_access_token, registration_policies) = match
    table.get("registration") {
    Some(Object(entry)) => {
      let mode = match entry.get("initialAccessToken") {
        None | Some(False) => RegistrationInitialAccessDisabled
        Some(True) => RegistrationInitialAccessAdapterBacked
        Some(String(value)) if !value.is_empty() =>
          RegistrationInitialAccessStatic(value)
        Some(String(_)) =>
          return Err(
            InvalidConfig(
              "features.registration.initialAccessToken must be a non-empty string or boolean",
            ),
          )
        Some(_) =>
          return Err(
            InvalidConfig(
              "features.registration.initialAccessToken must be a string or boolean",
            ),
          )
      }
      let policies = match entry.get("policies") {
        None => []
        Some(Object(policy_table)) => {
          let names : Array[String] = []
          for name, _ in policy_table {
            guard !name.is_empty() else {
              return Err(
                InvalidConfig(
                  "features.registration.policies names must not be empty",
                ),
              )
            }
            names.push(name)
          }
          names.sort()
          names
        }
        Some(_) =>
          return Err(
            InvalidConfig("features.registration.policies must be an object"),
          )
      }
      (mode, policies)
    }
    _ => (RegistrationInitialAccessDisabled, [])
  }
  let registration_management = match read("registrationManagement") {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let registration_rotate_access_token = match
    table.get("registrationManagement") {
    Some(Object(entry)) =>
      match entry.get("rotateRegistrationAccessToken") {
        None => true
        Some(True) => true
        Some(False) => false
        Some(_) =>
          return Err(
            InvalidConfig(
              "features.registrationManagement.rotateRegistrationAccessToken must be a boolean",
            ),
          )
      }
    _ => true
  }
  let rp_initiated_logout = match read("rpInitiatedLogout") {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let backchannel_logout = match read("backchannelLogout") {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let jwt_userinfo = match read("jwtUserinfo") {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let jwt_introspection = match read("jwtIntrospection") {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let web_message_response_mode = match read("webMessageResponseMode") {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let attest_client_auth = match read("attestClientAuth") {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let attest_additional_security_signal = match table.get("attestClientAuth") {
    Some(Object(entry)) =>
      match entry.get("additionalSecuritySignal") {
        None | Some(False) => "false"
        Some(String(value)) if value == "optional" || value == "required" =>
          value
        Some(_) =>
          return Err(
            InvalidConfig(
              "features.attestClientAuth.additionalSecuritySignal must be false, optional, or required",
            ),
          )
      }
    _ => "false"
  }
  let client_id_metadata_document = match read("clientIdMetadataDocument") {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let openid4vci = match read("openid4vci") {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let claims_parameter = match read("claimsParameter") {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let client_credentials = match read("clientCredentials") {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let dev_interactions = match read("devInteractions") {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let dpop = match read("dPoP") {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let encryption = match read("encryption") {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let fapi = match read("fapi") {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let fapi_profile = match table.get("fapi") {
    Some(Object(entry)) =>
      match entry.get("profile") {
        None => None
        Some(String(profile)) if profile == "1.0 Final" || profile == "2.0" =>
          Some(profile)
        Some(_) =>
          return Err(InvalidConfig("'profile' must be '1.0 Final' or '2.0'"))
      }
    _ => None
  }
  let jwt_response_modes = match read("jwtResponseModes") {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let request_objects = match read("requestObjects") {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let require_signed_request_object = match table.get("requestObjects") {
    Some(Object(entry)) =>
      match entry.get("requireSignedRequestObject") {
        None | Some(False) => false
        Some(True) => true
        Some(_) =>
          return Err(
            InvalidConfig(
              "features.requestObjects.requireSignedRequestObject must be a boolean",
            ),
          )
      }
    _ => false
  }
  let resource_indicators = match read("resourceIndicators") {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let rich_authorization_requests = match read("richAuthorizationRequests") {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let rp_metadata_choices = match read("rpMetadataChoices") {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let external_signing_support = match read("externalSigningSupport") {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let token_exchange = match read("tokenExchange") {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  match
    Features::new(
      userinfo~,
      introspection~,
      revocation~,
      device_flow~,
      ciba~,
      pushed_authorization_requests~,
      require_pushed_authorization_requests=Some(
        require_pushed_authorization_requests,
      ),
      registration~,
      registration_management~,
      registration_rotate_access_token=Some(registration_rotate_access_token),
      registration_initial_access_token=Some(registration_initial_access_token),
      registration_policies=Some(registration_policies),
      rp_initiated_logout~,
      backchannel_logout~,
      jwt_userinfo~,
      jwt_introspection~,
      web_message_response_mode~,
      attest_client_auth~,
      attest_additional_security_signal=Some(attest_additional_security_signal),
      client_id_metadata_document~,
      openid4vci~,
      claims_parameter~,
      client_credentials~,
      dev_interactions~,
      dpop~,
      encryption~,
      fapi~,
      fapi_profile~,
      jwt_response_modes~,
      request_objects~,
      require_signed_request_object=Some(require_signed_request_object),
      resource_indicators~,
      rich_authorization_requests~,
      rp_metadata_choices~,
      external_signing_support~,
      token_exchange~,
    ) {
    Ok(features) => Ok(features)
    Err(reason) => Err(InvalidConfig(reason))
  }
}

///|
/// Parse the optional `ttl` table (upstream `configuration.ttl`). Only the artifacts a
/// deployment names are overridden; everything else keeps the upstream default.
fn parse_ttl(fields : Map[String, Json]) -> Result[Ttl, ConfigError] {
  let table = match fields.get("ttl") {
    None =>
      match Ttl::new() {
        Ok(table) => return Ok(table)
        Err(reason) => return Err(InvalidConfig(reason))
      }
    Some(Object(table)) => table
    Some(_) => return Err(InvalidConfig("ttl must be an object"))
  }
  let read = fn(name : String) -> Result[Int64?, ConfigError] {
    match table.get(name) {
      None => Ok(None)
      Some(Number(value, ..)) =>
        if value == value.round() && value > 0.0 {
          Ok(Some(value.to_int64()))
        } else {
          Err(InvalidConfig("ttl.\{name} must be a positive integer"))
        }
      Some(_) => Err(InvalidConfig("ttl.\{name} must be a number"))
    }
  }
  let access_token = match read("access_token") {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let authorization_code = match read("authorization_code") {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let backchannel_authentication_request = match
    read("backchannel_authentication_request") {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let client_credentials = match read("client_credentials") {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let device_code = match read("device_code") {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let grant = match read("grant") {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let id_token = match read("id_token") {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let interaction = match read("interaction") {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let pre_authorized_code = match read("pre_authorized_code") {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let refresh_token = match read("refresh_token") {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let session = match read("session") {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  match
    Ttl::new(
      access_token~,
      authorization_code~,
      backchannel_authentication_request~,
      client_credentials~,
      device_code~,
      grant~,
      id_token~,
      interaction~,
      pre_authorized_code~,
      refresh_token~,
      session~,
    ) {
    Ok(table) => Ok(table)
    Err(reason) => Err(InvalidConfig(reason))
  }
}

///|
/// Parse the optional `routes` table (upstream `configuration.routes`): remap endpoints
/// without touching anything that is not named.
fn parse_routes(fields : Map[String, Json]) -> Result[Routes, ConfigError] {
  let table = match fields.get("routes") {
    None =>
      match Routes::new() {
        Ok(routes) => return Ok(routes)
        Err(reason) => return Err(InvalidConfig(reason))
      }
    Some(Object(table)) => table
    Some(_) => return Err(InvalidConfig("routes must be an object"))
  }
  let read = fn(name : String) -> Result[String?, ConfigError] {
    match table.get(name) {
      None => Ok(None)
      Some(String(value)) => Ok(Some(value))
      Some(_) => Err(InvalidConfig("routes.\{name} must be a string"))
    }
  }
  let authorization = match read("authorization") {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let backchannel_authentication = match read("backchannel_authentication") {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let challenge = match read("challenge") {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let code_verification = match read("code_verification") {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let credential = match read("credential") {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let device_authorization = match read("device_authorization") {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let end_session = match read("end_session") {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let introspection = match read("introspection") {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let jwks = match read("jwks") {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let pushed_authorization_request = match
    read("pushed_authorization_request") {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let registration = match read("registration") {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let revocation = match read("revocation") {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let token = match read("token") {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let userinfo = match read("userinfo") {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  match
    Routes::new(
      authorization~,
      backchannel_authentication~,
      challenge~,
      code_verification~,
      credential~,
      device_authorization~,
      end_session~,
      introspection~,
      jwks~,
      pushed_authorization_request~,
      registration~,
      revocation~,
      token~,
      userinfo~,
    ) {
    Ok(routes) => Ok(routes)
    Err(reason) => Err(InvalidConfig(reason))
  }
}

///|
/// Upstream extraClientMetadata: the configuration file names the extra client
/// metadata properties (`properties`); the validator is code, so a deployment
/// supplies it through `Provider::new(extra_client_metadata~)`.
fn parse_extra_client_metadata(
  fields : Map[String, Json],
) -> Result[ExtraClientMetadata, ConfigError] {
  match fields.get("extra_client_metadata") {
    None => Ok(ExtraClientMetadata::default())
    Some(Object(table)) => {
      for key, _ in table {
        if key != "properties" {
          return Err(InvalidConfig("unknown extra_client_metadata key: " + key))
        }
      }
      let properties = match table.get("properties") {
        None => []
        Some(Array(items)) =>
          match string_array(items) {
            Some(values) => values
            None =>
              return Err(
                InvalidConfig(
                  "extra_client_metadata.properties must contain only strings",
                ),
              )
          }
        Some(_) =>
          return Err(
            InvalidConfig("extra_client_metadata.properties must be an array"),
          )
      }
      match ExtraClientMetadata::new(properties~) {
        Ok(value) => Ok(value)
        Err(reason) => Err(InvalidConfig(reason))
      }
    }
    Some(_) => Err(InvalidConfig("extra_client_metadata must be an object"))
  }
}

///|
/// Parse the optional `clientDefaults` table (upstream `configuration.clientDefaults`).
fn parse_client_defaults(
  fields : Map[String, Json],
) -> Result[ClientDefaults, ConfigError] {
  let default = ClientDefaults::default()
  let table = match fields.get("clientDefaults") {
    None =>
      match fields.get("client_defaults") {
        None => return Ok(default)
        Some(Object(table)) => table
        Some(_) =>
          return Err(InvalidConfig("client_defaults must be an object"))
      }
    Some(Object(table)) => table
    Some(_) => return Err(InvalidConfig("clientDefaults must be an object"))
  }
  let auth_method = match optional_string(table, "token_endpoint_auth_method") {
    Ok(Some(value)) => value
    Ok(None) => default.token_endpoint_auth_method
    Err(error) => return Err(error)
  }
  let response_types = match table.get("response_types") {
    None => default.response_types.copy()
    Some(Array(_)) =>
      match require_string_array(table, "response_types") {
        Ok(values) => values
        Err(error) => return Err(error)
      }
    Some(_) =>
      return Err(
        InvalidConfig("clientDefaults.response_types must be an array"),
      )
  }
  let grant_types = match table.get("grant_types") {
    None => default.grant_types.copy()
    Some(Array(_)) =>
      match require_string_array(table, "grant_types") {
        Ok(values) => values
        Err(error) => return Err(error)
      }
    Some(_) =>
      return Err(InvalidConfig("clientDefaults.grant_types must be an array"))
  }
  let require_signed_request_object = match
    optional_bool(table, "require_signed_request_object") {
    Ok(Some(value)) => value
    Ok(None) => default.require_signed_request_object
    Err(error) => return Err(error)
  }
  let require_pushed_authorization_requests = match
    optional_bool(table, "require_pushed_authorization_requests") {
    Ok(Some(value)) => value
    Ok(None) => default.require_pushed_authorization_requests
    Err(error) => return Err(error)
  }
  let dpop_bound_access_tokens = match
    optional_bool(table, "dpop_bound_access_tokens") {
    Ok(Some(value)) => value
    Ok(None) => default.dpop_bound_access_tokens
    Err(error) => return Err(error)
  }
  let tls_client_certificate_bound_access_tokens = match
    optional_bool(table, "tls_client_certificate_bound_access_tokens") {
    Ok(Some(value)) => value
    Ok(None) => default.tls_client_certificate_bound_access_tokens
    Err(error) => return Err(error)
  }
  let request_object_encryption_alg = match
    optional_string(table, "request_object_encryption_alg") {
    Ok(Some(value)) => Some(value)
    Ok(None) => default.request_object_encryption_alg
    Err(error) => return Err(error)
  }
  let request_object_encryption_enc = match
    optional_string(table, "request_object_encryption_enc") {
    Ok(Some(value)) => Some(value)
    Ok(None) => default.request_object_encryption_enc
    Err(error) => return Err(error)
  }
  Ok({
    token_endpoint_auth_method: auth_method,
    response_types,
    grant_types,
    require_signed_request_object,
    require_pushed_authorization_requests,
    request_object_encryption_alg,
    request_object_encryption_enc,
    dpop_bound_access_tokens,
    tls_client_certificate_bound_access_tokens,
  })
}

///|
fn parse_clients(
  fields : Map[String, Json],
  extra_properties~ : Array[String] = [],
  subject_types~ : Array[String] = ["public"],
  client_defaults~ : ClientDefaults = ClientDefaults::default(),
  features~ : Features = Features::default(),
  mtls_enabled~ : Bool = false,
  certificate_bound_access_tokens~ : Bool = false,
) -> Result[Array[Client], ConfigError] {
  let clients : Array[Client] = []
  match fields.get("clients") {
    Some(Array(items)) =>
      for item in items {
        let entry = match config_object(item) {
          Ok(entry) => entry
          Err(error) => return Err(error)
        }
        let client_id = match require_string(entry, "client_id") {
          Ok(value) => value
          Err(error) => return Err(error)
        }
        let redirect_uris = match require_string_array(entry, "redirect_uris") {
          Ok(value) => value
          Err(error) => return Err(error)
        }
        let scopes = match require_string_array(entry, "scopes") {
          Ok(value) => value
          Err(error) => return Err(error)
        }
        let application_type = match
          optional_string(entry, "application_type") {
          Ok(Some(value)) => value
          Ok(None) => "web"
          Err(error) => return Err(error)
        }
        guard application_type == "web" || application_type == "native" else {
          return Err(InvalidConfig("application_type must be web or native"))
        }
        let client_name = match optional_string(entry, "client_name") {
          Ok(value) => value
          Err(error) => return Err(error)
        }
        let grant_types = match entry.get("grant_types") {
          None => client_defaults.grant_types.copy()
          Some(_) =>
            match optional_string_array(entry, "grant_types") {
              Ok(value) => value
              Err(error) => return Err(error)
            }
        }
        guard grant_types.all(item => !item.is_empty()) else {
          return Err(
            InvalidConfig("grant_types must contain non-empty strings"),
          )
        }
        let response_modes = match
          optional_string_array(entry, "response_modes") {
          Ok(value) => value
          Err(error) => return Err(error)
        }
        guard response_modes.all(item => !item.is_empty()) else {
          return Err(InvalidConfig("response_modes must not be empty strings"))
        }
        let default_max_age = match entry.get("default_max_age") {
          None => None
          Some(Number(value, ..)) =>
            if value >= 0.0 {
              Some(value.to_int64())
            } else {
              return Err(InvalidConfig("default_max_age must not be negative"))
            }
          Some(_) =>
            return Err(InvalidConfig("default_max_age must be a number"))
        }
        // Upstream client metadata response_types: a client may restrict itself
        // to a subset of the deployment's configured response types.
        let client_response_types = match entry.get("response_types") {
          None => client_defaults.response_types.copy()
          Some(_) =>
            match optional_string_array(entry, "response_types") {
              Ok(value) => value
              Err(error) => return Err(error)
            }
        }
        // Upstream client_schema.js: grant_types follows the response types.
        let grant_types = reconcile_grant_types(
          client_response_types, grant_types,
        )
        let auth_method = match
          optional_string(entry, "token_endpoint_auth_method") {
          Ok(Some(auth_method_value)) => auth_method_value
          Ok(None) => client_defaults.token_endpoint_auth_method
          Err(error) => return Err(error)
        }
        // Upstream client metadata subject_type: its default is pairwise only
        // when pairwise is the sole configured subject type.
        let subject_type = match optional_string(entry, "subject_type") {
          Ok(Some(value)) => value
          Ok(None) =>
            if subject_types.length() == 1 && subject_types[0] == "pairwise" {
              "pairwise"
            } else {
              "public"
            }
          Err(error) => return Err(error)
        }
        let sector_identifier_uri = match
          optional_string(entry, "sector_identifier_uri") {
          Ok(value) => value
          Err(error) => return Err(error)
        }
        let secret_hash = match optional_string(entry, "client_secret_hash") {
          Ok(value) => value
          Err(error) => return Err(error)
        }
        let legacy_jwt_secret = match
          optional_string(entry, "client_secret_jwt_key") {
          Ok(value) => value
          Err(error) => return Err(error)
        }
        let raw_secret = match optional_string(entry, "client_secret") {
          Ok(value) => value
          Err(error) => return Err(error)
        }
        if raw_secret is Some(_) &&
          legacy_jwt_secret is Some(_) &&
          raw_secret != legacy_jwt_secret {
          return Err(
            InvalidConfig("client_secret and client_secret_jwt_key disagree"),
          )
        }
        let jwt_secret = match raw_secret {
          Some(secret) => Some(secret)
          None => legacy_jwt_secret
        }
        let secret_hash = if auth_method == client_auth_basic ||
          auth_method == client_auth_post {
          match (secret_hash, raw_secret) {
            (None, Some(secret)) => {
              let salt = @env.rand(16).unwrap_or(b"")
              guard salt.length() == 16 else {
                return Err(InvalidConfig("OS entropy unavailable"))
              }
              Some(hash_password(secret, salt))
            }
            (Some(hash), Some(secret)) => {
              guard verify_password(secret, hash) else {
                return Err(
                  InvalidConfig(
                    "client_secret does not match client_secret_hash",
                  ),
                )
              }
              Some(hash)
            }
            (hash, _) => hash
          }
        } else {
          secret_hash
        }
        let jwks = match parse_jwks(entry, "client_jwks") {
          Ok(value) => value
          Err(error) => return Err(error)
        }
        let public_keys = match entry.get("jwks") {
          Some({ "keys": Array(items), .. }) => items
          Some(_) =>
            return Err(
              InvalidConfig("jwks must be an object containing a keys array"),
            )
          None =>
            match entry.get("client_jwks") {
              Some(Array(items)) => items
              _ => []
            }
        }
        let jose = match client_jose_from_fields(entry, public_keys) {
          Ok(jose) => jose
          Err(error) => return Err(InvalidConfig(error))
        }
        let tls_client_subject = match
          optional_string(entry, "tls_client_auth_subject") {
          Ok(Some(value)) => Some(value)
          Ok(None) =>
            match optional_string(entry, "tls_client_auth_subject_dn") {
              Ok(value) => value
              Err(error) => return Err(error)
            }
          Err(error) => return Err(error)
        }
        let backchannel_logout_uri = match
          optional_string(entry, "backchannel_logout_uri") {
          Ok(value) => value
          Err(error) => return Err(error)
        }
        // Upstream `backchannel_logout_session_required`: a `sid` claim is only
        // released when this is true and a backchannel_logout_uri is registered.
        let backchannel_logout_session_required = match
          optional_bool(entry, "backchannel_logout_session_required") {
          Ok(value) => value.unwrap_or(false)
          Err(error) => return Err(error)
        }
        let post_logout_redirect_uris = match
          optional_string_array(entry, "post_logout_redirect_uris") {
          Ok(value) => value
          Err(error) => return Err(error)
        }
        // OIDC Core 5.2: the client may ask for an encrypted ID Token, which
        // needs its public key in `client_jwks`.
        let id_token_encrypted_response_alg = match
          optional_string(entry, "id_token_encrypted_response_alg") {
          Ok(value) => value
          Err(error) => return Err(error)
        }
        let id_token_encrypted_response_enc = match
          optional_string(entry, "id_token_encrypted_response_enc") {
          Ok(value) => value
          Err(error) => return Err(error)
        }
        let client_notification_endpoint = match
          optional_string(
            entry,
            if entry.contains("backchannel_client_notification_endpoint") {
              "backchannel_client_notification_endpoint"
            } else {
              "client_notification_endpoint"
            },
          ) {
          Ok(value) => value
          Err(error) => return Err(error)
        }
        let introspection_signed_response_alg = match
          optional_string(entry, "introspection_signed_response_alg") {
          Ok(value) => value
          Err(error) => return Err(error)
        }
        let userinfo_signed_response_alg = match
          optional_string(entry, "userinfo_signed_response_alg") {
          Ok(value) => value
          Err(error) => return Err(error)
        }
        let userinfo_encrypted_response_alg = match
          optional_string(entry, "userinfo_encrypted_response_alg") {
          Ok(value) => value
          Err(error) => return Err(error)
        }
        let userinfo_encrypted_response_enc = match
          optional_string(entry, "userinfo_encrypted_response_enc") {
          Ok(value) => value
          Err(error) => return Err(error)
        }
        let introspection_encrypted_response_alg = match
          optional_string(entry, "introspection_encrypted_response_alg") {
          Ok(value) => value
          Err(error) => return Err(error)
        }
        let introspection_encrypted_response_enc = match
          optional_string(entry, "introspection_encrypted_response_enc") {
          Ok(value) => value
          Err(error) => return Err(error)
        }
        let request_object_signing_alg = match
          optional_string(entry, "request_object_signing_alg") {
          Ok(value) => value
          Err(error) => return Err(error)
        }
        let authorization_signed_response_alg = match
          optional_string(entry, "authorization_signed_response_alg") {
          Ok(value) => value
          Err(error) => return Err(error)
        }
        let authorization_encrypted_response_alg = match
          optional_string(entry, "authorization_encrypted_response_alg") {
          Ok(value) => value
          Err(error) => return Err(error)
        }
        let authorization_encrypted_response_enc = match
          optional_string(entry, "authorization_encrypted_response_enc") {
          Ok(value) => value
          Err(error) => return Err(error)
        }
        let default_acr_values = match
          optional_string_array(entry, "default_acr_values") {
          Ok(value) => value
          Err(error) => return Err(error)
        }
        let require_auth_time = match
          require_bool(entry, "require_auth_time", default=false) {
          Ok(value) => value
          Err(error) => return Err(error)
        }
        // Upstream client_schema.js recognizes a feature's client metadata only
        // while that feature is enabled; anything else is stripped.
        let require_signed_request_object = if features.request_objects() {
          match optional_bool(entry, "require_signed_request_object") {
            Ok(Some(value)) => value
            Ok(None) => client_defaults.require_signed_request_object
            Err(error) => return Err(error)
          }
        } else {
          false
        }
        let require_pushed_authorization_requests = if features.pushed_authorization_requests() {
          match optional_bool(entry, "require_pushed_authorization_requests") {
            Ok(Some(value)) => value
            Ok(None) => client_defaults.require_pushed_authorization_requests
            Err(error) => return Err(error)
          }
        } else {
          false
        }
        let dpop_bound_access_tokens = if features.dpop() {
          match optional_bool(entry, "dpop_bound_access_tokens") {
            Ok(Some(value)) => value
            Ok(None) => client_defaults.dpop_bound_access_tokens
            Err(error) => return Err(error)
          }
        } else {
          false
        }
        let tls_client_certificate_bound_access_tokens = if mtls_enabled &&
          certificate_bound_access_tokens {
          match
            optional_bool(entry, "tls_client_certificate_bound_access_tokens") {
            Ok(Some(value)) => value
            Ok(None) =>
              client_defaults.tls_client_certificate_bound_access_tokens
            Err(error) => return Err(error)
          }
        } else {
          false
        }
        let (request_object_encryption_alg, request_object_encryption_enc) = if features.request_objects() &&
          features.encryption() {
          let alg = match
            optional_string(entry, "request_object_encryption_alg") {
            Ok(Some(value)) => Some(value)
            Ok(None) => client_defaults.request_object_encryption_alg
            Err(error) => return Err(error)
          }
          let enc = match
            optional_string(entry, "request_object_encryption_enc") {
            Ok(Some(value)) => Some(value)
            Ok(None) => client_defaults.request_object_encryption_enc
            Err(error) => return Err(error)
          }
          (alg, enc)
        } else {
          (None, None)
        }
        // Upstream extraClientMetadata: a listed extra property on a configured
        // client is kept verbatim; anything unlisted is ignored.
        let extra_metadata : Map[String, Json] = Map([])
        for property in extra_properties {
          if entry.get(property) is Some(value) {
            extra_metadata[property] = value
          }
        }
        clients.push({
          client_id,
          application_type,
          client_name,
          grant_types,
          response_modes,
          default_max_age,
          redirect_uris,
          scopes,
          response_types: client_response_types,
          subject_type,
          sector_identifier_uri,
          sector_identifier: None,
          auth_method,
          secret_hash,
          jwt_secret,
          jwks,
          jose,
          ciba: match ciba_client_from_fields(entry) {
            Ok(value) => value
            Err(reason) => return Err(InvalidConfig(reason))
          },
          tls_client_subject,
          tls_subject_selector: match client_tls_selector(entry) {
            Ok(value) => value
            Err(reason) => return Err(InvalidConfig(reason))
          },
          backchannel_logout_uri,
          backchannel_logout_session_required,
          client_notification_endpoint,
          post_logout_redirect_uris,
          id_token_encrypted_response_alg,
          introspection_signed_response_alg,
          id_token_encrypted_response_enc,
          userinfo_signed_response_alg,
          userinfo_encrypted_response_alg,
          userinfo_encrypted_response_enc,
          introspection_encrypted_response_alg,
          introspection_encrypted_response_enc,
          authorization_signed_response_alg,
          authorization_encrypted_response_alg,
          authorization_encrypted_response_enc,
          request_object_signing_alg,
          require_signed_request_object,
          require_pushed_authorization_requests,
          request_object_encryption_alg,
          request_object_encryption_enc,
          dpop_bound_access_tokens,
          tls_client_certificate_bound_access_tokens,
          default_acr_values,
          require_auth_time,
          extra_metadata,
        })
      }
    Some(_) => return Err(InvalidConfig("clients must be an array"))
    None => return Err(InvalidConfig("missing clients"))
  }
  Ok(clients)
}

///|
fn parse_accounts(
  fields : Map[String, Json],
) -> Result[Array[Account], ConfigError] {
  let accounts : Array[Account] = []
  match fields.get("users") {
    Some(Array(items)) =>
      for item in items {
        let entry = match config_object(item) {
          Ok(entry) => entry
          Err(error) => return Err(error)
        }
        let subject = match require_string(entry, "sub") {
          Ok(value) => value
          Err(error) => return Err(error)
        }
        let username = match require_string(entry, "username") {
          Ok(value) => value
          Err(error) => return Err(error)
        }
        let password_hash = match require_string(entry, "password_hash") {
          Ok(value) => value
          Err(error) => return Err(error)
        }
        let name = match optional_string(entry, "name") {
          Ok(value) => value
          Err(error) => return Err(error)
        }
        let email = match optional_string(entry, "email") {
          Ok(value) => value
          Err(error) => return Err(error)
        }
        let email_verified = match
          require_bool(entry, "email_verified", default=false) {
          Ok(value) => value
          Err(error) => return Err(error)
        }
        accounts.push({
          subject,
          username,
          password_hash,
          name,
          email,
          email_verified,
        })
      }
    Some(_) => return Err(InvalidConfig("users must be an array"))
    None => return Err(InvalidConfig("missing users"))
  }
  Ok(accounts)
}

///|
/// Parse a configuration file into a provider and account store. `issuer_override`
/// lets a host derive the issuer from its own listen address while keeping the
/// file's client registrations; without it the file must name the issuer.
pub fn load_config(
  text : String,
  issuer_override : String?,
) -> Result[AppConfig, ConfigError] {
  let parsed = @json.parse(text) catch {
    _ => return Err(InvalidConfig("the configuration is not valid JSON"))
  }
  let fields = match config_object(parsed) {
    Ok(fields) => fields
    Err(error) => return Err(error)
  }
  let issuer = match issuer_override {
    Some(issuer) => issuer
    None =>
      match require_string(fields, "issuer") {
        Ok(issuer) => issuer
        Err(error) => return Err(error)
      }
  }
  let allow_loopback_http = match
    require_bool(fields, "allow_loopback_http", default=false) {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let trust_proxy_client_cert = match
    require_bool(fields, "trust_proxy_client_cert", default=false) {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let mtls = match fields.get("features") {
    Some(Object(features)) =>
      match features.get("mTLS") {
        Some(Object(options)) => {
          let enabled = match require_bool(options, "enabled", default=false) {
            Ok(value) => value
            Err(error) => return Err(error)
          }
          if enabled {
            let tls = match
              require_bool(options, "tlsClientAuth", default=false) {
              Ok(value) => value
              Err(error) => return Err(error)
            }
            let self_signed = match
              require_bool(options, "selfSignedTlsClientAuth", default=false) {
              Ok(value) => value
              Err(error) => return Err(error)
            }
            Some(
              MtlsOptions::new(
                tls_client_auth=tls,
                self_signed_tls_client_auth=self_signed,
              ),
            )
          } else {
            None
          }
        }
        None | Some(False) => None
        _ =>
          return Err(
            InvalidConfig(
              "features.mTLS must configure its enabled authentication methods",
            ),
          )
      }
    _ => None
  }
  let certificate_bound_access_tokens = match
    require_bool(fields, "certificate_bound_access_tokens", default=false) {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let certificate_bound_access_tokens = certificate_bound_access_tokens ||
    (match fields.get("features") {
      Some(Object(features)) =>
        match features.get("mTLS") {
          Some(Object(options)) if mtls is Some(_) =>
            match
              require_bool(
                options,
                "certificateBoundAccessTokens",
                default=false,
              ) {
              Ok(value) => value
              Err(error) => return Err(error)
            }
          _ => false
        }
      _ => false
    })
  let require_dpop_nonce = match
    require_bool(fields, "require_dpop_nonce", default=false) {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  // OIDC session management: when on, a token carrying a `sid` dies with the
  // browser session that earned it.
  let session_bound_tokens = match
    require_bool(fields, "session_bound_tokens", default=false) {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  // A FAPI deployment tightens client authentication, response types and token
  // binding; see `Provider::fapi`.
  let fapi = match require_bool(fields, "fapi", default=false) {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let fapi_profile = match optional_string(fields, "fapi_profile") {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  // Request objects may be encrypted to this deployment (RFC 9101 §5.3), which
  // needs an encryption key the host publishes.
  let request_object_encryption = match
    require_bool(fields, "request_object_encryption", default=false) {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let allow_omitting_single_registered_redirect_uri = match
    require_bool(
      fields,
      "allow_omitting_single_registered_redirect_uri",
      default=true,
    ) {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let accept_query_param_access_tokens = match
    require_bool(fields, "accept_query_param_access_tokens", default=false) {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let conform_id_token_claims = match
    require_bool(fields, "conform_id_token_claims", default=true) {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let acr_values = match optional_string_array(fields, "acr_values") {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  // Upstream subjectTypes: an absent key keeps the public-only default; an
  // explicit empty or invalid array is refused by Provider::new.
  let subject_types = match fields.get("subject_types") {
    None => ["public"]
    Some(_) =>
      match require_string_array(fields, "subject_types") {
        Ok(value) => value
        Err(error) => return Err(error)
      }
  }
  // Upstream pairwiseIdentifier is a function; the JSON configuration file
  // expresses the same idea with a deployment secret salt over
  // sha256(sector + accountId + salt), as in upstream's test configuration.
  let pairwise_identifier : PairwiseIdentifier? = match
    fields.get("pairwise_identifier") {
    None => None
    Some(Object(table)) => {
      for key, _ in table {
        if key != "salt" {
          return Err(InvalidConfig("unknown pairwise_identifier key: " + key))
        }
      }
      let salt = match table.get("salt") {
        Some(String(value)) if !value.is_empty() => value
        _ =>
          return Err(
            InvalidConfig("pairwise_identifier.salt must be a non-empty string"),
          )
      }
      Some(salted_pairwise_identifier(salt))
    }
    Some(_) =>
      return Err(
        InvalidConfig("pairwise_identifier must be an object with a salt"),
      )
  }
  // Upstream responseTypes: absent keeps the upstream default set.
  let response_types = match fields.get("response_types") {
    None => default_response_types()
    Some(_) =>
      match require_string_array(fields, "response_types") {
        Ok(value) => value
        Err(error) => return Err(error)
      }
  }
  let cookies = match parse_cookie_config(fields) {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  // Upstream enableHttpPostMethods: mount POST on /auth and /session/end. The
  // provider validator refuses it unless cookies.long.sameSite is none.
  let enable_http_post_methods = match
    require_bool(fields, "enable_http_post_methods", default=false) {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  // Upstream rotateRefreshToken: a literal boolean fixes the policy, absent
  // keeps the upstream default callback.
  let rotate_refresh_token : ((RefreshTokenFacts) -> Bool)? = match
    fields.get("rotate_refresh_token") {
    None => None
    Some(True) => Some(_ => true)
    Some(False) => Some(_ => false)
    Some(_) =>
      return Err(InvalidConfig("rotate_refresh_token must be a boolean"))
  }
  let discovery : Map[String, Json] = match fields.get("discovery") {
    None => Map([])
    Some(Object(table)) => table
    Some(_) => return Err(InvalidConfig("discovery must be an object"))
  }
  // CIBA §10: which ways this deployment can tell a client that a backchannel
  // request finished.
  let ciba_delivery_modes = match
    optional_string_array(fields, "ciba_delivery_modes") {
    Ok([]) => ["poll"]
    Ok(value) => value
    Err(error) => return Err(error)
  }
  // RFC 8707: the audiences this deployment is willing to mint tokens for.
  let resources = match optional_string_array(fields, "resources") {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  // OID4VCI: the credentials this deployment can issue.
  let credentials = match fields.get("credentials") {
    Some(Array(items)) => {
      let parsed : Array[CredentialConfiguration] = []
      for item in items {
        let entry = match item {
          Object(entry) => entry
          _ =>
            return Err(InvalidConfig("credentials must be an array of objects"))
        }
        let id = match require_string(entry, "id") {
          Ok(value) => value
          Err(error) => return Err(error)
        }
        let vct = match optional_string_or_empty(entry, "vct") {
          Ok(value) => value
          Err(error) => return Err(error)
        }
        let doc_type = match optional_string_or_empty(entry, "doc_type") {
          Ok(value) => value
          Err(error) => return Err(error)
        }
        let scope = match require_string(entry, "scope") {
          Ok(value) => value
          Err(error) => return Err(error)
        }
        let claims = match optional_string_array(entry, "claims") {
          Ok(value) => value
          Err(error) => return Err(error)
        }
        let selective = match optional_string_array(entry, "selective") {
          Ok(value) => value
          Err(error) => return Err(error)
        }
        parsed.push({ id, vct, scope, claims, selective, doc_type, })
      }
      parsed
    }
    Some(_) => return Err(InvalidConfig("credentials must be an array"))
    None => []
  }
  let extra_client_metadata = match parse_extra_client_metadata(fields) {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let formats = match parse_formats(fields) {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let enabled_jwa = match parse_enabled_jwa(fields) {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let extra_params = match parse_extra_params(fields) {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  // JSON has no Buffer type: base64url is the wire representation of the same
  // 32-byte upstream challengeSecret. Programmatic hosts supply Bytes directly.
  let raw_challenge_secret = match fields.get("challengeSecret") {
    Some(value) => Some(value)
    None => fields.get("challenge_secret")
  }
  let challenge_secret = match raw_challenge_secret {
    None => None
    Some(String(value)) => {
      let secret = decode_b64url(value) catch {
        _ =>
          return Err(
            InvalidConfig("challengeSecret must be base64url-encoded bytes"),
          )
      }
      if secret.length() != 32 {
        return Err(InvalidConfig("challengeSecret must be exactly 32 bytes"))
      }
      Some(secret)
    }
    Some(_) =>
      return Err(InvalidConfig("challengeSecret must be a base64url string"))
  }
  let clock_tolerance : Int64 = match fields.get("clockTolerance") {
    None =>
      match fields.get("clock_tolerance") {
        None => 15L
        Some(Number(value, ..)) =>
          if value == value.round() && value >= 0.0 {
            value.to_int64()
          } else {
            return Err(
              InvalidConfig("clockTolerance must be a non-negative number"),
            )
          }
        Some(_) => return Err(InvalidConfig("clockTolerance must be a number"))
      }
    Some(Number(value, ..)) =>
      if value == value.round() && value >= 0.0 {
        value.to_int64()
      } else {
        return Err(
          InvalidConfig("clockTolerance must be a non-negative number"),
        )
      }
    Some(_) => return Err(InvalidConfig("clockTolerance must be a number"))
  }
  let client_auth_methods : Array[String]? = match
    fields.get("clientAuthMethods") {
    None =>
      match fields.get("client_auth_methods") {
        None => None
        Some(_) =>
          match require_string_array(fields, "client_auth_methods") {
            Ok(value) => Some(value)
            Err(error) => return Err(error)
          }
      }
    Some(_) =>
      match require_string_array(fields, "clientAuthMethods") {
        Ok(value) => Some(value)
        Err(error) => return Err(error)
      }
  }
  let scopes : Array[String]? = match fields.get("scopes") {
    None => None
    Some(_) =>
      match require_string_array(fields, "scopes") {
        Ok(value) => Some(value)
        Err(error) => return Err(error)
      }
  }
  let mut claims : Map[String, Array[String]]? = None
  let mut global_claims : Array[String]? = None
  match fields.get("claims") {
    None => ()
    Some(Object(table)) => {
      let mapping : Map[String, Array[String]] = Map([])
      let globals : Array[String] = []
      for key, value in table {
        guard !key.is_empty() else {
          return Err(InvalidConfig("claims property names must not be empty"))
        }
        match value {
          Null => if !globals.contains(key) { globals.push(key) }
          Array(items) => {
            let names : Array[String] = []
            for item in items {
              guard item is String(name) && !name.is_empty() else {
                return Err(
                  InvalidConfig(
                    "claims." + key + " must contain only non-empty strings",
                  ),
                )
              }
              if !names.contains(name) {
                names.push(name)
              }
            }
            mapping[key] = names
          }
          _ =>
            return Err(
              InvalidConfig(
                "claims entries must be null or an array of strings",
              ),
            )
        }
      }
      claims = Some(mapping)
      global_claims = Some(globals)
    }
    Some(_) => return Err(InvalidConfig("claims must be an object"))
  }
  let client_defaults = match parse_client_defaults(fields) {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let mut fetch_response_body_limits : Map[String, Int32]? = None
  match fields.get("fetchResponseBodyLimits") {
    None =>
      match fields.get("fetch_response_body_limits") {
        None => ()
        Some(Object(table)) => {
          let limits : Map[String, Int32] = Map([])
          for key, value in table {
            guard !key.is_empty() else {
              return Err(InvalidConfig("fetch limit purpose must not be empty"))
            }
            match value {
              Null => limits[key] = -1
              Number(number, ..) =>
                if number == number.round() && number > 0.0 {
                  limits[key] = number.to_int()
                } else {
                  return Err(
                    InvalidConfig(
                      "fetchResponseBodyLimits entries must be positive integers or null",
                    ),
                  )
                }
              _ =>
                return Err(
                  InvalidConfig(
                    "fetchResponseBodyLimits entries must be positive integers or null",
                  ),
                )
            }
          }
          fetch_response_body_limits = Some(limits)
        }
        Some(_) =>
          return Err(
            InvalidConfig("fetch_response_body_limits must be an object"),
          )
      }
    Some(Object(table)) => {
      let limits : Map[String, Int32] = Map([])
      for key, value in table {
        guard !key.is_empty() else {
          return Err(InvalidConfig("fetch limit purpose must not be empty"))
        }
        match value {
          Null => limits[key] = -1
          Number(number, ..) =>
            if number == number.round() && number > 0.0 {
              limits[key] = number.to_int()
            } else {
              return Err(
                InvalidConfig(
                  "fetchResponseBodyLimits entries must be positive integers or null",
                ),
              )
            }
          _ =>
            return Err(
              InvalidConfig(
                "fetchResponseBodyLimits entries must be positive integers or null",
              ),
            )
        }
      }
      fetch_response_body_limits = Some(limits)
    }
    Some(_) =>
      return Err(InvalidConfig("fetchResponseBodyLimits must be an object"))
  }
  let accounts = match parse_accounts(fields) {
    Ok(accounts) => accounts
    Err(error) => return Err(error)
  }
  let ttl = match parse_ttl(fields) {
    Ok(ttl) => ttl
    Err(error) => return Err(error)
  }
  let routes = match parse_routes(fields) {
    Ok(routes) => routes
    Err(error) => return Err(error)
  }
  let features = match parse_features(fields) {
    Ok(features) => features
    Err(error) => return Err(error)
  }
  let rar_types : Array[String] = []
  match fields.get("features") {
    Some(Object(table)) =>
      match table.get("richAuthorizationRequests") {
        Some(Object(config)) =>
          match config.get("types") {
            Some(Object(types)) =>
              for name, _ in types {
                guard !name.is_empty() else {
                  return Err(
                    InvalidConfig(
                      "features.richAuthorizationRequests.types names must not be empty",
                    ),
                  )
                }
                if !rar_types.contains(name) {
                  rar_types.push(name)
                }
              }
            Some(_) =>
              return Err(
                InvalidConfig(
                  "features.richAuthorizationRequests.types must be an object",
                ),
              )
            None => ()
          }
        Some(True) | Some(False) => ()
        Some(_) =>
          return Err(
            InvalidConfig(
              "features.richAuthorizationRequests must be an object",
            ),
          )
        None => ()
      }
    _ => ()
  }
  let metadata_document_policy = match fields.get("features") {
    Some(Object(features)) =>
      match features.get("clientIdMetadataDocument") {
        Some(Object(feature)) =>
          match feature.get("cacheDuration") {
            Some(Object(bounds)) => {
              let min = match bounds.get("min") {
                None => 30L
                Some(Number(n, ..)) if n >= 0.0 &&
                  n == n.round() &&
                  n < 2147483647.0 => n.to_int64()
                _ =>
                  return Err(
                    InvalidConfig(
                      "cacheDuration.min must be a non-negative integer",
                    ),
                  )
              }
              let max = match bounds.get("max") {
                None => 86400L
                Some(Number(n, ..)) if n >= 0.0 &&
                  n == n.round() &&
                  n < 2147483647.0 => n.to_int64()
                _ =>
                  return Err(
                    InvalidConfig(
                      "cacheDuration.max must be a non-negative integer",
                    ),
                  )
              }
              match
                MetadataDocumentPolicy::new(min_duration=min, max_duration=max) {
                Ok(policy) => policy
                Err(reason) => return Err(InvalidConfig(reason))
              }
            }
            None => MetadataDocumentPolicy::default()
            _ => return Err(InvalidConfig("cacheDuration must be an object"))
          }
        _ => MetadataDocumentPolicy::default()
      }
    _ => MetadataDocumentPolicy::default()
  }
  // Upstream `configuration.jwks`: the deployment's issuer keystore. It is
  // validated by the provider (strict JWK checks, no duplicate kids).
  let issuer_jwks : Json? = fields.get("jwks")
  // Build the schema before parsing clients so choice metadata is resolved
  // before defaults and ordinary validation, using these exact provider lists.
  let make_provider = (clients : Array[Client]) => {
    Provider::new(
      issuer,
      clients,
      allow_loopback_http~,
      trust_proxy_client_cert~,
      mtls~,
      certificate_bound_access_tokens~,
      require_dpop_nonce~,
      session_bound_tokens~,
      fapi~,
      fapi_profile~,
      request_object_encryption~,
      ciba_delivery_modes~,
      credentials~,
      resources~,
      ttl~,
      rotate_refresh_token~,
      routes~,
      features~,
      acr_values~,
      response_types~,
      subject_types~,
      pairwise_identifier~,
      discovery~,
      allow_omitting_single_registered_redirect_uri~,
      accept_query_param_access_tokens~,
      conform_id_token_claims~,
      cookies~,
      enable_http_post_methods~,
      extra_client_metadata~,
      formats~,
      enabled_jwa~,
      issuer_jwks~,
      extra_params~,
      challenge_secret~,
      metadata_document_policy~,
      clock_tolerance~,
      client_auth_methods~,
      scopes~,
      claims~,
      global_claims~,
      client_defaults~,
      fetch_response_body_limits~,
      rar_types~,
    )
  }
  let schema_provider = match make_provider([]) {
    Ok(provider) => provider
    Err(error) => return Err(error)
  }
  let normalized_fields = fields.copy()
  if fields.get("clients") is Some(Array(entries)) {
    let clients : Array[Json] = []
    for entry in entries {
      match schema_provider.resolve_client_metadata_choices(entry) {
        Ok(client) => clients.push(client)
        Err(reason) => return Err(InvalidConfig(reason))
      }
    }
    normalized_fields["clients"] = Json::array(clients)
  }
  let clients = match
    parse_clients(
      normalized_fields,
      extra_properties=extra_client_metadata.properties,
      subject_types~,
      client_defaults~,
      features~,
      mtls_enabled=mtls is Some(_) || trust_proxy_client_cert,
      certificate_bound_access_tokens~,
    ) {
    Ok(clients) => clients
    Err(error) => return Err(error)
  }
  let provider = match make_provider(clients) {
    Ok(provider) => provider
    Err(error) => return Err(error)
  }
  let store = match AccountStore::new(accounts) {
    Ok(store) => store
    Err(error) => return Err(error)
  }
  Ok({ provider, accounts: store, })
}

///|
fn normalize_same_site(value : String) -> Result[String, ConfigError] {
  match value {
    "lax" | "Lax" | "LAX" => Ok("lax")
    "strict" | "Strict" | "STRICT" => Ok("strict")
    "none" | "None" | "NONE" => Ok("none")
    _ => Err(InvalidConfig("cookies sameSite must be lax, strict or none"))
  }
}

///|
fn parse_cookie_options(
  table : Map[String, Json],
  key : String,
) -> Result[CookieOptions, ConfigError] {
  let defaults = Cookies::default()
  let base = if key == "long" { defaults.long() } else { defaults.short() }
  match table.get(key) {
    None => Ok(base)
    Some(Object(options)) => {
      let http_only = match
        require_bool(options, "httpOnly", default=base.http_only()) {
        Ok(value) => value
        Err(error) => return Err(error)
      }
      let same_site = match options.get("sameSite") {
        None => base.same_site()
        Some(True) => "strict"
        Some(False) => ""
        Some(String(value)) =>
          match normalize_same_site(value) {
            Ok(value) => value
            Err(error) => return Err(error)
          }
        Some(_) =>
          return Err(
            InvalidConfig(
              "cookies." + key + ".sameSite must be a string or boolean",
            ),
          )
      }
      let domain = match optional_string(options, "domain") {
        Ok(x) => x
        Err(e) => return Err(e)
      }
      let path = match optional_string(options, "path") {
        Ok(x) => x
        Err(e) => return Err(e)
      }
      let secure = match options.get("secure") {
        None => None
        Some(True) => Some(true)
        Some(False) => Some(false)
        _ => return Err(InvalidConfig("cookies.secure must be a boolean"))
      }
      let signed = match require_bool(options, "signed", default=true) {
        Ok(x) => x
        Err(e) => return Err(e)
      }
      let max_age_ms = match options.get("maxAge") {
        None => None
        Some(Number(n, ..)) if n == n.round() && n.abs() <= 9007199254740991.0 =>
          Some(n.to_int64())
        _ =>
          return Err(
            InvalidConfig(
              "cookies." + key + ".maxAge must be an integer in milliseconds",
            ),
          )
      }
      match
        CookieOptions::new(
          http_only~,
          same_site~,
          domain~,
          path~,
          secure~,
          signed~,
          max_age_ms~,
        ) {
        Ok(value) => Ok(value)
        Err(reason) => Err(InvalidConfig(reason))
      }
    }
    Some(_) => Err(InvalidConfig("cookies." + key + " must be an object"))
  }
}

///|

///|
/// Parse `extra_params` / `extraParams`: an array of parameter names or an
/// object whose members register parameter names (JSON values must be null;
/// function validators can only be supplied through the MoonBit API).
fn parse_extra_params(
  fields : Map[String, Json],
) -> Result[Array[String], ConfigError] {
  let raw = match fields.get("extra_params") {
    Some(value) => Some(value)
    None => fields.get("extraParams")
  }
  match raw {
    None => Ok([])
    Some(Array(items)) => {
      let names : Array[String] = []
      for item in items {
        guard item is String(name) && !name.is_empty() else {
          return Err(
            InvalidConfig("extraParams must contain only non-empty strings"),
          )
        }
        names.push(name)
      }
      Ok(names)
    }
    Some(Object(table)) => {
      let names : Array[String] = []
      for name, value in table {
        guard !name.is_empty() else {
          return Err(InvalidConfig("extraParams names must not be empty"))
        }
        guard value is Null else {
          return Err(
            InvalidConfig(
              "invalid extraParams." +
              name +
              " type, it must be a function, null, or undefined",
            ),
          )
        }
        names.push(name)
      }
      Ok(names)
    }
    Some(_) => Err(InvalidConfig("extraParams must be an Array or Set"))
  }
}

///|
/// Parse the optional `enabledJWA` table (upstream `configuration.enabledJWA`):
/// each camelCase purpose names an array of algorithms this build implements.
fn parse_enabled_jwa(
  fields : Map[String, Json],
) -> Result[EnabledJwa, ConfigError] {
  let table = match fields.get("enabledJWA") {
    None =>
      match EnabledJwa::new() {
        Ok(enabled) => return Ok(enabled)
        Err(reason) => return Err(InvalidConfig(reason))
      }
    Some(Object(table)) => table
    Some(_) => return Err(InvalidConfig("enabledJWA must be an object"))
  }
  let known = [
    "clientAuthSigningAlgValues", "idTokenSigningAlgValues", "requestObjectSigningAlgValues",
    "userinfoSigningAlgValues", "introspectionSigningAlgValues", "authorizationSigningAlgValues",
    "idTokenEncryptionAlgValues", "idTokenEncryptionEncValues", "userinfoEncryptionAlgValues",
    "userinfoEncryptionEncValues", "introspectionEncryptionAlgValues", "introspectionEncryptionEncValues",
    "requestObjectEncryptionAlgValues", "requestObjectEncryptionEncValues", "dPoPSigningAlgValues",
    "attestSigningAlgValues",
  ]
  for name, _ in table {
    guard known.contains(name) else {
      return Err(
        InvalidConfig("invalid property enabledJWA." + name + " provided"),
      )
    }
  }
  let read = fn(name : String) -> Result[Array[String]?, ConfigError] {
    match table.get(name) {
      None => Ok(None)
      Some(Array(items)) => {
        let values : Array[String] = []
        for item in items {
          guard item is String(value) else {
            return Err(
              InvalidConfig(
                "enabledJWA." + name + " must be an array of strings",
              ),
            )
          }
          values.push(value)
        }
        Ok(Some(values))
      }
      Some(_) =>
        Err(
          InvalidConfig("enabledJWA." + name + " must be an array of strings"),
        )
    }
  }
  let client_auth_signing = match read("clientAuthSigningAlgValues") {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let id_token_signing = match read("idTokenSigningAlgValues") {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let request_object_signing = match read("requestObjectSigningAlgValues") {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let userinfo_signing = match read("userinfoSigningAlgValues") {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let introspection_signing = match read("introspectionSigningAlgValues") {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let authorization_signing = match read("authorizationSigningAlgValues") {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let id_token_encryption_alg = match read("idTokenEncryptionAlgValues") {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let id_token_encryption_enc = match read("idTokenEncryptionEncValues") {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let userinfo_encryption_alg = match read("userinfoEncryptionAlgValues") {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let userinfo_encryption_enc = match read("userinfoEncryptionEncValues") {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let introspection_encryption_alg = match
    read("introspectionEncryptionAlgValues") {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let introspection_encryption_enc = match
    read("introspectionEncryptionEncValues") {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let request_object_encryption_alg = match
    read("requestObjectEncryptionAlgValues") {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let request_object_encryption_enc = match
    read("requestObjectEncryptionEncValues") {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let dpop_signing = match read("dPoPSigningAlgValues") {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let attest_signing = match read("attestSigningAlgValues") {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  match
    EnabledJwa::new(
      client_auth_signing~,
      id_token_signing~,
      request_object_signing~,
      userinfo_signing~,
      introspection_signing~,
      authorization_signing~,
      id_token_encryption_alg~,
      id_token_encryption_enc~,
      userinfo_encryption_alg~,
      userinfo_encryption_enc~,
      introspection_encryption_alg~,
      introspection_encryption_enc~,
      request_object_encryption_alg~,
      request_object_encryption_enc~,
      dpop_signing~,
      attest_signing~,
    ) {
    Ok(enabled) => Ok(enabled)
    Err(reason) => Err(InvalidConfig(reason))
  }
}

///|
/// Parse the optional `formats` table. MoonOIDC exposes `accessToken`
/// (`jwt`/`opaque`) and `bitsOfOpaqueRandomness`; upstream's `customizers` are
/// not supported.
fn parse_formats(fields : Map[String, Json]) -> Result[Formats, ConfigError] {
  match fields.get("formats") {
    None =>
      match Formats::new() {
        Ok(formats) => Ok(formats)
        Err(reason) => Err(InvalidConfig(reason))
      }
    Some(Object(table)) => {
      let access_token = match table.get("accessToken") {
        None =>
          match table.get("access_token") {
            None => None
            Some(String(value)) => Some(value)
            Some(_) =>
              return Err(InvalidConfig("formats.access_token must be a string"))
          }
        Some(String(value)) => Some(value)
        Some(_) =>
          return Err(InvalidConfig("formats.accessToken must be a string"))
      }
      let bits = match table.get("bitsOfOpaqueRandomness") {
        None => None
        Some(Number(value, ..)) =>
          if value == value.round() && value > 0.0 {
            Some(value.to_int())
          } else {
            return Err(
              InvalidConfig(
                "formats.bitsOfOpaqueRandomness must be a positive integer",
              ),
            )
          }
        Some(_) =>
          return Err(
            InvalidConfig("formats.bitsOfOpaqueRandomness must be a number"),
          )
      }
      match Formats::new(access_token~, bits_of_opaque_randomness=bits) {
        Ok(formats) => Ok(formats)
        Err(reason) => Err(InvalidConfig(reason))
      }
    }
    Some(_) => Err(InvalidConfig("formats must be an object"))
  }
}

///|
/// Parse the `cookies` table: upstream `names.session/interaction/resume` and the
/// `long`/`short` options and Keygrip-compatible signing keys. Programmatic
/// deployments may instead inject a CookieKeygrip instance.
fn parse_cookie_config(
  fields : Map[String, Json],
) -> Result[Cookies, ConfigError] {
  match fields.get("cookies") {
    None => Ok(Cookies::default())
    Some(Object(table)) => {
      let base = Cookies::default()
      let names : Map[String, Json] = match table.get("names") {
        None => Map([])
        Some(Object(names)) => names
        Some(_) => return Err(InvalidConfig("cookies.names must be an object"))
      }
      let session = match names.get("session") {
        None => base.name("session").unwrap()
        Some(String(value)) => value
        Some(_) =>
          return Err(InvalidConfig("cookies.names.session must be a string"))
      }
      let interaction = match names.get("interaction") {
        None => base.name("interaction").unwrap()
        Some(String(value)) => value
        Some(_) =>
          return Err(
            InvalidConfig("cookies.names.interaction must be a string"),
          )
      }
      let resume_cookie = match names.get("resume") {
        None => base.name("resume").unwrap()
        Some(String(value)) => value
        Some(_) =>
          return Err(InvalidConfig("cookies.names.resume must be a string"))
      }
      let keys = match table.get("keys") {
        None => []
        Some(Array(items)) => {
          let keys : Array[String] = []
          for item in items {
            guard item is String(key) else {
              return Err(InvalidConfig("cookies.keys must contain strings"))
            }
            keys.push(key)
          }
          keys
        }
        _ => return Err(InvalidConfig("cookies.keys must be an array"))
      }
      let long = match parse_cookie_options(table, "long") {
        Ok(value) => value
        Err(error) => return Err(error)
      }
      let short = match parse_cookie_options(table, "short") {
        Ok(value) => value
        Err(error) => return Err(error)
      }
      Ok({
        session,
        interaction,
        resume_name: resume_cookie,
        long,
        short,
        keys,
        keygrip: None,
      })
    }
    Some(_) => Err(InvalidConfig("cookies must be an object"))
  }
}
