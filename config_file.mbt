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
        guard kty == "RSA" else {
          return Err(InvalidConfig(name + " only supports RSA keys"))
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
    "jwtUserinfo", "jwtIntrospection", "webMessageResponseMode",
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
  let registration = match read("registration") {
    Ok(value) => value
    Err(error) => return Err(error)
  }
  let registration_management = match read("registrationManagement") {
    Ok(value) => value
    Err(error) => return Err(error)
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
  match
    Features::new(
      userinfo~,
      introspection~,
      revocation~,
      device_flow~,
      ciba~,
      pushed_authorization_requests~,
      registration~,
      registration_management~,
      rp_initiated_logout~,
      backchannel_logout~,
      jwt_userinfo~,
      jwt_introspection~,
      web_message_response_mode~,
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
fn parse_clients(
  fields : Map[String, Json],
  extra_properties~ : Array[String] = [],
  subject_types~ : Array[String] = ["public"],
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
        // Upstream client metadata response_types: a client may restrict itself
        // to a subset of the deployment's configured response types.
        let client_response_types = match
          optional_string_array(entry, "response_types") {
          Ok(value) => value
          Err(error) => return Err(error)
        }
        let auth_method = match
          optional_string(entry, "token_endpoint_auth_method") {
          Ok(Some(auth_method_value)) => auth_method_value
          Ok(None) => client_auth_none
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
        let jwt_secret = match optional_string(entry, "client_secret_jwt_key") {
          Ok(value) => value
          Err(error) => return Err(error)
        }
        let jwks = match parse_jwks(entry, "client_jwks") {
          Ok(value) => value
          Err(error) => return Err(error)
        }
        let tls_client_subject = match
          optional_string(entry, "tls_client_auth_subject") {
          Ok(value) => value
          Err(error) => return Err(error)
        }
        let backchannel_logout_uri = match
          optional_string(entry, "backchannel_logout_uri") {
          Ok(value) => value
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
          optional_string(entry, "client_notification_endpoint") {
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
          tls_client_subject,
          backchannel_logout_uri,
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
  let certificate_bound_access_tokens = match
    require_bool(fields, "certificate_bound_access_tokens", default=false) {
    Ok(value) => value
    Err(error) => return Err(error)
  }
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
  let clients = match
    parse_clients(
      fields,
      extra_properties=extra_client_metadata.properties,
      subject_types~,
    ) {
    Ok(clients) => clients
    Err(error) => return Err(error)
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
  let provider = match
    Provider::new(
      issuer,
      clients,
      allow_loopback_http~,
      trust_proxy_client_cert~,
      certificate_bound_access_tokens~,
      require_dpop_nonce~,
      session_bound_tokens~,
      fapi~,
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
    ) {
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
        Some(String(value)) =>
          match normalize_same_site(value) {
            Ok(value) => value
            Err(error) => return Err(error)
          }
        Some(_) =>
          return Err(
            InvalidConfig("cookies." + key + ".sameSite must be a string"),
          )
      }
      Ok({ http_only, same_site, })
    }
    Some(_) => Err(InvalidConfig("cookies." + key + " must be an object"))
  }
}

///|
/// Parse the `cookies` table: upstream `names.session/interaction/resume` and the
/// `long`/`short` options (`httpOnly`, `sameSite`). `keys` (signed cookies) is
/// refused when non-empty because the host keeps session state server-side.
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
      match table.get("keys") {
        Some(Array(items)) =>
          if !items.is_empty() {
            return Err(
              InvalidConfig(
                "cookies.keys is not supported: session state is kept server-side",
              ),
            )
          }
        Some(_) => return Err(InvalidConfig("cookies.keys must be an array"))
        None => ()
      }
      let long = match parse_cookie_options(table, "long") {
        Ok(value) => value
        Err(error) => return Err(error)
      }
      let short = match parse_cookie_options(table, "short") {
        Ok(value) => value
        Err(error) => return Err(error)
      }
      Ok({ session, interaction, resume_name: resume_cookie, long, short, })
    }
    Some(_) => Err(InvalidConfig("cookies must be an object"))
  }
}
