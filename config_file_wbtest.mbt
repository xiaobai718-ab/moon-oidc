///|
fn sample_config(issuer : String?) -> String {
  let issuer_line = match issuer {
    Some(issuer) => "\"issuer\": \"" + issuer + "\","
    None => ""
  }
  let body =
    #|"allow_loopback_http": true,
    #|"clients": [
    #|  {"client_id": "web", "token_endpoint_auth_method": "none", "redirect_uris": ["http://127.0.0.1:8080/callback"], "scopes": ["openid", "profile", "email"]},
    #|  {"client_id": "app", "token_endpoint_auth_method": "none", "redirect_uris": ["http://127.0.0.1:8081/callback"], "scopes": ["openid", "profile"]}
    #|],
    #|"users": [
    #|  {"sub": "u-1", "username": "alice", "password_hash": "pbkdf2-sha256$10000$MDEyMzQ1Njc4OWFiY2RlZg$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "name": "Alice", "email": "alice@example.test", "email_verified": true},
    #|  {"sub": "u-2", "username": "bob", "password_hash": "pbkdf2-sha256$10000$MDEyMzQ1Njc4OWFiY2RlZg$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}
    #|]
    #|}
  "{\n" + issuer_line + body
}

///|
test "configuration file yields clients and accounts" {
  let config = load_config(sample_config(Some("https://id.example.com")), None).unwrap()
  assert_eq(config.provider().issuer(), "https://id.example.com")
  assert_eq(config.provider().client_ids(), ["app", "web"])
  assert_eq(config.accounts().length(), 2)
  // Optional profile fields stay absent rather than being invented.
  let bob = config.accounts().account("u-2").unwrap()
  assert_eq(bob.name, None)
  assert_eq(bob.email, None)
  assert_false(bob.email_verified)
}

///|
test "issuer override replaces an absent or configured issuer" {
  let derived = load_config(sample_config(None), Some("http://127.0.0.1:4123")).unwrap()
  assert_eq(derived.provider().issuer(), "http://127.0.0.1:4123")
  let overridden = load_config(
    sample_config(Some("https://id.example.com")),
    Some("http://127.0.0.1:4123"),
  ).unwrap()
  assert_eq(overridden.provider().issuer(), "http://127.0.0.1:4123")
  assert_true(load_config(sample_config(None), None) is Err(InvalidConfig(_)))
}

///|
test "malformed configuration is reported instead of half applied" {
  assert_true(load_config("not json", None) is Err(InvalidConfig(_)))
  assert_true(load_config("[]", None) is Err(InvalidConfig(_)))
  assert_true(
    load_config("{\"clients\": [], \"users\": []}", None)
    is Err(InvalidConfig(_)),
  )
  // Missing required client field.
  assert_true(
    load_config(
      "{\"issuer\": \"https://id.example.com\", \"clients\": [{\"client_id\": \"web\"}], \"users\": []}",
      None,
    )
    is Err(InvalidConfig(_)),
  )
  // Wrong JSON type for a client field.
  assert_true(
    load_config(
      "{\"issuer\": \"https://id.example.com\", \"clients\": [{\"client_id\": \"web\", \"redirect_uris\": \"x\", \"scopes\": [\"openid\"]}], \"users\": []}",
      None,
    )
    is Err(InvalidConfig(_)),
  )
  // Wrong type for users.
  assert_true(
    load_config(
      "{\"issuer\": \"https://id.example.com\", \"clients\": [], \"users\": {}}",
      None,
    )
    is Err(InvalidConfig(_)),
  )
}

///|
test "registration and account conflicts come from the shared validators" {
  let duplicate_clients =
    #|{"issuer": "https://id.example.com",
    #| "clients": [
    #|   {"client_id": "web", "token_endpoint_auth_method": "none", "redirect_uris": ["http://127.0.0.1:8080/callback"], "scopes": ["openid"]},
    #|   {"client_id": "web", "token_endpoint_auth_method": "none", "redirect_uris": ["http://127.0.0.1:8081/callback"], "scopes": ["openid"]}],
    #| "users": []}
  assert_true(
    load_config(duplicate_clients, None) is Err(DuplicateClient("web")),
  )
  let duplicate_users =
    #|{"issuer": "https://id.example.com",
    #| "clients": [],
    #| "users": [
    #|   {"sub": "u-1", "username": "alice", "password_hash": "pbkdf2-sha256$10000$MDEyMzQ1Njc4OWFiY2RlZg$AA"},
    #|   {"sub": "u-1", "username": "bob", "password_hash": "pbkdf2-sha256$10000$MDEyMzQ1Njc4OWFiY2RlZg$AA"}]}
  assert_true(load_config(duplicate_users, None) is Err(InvalidAccount(_)))
  // An insecure issuer is still refused by the provider validator.
  assert_true(
    load_config(
      "{\"issuer\": \"http://example.com\", \"clients\": [], \"users\": []}",
      None,
    )
    is Err(InvalidIssuer),
  )
}

///|
test "configuration accepts JWT and TLS client authentication" {
  let json =
    #|{"issuer": "https://id.example.com",
    #| "trust_proxy_client_cert": true,
    #| "clients": [
    #|   {"client_id": "jwt-app", "redirect_uris": ["http://127.0.0.1:8083/callback"], "scopes": ["openid"], "token_endpoint_auth_method": "client_secret_jwt", "client_secret_jwt_key": "shared-jwt-key"},
    #|   {"client_id": "mtls-app", "redirect_uris": ["http://127.0.0.1:8085/callback"], "scopes": ["openid"], "token_endpoint_auth_method": "tls_client_auth", "tls_client_auth_subject": "CN=mtls-app"}],
    #| "users": []}
  let config = load_config(json, None).unwrap()
  let jwt = config.provider().client("jwt-app").unwrap()
  assert_eq(jwt.auth_method, client_auth_secret_jwt)
  assert_eq(jwt.jwt_secret, Some("shared-jwt-key"))
  assert_true(jwt.jwks.is_empty())
  let tls = config.provider().client("mtls-app").unwrap()
  assert_eq(tls.auth_method, client_auth_tls)
  assert_eq(tls.tls_client_subject, Some("CN=mtls-app"))
  // The top-level flag is what lets the proxy-forwarded subject authenticate.
  assert_true(
    config
    .provider()
    .authenticate_client("mtls-app", tls_subject=Some("CN=mtls-app"))
    is Ok(_),
  )
}

///|
test "configuration parses inline RSA JWKS and refuses other key types" {
  let fields : Map[String, Json] = {
    "client_jwks": [{ "kty": "RSA", "kid": "k1", "n": "AQ", "e": "AQ" }],
  }
  let keys = parse_jwks(fields, "client_jwks").unwrap()
  assert_eq(keys.length(), 1)
  assert_eq(keys[0].kid, "k1")
  let non_rsa : Map[String, Json] = {
    "client_jwks": [{ "kty": "EC", "kid": "k1", "n": "AQ", "e": "AQ" }],
  }
  assert_true(parse_jwks(non_rsa, "client_jwks") is Err(InvalidConfig(_)))
}

///|
test "configuration parses the sender-constraint options" {
  let json =
    #|{"issuer": "https://id.example.com",
    #| "trust_proxy_client_cert": true,
    #| "certificate_bound_access_tokens": true,
    #| "require_dpop_nonce": true,
    #| "clients": [],
    #| "users": []}
  let provider = load_config(json, None).unwrap().provider()
  assert_true(provider.cert_bound_tokens())
  assert_true(provider.require_dpop_nonce())
  // Both default to off when the keys are absent.
  let plain = load_config(
      "{\"issuer\": \"https://id.example.com\", \"clients\": [], \"users\": []}",
      None,
    )
    .unwrap()
    .provider()
  assert_false(plain.cert_bound_tokens())
  assert_false(plain.require_dpop_nonce())
}

///|
test "configuration lists accepted resource indicators" {
  let json =
    #|{"issuer": "https://id.example.com",
    #| "resources": ["https://api.example.com"],
    #| "clients": [],
    #| "users": []}
  let provider = load_config(json, None).unwrap().provider()
  assert_true(provider.accepts_resource("https://api.example.com"))
  assert_false(provider.accepts_resource("https://other.example.com"))
  // A resource with a fragment is refused while loading, not at request time.
  assert_true(
    load_config(
      "{\"issuer\": \"https://id.example.com\", \"resources\": [\"https://api.example.com#x\"], \"clients\": [], \"users\": []}",
      None,
    )
    is Err(InvalidConfig(_)),
  )
}

///|
test "a configured client can require a signed introspection answer" {
  let json =
    #|{"issuer": "https://id.example.com",
    #| "clients": [{"client_id": "web", "token_endpoint_auth_method": "none", "redirect_uris": ["http://127.0.0.1:8080/callback"],
    #|   "scopes": ["openid"], "introspection_signed_response_alg": "RS256"}],
    #| "users": []}
  let provider = load_config(json, None).unwrap().provider()
  assert_eq(
    provider.client("web").unwrap().introspection_signed_response_alg,
    Some("RS256"),
  )
  // An algorithm this build cannot sign with is refused while the file is loaded, rather
  // than discovered later when a client introspects its first token.
  let bad =
    #|{"issuer": "https://id.example.com",
    #| "clients": [{"client_id": "web", "token_endpoint_auth_method": "none", "redirect_uris": ["http://127.0.0.1:8080/callback"],
    #|   "scopes": ["openid"], "introspection_signed_response_alg": "bogus"}],
    #| "users": []}
  assert_true(load_config(bad, None) is Err(InvalidClient("web")))
}

///|
test "feature switches can be disabled and shape the metadata" {
  let json =
    #|{
    #|  "issuer": "https://id.example.com",
    #|  "features": {
    #|    "userinfo": false,
    #|    "introspection": {"enabled": false},
    #|    "ciba": false,
    #|    "deviceFlow": false
    #|  },
    #|  "clients": [],
    #|  "users": []
    #|}
  let provider = load_config(json, None).unwrap().provider()
  assert_false(provider.features().userinfo())
  assert_false(provider.features().introspection())
  assert_false(provider.features().revocation())
  let metadata = provider.metadata()
  guard metadata is Object(fields) else { fail("expected metadata") }
  assert_false(fields.contains("userinfo_endpoint"))
  assert_false(fields.contains("introspection_endpoint"))
  assert_false(fields.contains("device_authorization_endpoint"))
  assert_false(fields.contains("backchannel_authentication_endpoint"))
  assert_true(fields.contains("token_endpoint"))
  // Unknown names, wrong types and impossible combinations are configuration errors.
  let unknown = "{\"issuer\": \"https://id.example.com\", \"features\": {\"nope\": false}, \"clients\": [], \"users\": []}"
  let impossible = "{\"issuer\": \"https://id.example.com\", \"features\": {\"registration\": false, \"registrationManagement\": true}, \"clients\": [], \"users\": []}"
  let wrong_type = "{\"issuer\": \"https://id.example.com\", \"features\": {\"userinfo\": 1}, \"clients\": [], \"users\": []}"
  for bad in [unknown, impossible, wrong_type] {
    assert_true(load_config(bad, None) is Err(InvalidConfig(_)))
  }
}
