///|
/// S57: upstream `configuration.enabledJWA` — per-purpose algorithm allow-lists
/// feed discovery and client/assertion validation.

///|
test "enabledJWA configures discovery and validates named algorithms" {
  let json =
    #|{"issuer": "https://id.example.com",
    #| "features": {"encryption": true},
    #| "enabledJWA": {
    #|   "dPoPSigningAlgValues": ["ES256"],
    #|   "idTokenEncryptionAlgValues": ["RSA-OAEP"],
    #|   "idTokenEncryptionEncValues": ["A256GCM"]
    #| },
    #| "clients": [], "users": []}
  let provider = load_config(json, None).unwrap().provider()
  assert_eq(provider.enabled_jwa().dpop_signing_alg_values(), ["ES256"])
  guard provider.metadata() is Object(fields) else { fail("expected metadata") }
  assert_eq(fields["dpop_signing_alg_values_supported"], ["ES256"])
  assert_eq(fields["id_token_encryption_alg_values_supported"], ["RSA-OAEP"])
  assert_eq(fields["id_token_encryption_enc_values_supported"], ["A256GCM"])
  // Defaults stay the algorithms this build supports.
  let defaults = load_config(
      "{\"issuer\": \"https://id.example.com\", \"clients\": [], \"users\": []}",
      None,
    )
    .unwrap()
    .provider()
  assert_eq(defaults.enabled_jwa().dpop_signing_alg_values(), [
    "ES256", "Ed25519", "EdDSA",
  ])
  // Unknown properties, non-arrays and unsupported algorithms are refused.
  let unknown =
    #|{"issuer": "https://id.example.com", "enabledJWA": {"nope": ["RS256"]},
    #| "clients": [], "users": []}
  assert_true(
    load_config(unknown, None)
    is Err(InvalidConfig("invalid property enabledJWA.nope provided")),
  )
  let wrong_type =
    #|{"issuer": "https://id.example.com",
    #| "enabledJWA": {"dPoPSigningAlgValues": "ES256"},
    #| "clients": [], "users": []}
  assert_true(load_config(wrong_type, None) is Err(InvalidConfig(_)))
  let unsupported =
    #|{"issuer": "https://id.example.com",
    #| "enabledJWA": {"idTokenSigningAlgValues": ["bogus"]},
    #| "clients": [], "users": []}
  assert_true(
    load_config(unsupported, None)
    is Err(
      InvalidConfig(
        "unsupported enabledJWA.idTokenSigningAlgValues algorithm provided",
      ),
    ),
  )
}

///|
test "enabledJWA restricts configured and dynamically registered clients" {
  let client = {
    ..demo_client(),
    introspection_signed_response_alg: Some("RS256"),
  }
  let restricted = EnabledJwa::new(introspection_signing=Some([])).unwrap()
  assert_true(
    Provider::new(
      "https://id.example.com",
      [client],
      enabled_jwa=restricted,
      features=Features::all_enabled(),
      formats=Formats::new(access_token=Some("jwt")).unwrap(),
    )
    is Err(InvalidClient("demo-web")),
  )
  let registration_json : Json = {
    "redirect_uris": ["http://127.0.0.1:8080/callback"],
    "grant_types": ["authorization_code"],
    "token_endpoint_auth_method": "none",
    "scope": "openid",
    "introspection_signed_response_alg": "RS256",
  }
  assert_true(
    parse_client_registration(
      registration_json,
      "jwa-restricted",
      None,
      None,
      enabled_jwa=restricted,
    )
    is Err("unsupported introspection_signed_response_alg"),
  )
  // A deployment that keeps RS256 accepts the same metadata.
  assert_true(
    parse_client_registration(registration_json, "jwa-allowed", None, None)
    is Ok(_),
  )
}

///|
test "enabledJWA restricts client assertion and DPoP algorithms" {
  let provider = Provider::new(
    "https://id.example.com",
    [client_secret_jwt_client()],
    enabled_jwa=EnabledJwa::new(client_auth_signing=Some(["RS256"])).unwrap(),
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  let audience = "https://id.example.com/token"
  let now = 1000L
  let assertion = hs256_assertion(
    assertion_claims("secret-jwt-app", audience, now, "jwa-jti-1", now + 300),
    "shared-jwt-key",
  )
  // HS256 is no longer in clientAuthSigningAlgValues, so the assertion fails.
  assert_false(
    accepts_assertion(provider, "secret-jwt-app", assertion, audience, now),
  )
  guard provider.metadata() is Object(fields) else { fail("expected metadata") }
  assert_eq(
    fields["token_endpoint_auth_signing_alg_values_supported"],
    Json::array([Json::string("RS256")]),
  )
  // DPoP verification honours the configured signing algorithms.
  let record = generate_key("jwa-dpop", 1000L) catch {
    _ => fail("key generation failed")
  }
  let key = record.private_key() catch { _ => fail("key restore failed") }
  let claims : Json = {
    "htm": "POST",
    "htu": "https://id.example.com/token",
    "iat": Json::number(1000.0),
    "jti": "jwa-dpop-proof",
  }
  let proof = dpop_test_jwt(dpop_rsa_header("RS256", key), claims, key)
  let rejected = Ref(false)
  (verify_dpop_proof(
    proof,
    "POST",
    "https://id.example.com/token",
    None,
    Map([]),
    1000L,
    allowed_algs=["ES256"],
  )
  |> ignore) catch {
    DpopInvalid(_) => rejected.val = true
    _ => ()
  }
  assert_true(rejected.val)
}
