///|
/// A confidential client registration. The secret is only present as a PBKDF2
/// record, and the method decides whether Basic or form-field credentials are
/// accepted at the token endpoint.
fn confidential_client() -> Client {
  {
    client_id: "confidential-app",
    application_type: "web",
    client_name: None,
    // Upstream gates client_credentials on the client's grant_types alone, so a
    // client that wants it declares it (lib/actions/token.js#allowedGrantTypeCheck).
    grant_types: [
      "authorization_code", "refresh_token", "client_credentials", grant_type_ciba,
    ],
    response_modes: [],
    default_max_age: None,
    redirect_uris: ["http://127.0.0.1:8082/callback"],
    scopes: ["openid", "profile", "offline_access"],
    response_types: ["code"],
    subject_type: "public",
    sector_identifier_uri: None,
    sector_identifier: None,
    auth_method: client_auth_basic,
    secret_hash: Some(
      hash_password("client-secret", b"0123456789abcdef", iterations=10_000),
    ),
    jwt_secret: None,
    jwks: [],
    tls_client_subject: None,
    backchannel_logout_uri: None,
    backchannel_logout_session_required: false,
    post_logout_redirect_uris: [],
    client_notification_endpoint: None,
    id_token_encrypted_response_alg: None,
    introspection_signed_response_alg: None,
    userinfo_signed_response_alg: None,
    userinfo_encrypted_response_alg: None,
    userinfo_encrypted_response_enc: None,
    introspection_encrypted_response_alg: None,
    introspection_encrypted_response_enc: None,
    authorization_signed_response_alg: None,
    authorization_encrypted_response_alg: None,
    authorization_encrypted_response_enc: None,
    request_object_signing_alg: None,
    require_signed_request_object: false,
    require_pushed_authorization_requests: false,
    request_object_encryption_alg: None,
    request_object_encryption_enc: None,
    dpop_bound_access_tokens: false,
    tls_client_certificate_bound_access_tokens: false,
    default_acr_values: [],
    require_auth_time: false,
    extra_metadata: Map([]),
    jose: ClientJose::default(),
    tls_subject_selector: None,
    ciba: CibaClient::new(delivery_mode=Some("poll")).unwrap(),
    id_token_encrypted_response_enc: None,
  }
}

///|
test "client authentication method and secret record must agree" {
  let base = demo_client()
  // A public client may not carry a secret record.
  assert_true(
    Provider::new(
      "https://id.example.com",
      [{ ..base, secret_hash: Some("pbkdf2-sha256$10000$AA$AA"), }],
      features=Features::all_enabled(),
      formats=Formats::new(access_token=Some("jwt")).unwrap(),
    )
    is Err(InvalidClient("demo-web")),
  )
  // A confidential client needs its record.
  assert_true(
    Provider::new(
      "https://id.example.com",
      [{ ..base, auth_method: client_auth_basic, }],
      features=Features::all_enabled(),
      formats=Formats::new(access_token=Some("jwt")).unwrap(),
    )
    is Err(InvalidClient("demo-web")),
  )
  // A record that is not a PBKDF2 hash is a configuration error, not a
  // client that silently falls back to no authentication.
  assert_true(
    Provider::new(
      "https://id.example.com",
      [{ ..base, auth_method: client_auth_post, secret_hash: Some("plain"), }],
      features=Features::all_enabled(),
      formats=Formats::new(access_token=Some("jwt")).unwrap(),
    )
    is Err(InvalidClient("demo-web")),
  )
  // An unknown method is refused.
  assert_true(
    Provider::new(
      "https://id.example.com",
      [
        {
          ..base,
          auth_method: "private_key_jwt",
          secret_hash: Some("pbkdf2-sha256$10000$AA$AA"),
        },
      ],
      features=Features::all_enabled(),
      formats=Formats::new(access_token=Some("jwt")).unwrap(),
    )
    is Err(InvalidClient("demo-web")),
  )
  assert_true(
    Provider::new(
      "https://id.example.com",
      [confidential_client()],
      features=Features::all_enabled(),
      formats=Formats::new(access_token=Some("jwt")).unwrap(),
    )
    is Ok(_),
  )
}

///|
test "token endpoint client authentication" {
  let provider = Provider::new(
    "https://id.example.com",
    [demo_client(), confidential_client()],
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  // Public clients authenticate by client_id alone.
  assert_true(
    provider.authenticate_client("demo-web") is Ok(client) &&
    client.client_id == "demo-web",
  )
  assert_true(
    provider.authenticate_client("demo-web", secret=Some("anything"))
    is Err({ error: "invalid_client", .. }),
  )
  // Confidential clients must present the matching secret.
  assert_true(
    provider.authenticate_client(
      "confidential-app",
      secret=Some("client-secret"),
    )
    is Ok(_),
  )
  assert_true(
    provider.authenticate_client(
      "confidential-app",
      secret=Some("client-secret "),
    )
    is Err({ error: "invalid_client", .. }),
  )
  assert_true(
    provider.authenticate_client("confidential-app")
    is Err({ error: "invalid_client", .. }),
  )
  assert_true(
    provider.authenticate_client("unknown")
    is Err({ error: "invalid_client", .. }),
  )
  assert_eq(provider.client_auth_methods(), [
    "client_secret_basic", "client_secret_jwt", "client_secret_post", "private_key_jwt",
    "none",
  ])
}

///|
fn mixed_engine(now : Ref[Int64]) -> AuthorizationServer {
  let count = Ref(0)
  AuthorizationServer::new(
    Provider::new(
      "https://id.example.com",
      [demo_client(), confidential_client()],
      features=Features::all_enabled(),
      formats=Formats::new(access_token=Some("jwt")).unwrap(),
    ).unwrap(),
    accounts=test_accounts(),
    clock=() => now.val,
    random=() => {
      count.val += 1
      "confidential-id-" + count.val.to_string()
    },
    sign=claims => claims.stringify(),
  )
}

///|
fn confidential_code(engine : AuthorizationServer) -> String {
  let request : AuthorizationRequest = {
    ..valid_request(),
    client_id: "confidential-app",
    redirect_uri: "http://127.0.0.1:8082/callback",
    scope: "openid profile offline_access",
    prompt: Some("consent"),
  }
  let id = engine.begin(request, "browser").unwrap()
  let response = engine
    .login(id, "browser", Some("demo-user"), consent=true)
    .unwrap()
  response.parameter("code").unwrap()
}

///|
test "confidential client exchange requires the registered secret" {
  let engine = mixed_engine(Ref(1000L))
  let code = confidential_code(engine)
  assert_true(
    engine.exchange(
      code,
      "confidential-app",
      "http://127.0.0.1:8082/callback",
      verifier,
      client_secret=Some("client-secret"),
    )
    is Ok(_),
  )
}

///|
test "wrong client secret burns the code instead of leaving it usable" {
  let engine = mixed_engine(Ref(1000L))
  let code = confidential_code(engine)
  assert_true(
    engine.exchange(
      code,
      "confidential-app",
      "http://127.0.0.1:8082/callback",
      verifier,
      client_secret=Some("wrong"),
    )
    is Err({ error: "invalid_client", .. }),
  )
  assert_true(
    engine.exchange(
      code,
      "confidential-app",
      "http://127.0.0.1:8082/callback",
      verifier,
      client_secret=Some("client-secret"),
    )
    is Err({ error: "invalid_grant", .. }),
  )
}

///|
test "public clients cannot add a secret and confidential clients cannot omit one" {
  let engine = mixed_engine(Ref(1000L))
  let web = issue_code(engine)
  assert_true(
    engine.exchange(
      web,
      "demo-web",
      valid_request().redirect_uri,
      verifier,
      client_secret=Some("anything"),
    )
    is Err({ error: "invalid_client", .. }),
  )
  let code = confidential_code(engine)
  assert_true(
    engine.exchange(
      code, "confidential-app", "http://127.0.0.1:8082/callback", verifier,
    )
    is Err({ error: "invalid_client", .. }),
  )
}

///|
test "metadata advertises configured client authentication methods" {
  let public_only = provider().metadata()
  guard public_only is Object(fields) else { fail("expected metadata") }
  assert_eq(fields["token_endpoint_auth_methods_supported"], [
    "client_secret_basic", "client_secret_jwt", "client_secret_post", "private_key_jwt",
    "none",
  ])
  let narrowed = Provider::new(
    "https://id.example.com",
    [demo_client()],
    client_auth_methods=Some(["none"]),
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  guard narrowed.metadata() is Object(fields) else { fail("expected metadata") }
  assert_eq(fields["token_endpoint_auth_methods_supported"], ["none"])
  assert_true(
    Provider::new(
      "https://id.example.com",
      [confidential_client()],
      client_auth_methods=Some(["none"]),
      features=Features::all_enabled(),
      formats=Formats::new(access_token=Some("jwt")).unwrap(),
    )
    is Err(InvalidClient(_)),
  )
}

///|
fn client_secret_jwt_client() -> Client {
  {
    client_id: "secret-jwt-app",
    application_type: "web",
    client_name: None,
    grant_types: ["authorization_code"],
    response_modes: [],
    default_max_age: None,
    redirect_uris: ["http://127.0.0.1:8083/callback"],
    scopes: ["openid"],
    response_types: ["code"],
    subject_type: "public",
    sector_identifier_uri: None,
    sector_identifier: None,
    auth_method: client_auth_secret_jwt,
    secret_hash: None,
    jwt_secret: Some("shared-jwt-key"),
    jwks: [],
    tls_client_subject: None,
    backchannel_logout_uri: None,
    backchannel_logout_session_required: false,
    post_logout_redirect_uris: [],
    client_notification_endpoint: None,
    id_token_encrypted_response_alg: None,
    introspection_signed_response_alg: None,
    userinfo_signed_response_alg: None,
    userinfo_encrypted_response_alg: None,
    userinfo_encrypted_response_enc: None,
    introspection_encrypted_response_alg: None,
    introspection_encrypted_response_enc: None,
    authorization_signed_response_alg: None,
    authorization_encrypted_response_alg: None,
    authorization_encrypted_response_enc: None,
    request_object_signing_alg: None,
    require_signed_request_object: false,
    require_pushed_authorization_requests: false,
    request_object_encryption_alg: None,
    request_object_encryption_enc: None,
    dpop_bound_access_tokens: false,
    tls_client_certificate_bound_access_tokens: false,
    default_acr_values: [],
    require_auth_time: false,
    extra_metadata: Map([]),
    jose: ClientJose::default(),
    tls_subject_selector: None,
    ciba: CibaClient::default(),
    id_token_encrypted_response_enc: None,
  }
}

///|
fn private_key_jwt_client(jwk : Jwk) -> Client {
  {
    client_id: "key-jwt-app",
    application_type: "web",
    client_name: None,
    grant_types: ["authorization_code"],
    response_modes: [],
    default_max_age: None,
    redirect_uris: ["http://127.0.0.1:8084/callback"],
    scopes: ["openid"],
    response_types: ["code"],
    subject_type: "public",
    sector_identifier_uri: None,
    sector_identifier: None,
    auth_method: client_auth_private_key_jwt,
    secret_hash: None,
    jwt_secret: None,
    jwks: [jwk],
    tls_client_subject: None,
    backchannel_logout_uri: None,
    backchannel_logout_session_required: false,
    post_logout_redirect_uris: [],
    client_notification_endpoint: None,
    id_token_encrypted_response_alg: None,
    introspection_signed_response_alg: None,
    userinfo_signed_response_alg: None,
    userinfo_encrypted_response_alg: None,
    userinfo_encrypted_response_enc: None,
    introspection_encrypted_response_alg: None,
    introspection_encrypted_response_enc: None,
    authorization_signed_response_alg: None,
    authorization_encrypted_response_alg: None,
    authorization_encrypted_response_enc: None,
    request_object_signing_alg: None,
    require_signed_request_object: false,
    require_pushed_authorization_requests: false,
    request_object_encryption_alg: None,
    request_object_encryption_enc: None,
    dpop_bound_access_tokens: false,
    tls_client_certificate_bound_access_tokens: false,
    default_acr_values: [],
    require_auth_time: false,
    extra_metadata: Map([]),
    jose: ClientJose::default(),
    tls_subject_selector: None,
    ciba: CibaClient::default(),
    id_token_encrypted_response_enc: None,
  }
}

///|
fn tls_client_auth_client() -> Client {
  {
    client_id: "mtls-app",
    application_type: "web",
    client_name: None,
    grant_types: ["authorization_code"],
    response_modes: [],
    default_max_age: None,
    redirect_uris: ["http://127.0.0.1:8085/callback"],
    scopes: ["openid"],
    response_types: ["code"],
    subject_type: "public",
    sector_identifier_uri: None,
    sector_identifier: None,
    auth_method: client_auth_tls,
    secret_hash: None,
    jwt_secret: None,
    jwks: [],
    tls_client_subject: Some("CN=mtls-app"),
    backchannel_logout_uri: None,
    backchannel_logout_session_required: false,
    post_logout_redirect_uris: [],
    client_notification_endpoint: None,
    id_token_encrypted_response_alg: None,
    introspection_signed_response_alg: None,
    userinfo_signed_response_alg: None,
    userinfo_encrypted_response_alg: None,
    userinfo_encrypted_response_enc: None,
    introspection_encrypted_response_alg: None,
    introspection_encrypted_response_enc: None,
    authorization_signed_response_alg: None,
    authorization_encrypted_response_alg: None,
    authorization_encrypted_response_enc: None,
    request_object_signing_alg: None,
    require_signed_request_object: false,
    require_pushed_authorization_requests: false,
    request_object_encryption_alg: None,
    request_object_encryption_enc: None,
    dpop_bound_access_tokens: false,
    tls_client_certificate_bound_access_tokens: false,
    default_acr_values: [],
    require_auth_time: false,
    extra_metadata: Map([]),
    jose: ClientJose::default(),
    tls_subject_selector: None,
    ciba: CibaClient::default(),
    id_token_encrypted_response_enc: None,
  }
}

///|
fn jwt_b64(bytes : BytesView) -> String {
  @base64.encode(bytes, padding=false, url_safe=true)
}

///|
fn assertion_claims(
  client_id : String,
  audience : String,
  now : Int64,
  jti : String,
  expires : Int64,
) -> Json {
  {
    "iss": client_id,
    "sub": client_id,
    "aud": audience,
    "jti": jti,
    "iat": Json::number(now.to_double()),
    "exp": Json::number(expires.to_double()),
  }
}

///|
fn hs256_assertion(
  claims : Json,
  key : String,
  alg~ : String = "HS256",
) -> String {
  let header : Json = { "alg": alg, "typ": "JWT" }
  let input = jwt_b64(@utf8.encode(header.stringify())) +
    "." +
    jwt_b64(@utf8.encode(claims.stringify()))
  let signature = hmac_sha256(@utf8.encode(key), @utf8.encode(input))
  input + "." + jwt_b64(signature)
}

///|
fn rs256_assertion(
  claims : Json,
  key : @rsa.PrivateKey,
  kid : String,
  alg~ : String = "RS256",
) -> String {
  let header : Json = { "alg": alg, "typ": "JWT", "kid": kid }
  let input = jwt_b64(@utf8.encode(header.stringify())) +
    "." +
    jwt_b64(@utf8.encode(claims.stringify()))
  input + "." + jwt_b64(key.sign(@utf8.encode(input)))
}

///|
fn accepts_assertion(
  provider : Provider,
  client_id : String,
  assertion : String,
  audience : String,
  now : Int64,
) -> Bool {
  provider.authenticate_client(
    client_id,
    assertion=Some(assertion),
    assertion_type=Some(client_assertion_type_jwt),
    audience~,
    now~,
  )
  is Ok(_)
}

///|
fn test_rsa() -> (@rsa.PrivateKey, Jwk) raise {
  let record = generate_key("k-client-test", 1000L)
  let key = record.private_key()
  (key, { kid: record.kid, n: record.n, e: record.e, })
}

///|
test "client_secret_jwt accepts HS256 and rejects invalid assertions" {
  let provider = Provider::new(
    "https://id.example.com",
    [client_secret_jwt_client()],
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  let audience = "https://id.example.com/token"
  let now = 1000L
  let client_id = "secret-jwt-app"
  let good = hs256_assertion(
    assertion_claims(client_id, audience, now, "jti-good", now + 300),
    "shared-jwt-key",
  )
  assert_true(accepts_assertion(provider, client_id, good, audience, now))
  // A verified assertion is one-time; the replay cache refuses a second use.
  assert_false(accepts_assertion(provider, client_id, good, audience, now))
  // The issuer identifier is an accepted audience alternative, as upstream.
  assert_true(
    accepts_assertion(
      provider,
      client_id,
      hs256_assertion(
        assertion_claims(
          client_id,
          "https://id.example.com",
          now,
          "jti-issuer-aud",
          now + 300,
        ),
        "shared-jwt-key",
      ),
      audience,
      now,
    ),
  )
  assert_false(
    accepts_assertion(
      provider,
      client_id,
      hs256_assertion(
        assertion_claims(client_id, audience, now, "jti-wrong-key", now + 300),
        "other-key",
      ),
      audience,
      now,
    ),
  )
  assert_false(
    accepts_assertion(
      provider,
      client_id,
      hs256_assertion(
        assertion_claims(client_id, audience, now, "jti-expired", now - 20),
        "shared-jwt-key",
      ),
      audience,
      now,
    ),
  )
  assert_false(
    accepts_assertion(
      provider,
      client_id,
      hs256_assertion(
        assertion_claims(
          client_id,
          "https://id.example.com/other",
          now,
          "jti-wrong-aud",
          now + 300,
        ),
        "shared-jwt-key",
      ),
      audience,
      now,
    ),
  )
  // The wrong JOSE algorithm is refused even when the HMAC itself is valid.
  assert_false(
    accepts_assertion(
      provider,
      client_id,
      hs256_assertion(
        assertion_claims(client_id, audience, now, "jti-wrong-alg", now + 300),
        "shared-jwt-key",
        alg="RS256",
      ),
      audience,
      now,
    ),
  )
  let no_jti : Json = {
    "iss": client_id,
    "sub": client_id,
    "aud": audience,
    "exp": Json::number((now + 300).to_double()),
  }
  assert_false(
    accepts_assertion(
      provider,
      client_id,
      hs256_assertion(no_jti, "shared-jwt-key"),
      audience,
      now,
    ),
  )
  // The assertion type is part of the authentication method.
  assert_true(
    provider.authenticate_client(
      client_id,
      assertion=Some(
        hs256_assertion(
          assertion_claims(client_id, audience, now, "jti-type", now + 300),
          "shared-jwt-key",
        ),
      ),
      assertion_type=Some("wrong-type"),
      audience~,
      now~,
    )
    is Err({ error: "invalid_client", .. }),
  )
  let metadata = provider.metadata()
  guard metadata is Object(fields) else { fail("expected metadata") }
  assert_eq(
    fields["token_endpoint_auth_methods_supported"],
    Json::array([
      Json::string(client_auth_basic),
      Json::string(client_auth_secret_jwt),
      Json::string(client_auth_post),
      Json::string(client_auth_private_key_jwt),
      Json::string(client_auth_none),
    ]),
  )
  assert_eq(
    fields["token_endpoint_auth_signing_alg_values_supported"],
    Json::array(
      ["HS256", "RS256", "PS256", "ES256", "Ed25519", "EdDSA"].map(Json::string),
    ),
  )
}

///|
test "metadata lists only the signing algorithms of configured JWT auth methods" {
  let (_, jwk) = test_rsa()
  let both = Provider::new(
    "https://id.example.com",
    [client_secret_jwt_client(), private_key_jwt_client(jwk)],
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  guard both.metadata() is Object(fields) else { fail("expected metadata") }
  assert_eq(
    fields["token_endpoint_auth_signing_alg_values_supported"],
    Json::array(
      ["HS256", "RS256", "PS256", "ES256", "Ed25519", "EdDSA"].map(Json::string),
    ),
  )
  let only_key = Provider::new(
    "https://id.example.com",
    [private_key_jwt_client(jwk)],
    client_auth_methods=Some([client_auth_private_key_jwt, client_auth_none]),
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  guard only_key.metadata() is Object(fields) else { fail("expected metadata") }
  assert_eq(
    fields["token_endpoint_auth_signing_alg_values_supported"],
    Json::array(
      ["RS256", "PS256", "ES256", "Ed25519", "EdDSA"].map(Json::string),
    ),
  )
}

///|
test "private_key_jwt verifies RS256 against registered JWKS" {
  let (key, jwk) = test_rsa()
  let (other_key, _) = test_rsa()
  let provider = Provider::new(
    "https://id.example.com",
    [private_key_jwt_client(jwk)],
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  let audience = "https://id.example.com/token"
  let now = 1000L
  let client_id = "key-jwt-app"
  let good = rs256_assertion(
    assertion_claims(client_id, audience, now, "jti-rsa-good", now + 300),
    key,
    jwk.kid,
  )
  assert_true(accepts_assertion(provider, client_id, good, audience, now))
  assert_false(accepts_assertion(provider, client_id, good, audience, now))
  // An unknown kid cannot select a key.
  assert_false(
    accepts_assertion(
      provider,
      client_id,
      rs256_assertion(
        assertion_claims(client_id, audience, now, "jti-rsa-kid", now + 300),
        key,
        "unknown-kid",
      ),
      audience,
      now,
    ),
  )
  // A signature from another key with the registered kid is refused.
  assert_false(
    accepts_assertion(
      provider,
      client_id,
      rs256_assertion(
        assertion_claims(client_id, audience, now, "jti-rsa-key", now + 300),
        other_key,
        jwk.kid,
      ),
      audience,
      now,
    ),
  )
  assert_false(
    accepts_assertion(
      provider,
      client_id,
      rs256_assertion(
        assertion_claims(
          client_id,
          "https://id.example.com/other",
          now,
          "jti-rsa-aud",
          now + 300,
        ),
        key,
        jwk.kid,
      ),
      audience,
      now,
    ),
  )
  assert_false(
    accepts_assertion(
      provider,
      client_id,
      rs256_assertion(
        assertion_claims(client_id, audience, now, "jti-rsa-exp", now - 20),
        key,
        jwk.kid,
      ),
      audience,
      now,
    ),
  )
  // The engine carries assertion credentials through the same path.
  let clock = Ref(1000L)
  let count = Ref(0)
  let engine = AuthorizationServer::new(
    provider,
    accounts=test_accounts(),
    clock=() => clock.val,
    random=() => {
      count.val += 1
      "key-jwt-id-" + count.val.to_string()
    },
    sign=claims => claims.stringify(),
  )
  let request : AuthorizationRequest = {
    ..valid_request(),
    client_id,
    redirect_uri: "http://127.0.0.1:8084/callback",
    scope: "openid",
  }
  let id = engine.begin(request, "browser").unwrap()
  let response = engine
    .login(id, "browser", Some("demo-user"), consent=true)
    .unwrap()
  let code = response.parameter("code").unwrap()
  let assertion = rs256_assertion(
    assertion_claims(client_id, audience, 1000L, "jti-engine", 1300L),
    key,
    jwk.kid,
  )
  assert_true(
    engine.exchange(
      code,
      client_id,
      "http://127.0.0.1:8084/callback",
      verifier,
      client_assertion=Some(assertion),
      client_assertion_type=Some(client_assertion_type_jwt),
    )
    is Ok(_),
  )
}

///|
test "tls_client_auth requires the trusted proxy and a matching subject" {
  let trusted = Provider::new(
    "https://id.example.com",
    [tls_client_auth_client()],
    trust_proxy_client_cert=true,
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  // A certificate client without the explicit trust flag is a configuration
  // error, not an unusable client that silently advertises the method.
  assert_true(
    Provider::new(
      "https://id.example.com",
      [tls_client_auth_client()],
      features=Features::all_enabled(),
      formats=Formats::new(access_token=Some("jwt")).unwrap(),
    )
    is Err(InvalidClient("mtls-app")),
  )
  assert_true(
    trusted.authenticate_client("mtls-app", tls_subject=Some("CN=mtls-app"))
    is Ok(_),
  )
  assert_true(
    trusted.authenticate_client("mtls-app", tls_subject=Some("CN=other"))
    is Err({ error: "invalid_client", .. }),
  )
  assert_true(
    trusted.authenticate_client("mtls-app")
    is Err({ error: "invalid_client", .. }),
  )
}

///|
test "client authentication configuration requires matching credentials" {
  let base = demo_client()
  assert_true(
    Provider::new(
      "https://id.example.com",
      [{ ..base, auth_method: client_auth_secret_jwt, }],
      features=Features::all_enabled(),
      formats=Formats::new(access_token=Some("jwt")).unwrap(),
    )
    is Err(InvalidClient("demo-web")),
  )
  assert_true(
    Provider::new(
      "https://id.example.com",
      [{ ..base, auth_method: client_auth_private_key_jwt, }],
      features=Features::all_enabled(),
      formats=Formats::new(access_token=Some("jwt")).unwrap(),
    )
    is Err(InvalidClient("demo-web")),
  )
  assert_true(
    Provider::new(
      "https://id.example.com",
      [{ ..base, auth_method: client_auth_tls, }],
      features=Features::all_enabled(),
      formats=Formats::new(access_token=Some("jwt")).unwrap(),
    )
    is Err(InvalidClient("demo-web")),
  )
  assert_true(
    Provider::new(
      "https://id.example.com",
      [
        {
          ..base,
          auth_method: client_auth_secret_jwt,
          jwt_secret: Some("key"),
          secret_hash: Some("pbkdf2-sha256$10000$AA$AA"),
        },
      ],
      features=Features::all_enabled(),
      formats=Formats::new(access_token=Some("jwt")).unwrap(),
    )
    is Err(InvalidClient("demo-web")),
  )
}
