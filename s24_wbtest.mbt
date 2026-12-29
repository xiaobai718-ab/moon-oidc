///|
/// S24: the FAPI security profile, as far as the engine can decide it on its own.
/// A FAPI deployment accepts only asymmetric client authentication, only the plain
/// code response type, and only sender-constrained access tokens. PAR-only requests
/// are the host's half of the profile and are covered by `cmd/server`.

///|
fn fapi_client(client_id : String, auth_method : String) -> Client {
  {
    client_id,
    application_type: "web",
    client_name: None,
    grant_types: ["authorization_code", "refresh_token"],
    response_modes: [],
    default_max_age: None,
    redirect_uris: ["http://127.0.0.1:8080/callback"],
    scopes: ["openid", "profile", "offline_access"],
    response_types: ["code"],
    subject_type: "public",
    sector_identifier_uri: None,
    sector_identifier: None,
    auth_method,
    secret_hash: match auth_method {
      "client_secret_basic" | "client_secret_post" =>
        Some(
          "pbkdf2-sha256$1000$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        )
      _ => None
    },
    jwt_secret: match auth_method {
      "client_secret_jwt" => Some("shared-secret")
      _ => None
    },
    jwks: [],
    tls_client_subject: match auth_method {
      "tls_client_auth" => Some("CN=fapi-client")
      _ => None
    },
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
/// A code request for the FAPI client.
fn fapi_request() -> AuthorizationRequest {
  {
    client_id: "fapi-client",
    redirect_uri: "http://127.0.0.1:8080/callback",
    response_type: "code",
    response_mode: None,
    scope: "openid profile offline_access",
    code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
    code_challenge_method: "S256",
    state: Some("fapi-state"),
    nonce: Some("fapi-nonce"),
    prompt: Some("consent"),
    max_age: None,
    acr_values: None,
    claims: None,
    resources: [],
    authorization_details: [],
    extra: Map([]),
  }
}

///|
fn fapi_engine(now : Ref[Int64]) -> AuthorizationServer {
  let count = Ref(0)
  let provider = Provider::new(
    "https://id.example.com",
    [fapi_client("fapi-client", client_auth_tls)],
    fapi=true,
    trust_proxy_client_cert=true,
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  AuthorizationServer::new(
    provider,
    accounts=test_accounts(),
    clock=() => now.val,
    random=() => {
      count.val += 1
      "s24-id-" + count.val.to_string()
    },
    sign=claims => claims.stringify(),
  )
}

///|
test "a FAPI deployment refuses symmetric and public clients" {
  let issuer = "https://id.example.com"
  for
    auth in [
      client_auth_none, client_auth_basic, client_auth_post, client_auth_secret_jwt,
    ] {
    assert_true(
      Provider::new(
        issuer,
        [fapi_client("fapi-client", auth)],
        fapi=true,
        features=Features::all_enabled(),
        formats=Formats::new(access_token=Some("jwt")).unwrap(),
      )
      is Err(InvalidClient(_)),
    )
  }
  // An asymmetric method stays available (mTLS needs the trusted-proxy opt in).
  assert_true(
    Provider::new(
      issuer,
      [fapi_client("fapi-client", client_auth_tls)],
      fapi=true,
      trust_proxy_client_cert=true,
      features=Features::all_enabled(),
      formats=Formats::new(access_token=Some("jwt")).unwrap(),
    )
    is Ok(_),
  )
  // Without the profile the same clients load as before.
  assert_true(
    Provider::new(
      issuer,
      [fapi_client("fapi-client", client_auth_basic)],
      features=Features::all_enabled(),
      formats=Formats::new(access_token=Some("jwt")).unwrap(),
    )
    is Ok(_),
  )
}

///|
test "a FAPI deployment takes only the code response type" {
  let engine = fapi_engine(Ref(1000L))
  let hybrid : AuthorizationRequest = {
    ..fapi_request(),
    response_type: "code id_token",
    response_mode: Some("fragment"),
  }
  assert_true(
    engine.begin(hybrid, "browser") is Err({ error: "invalid_request", .. }),
  )
  // The plain code flow is accepted.
  assert_true(engine.begin(fapi_request(), "browser") is Ok(_))
}

///|
test "a FAPI deployment mints only sender-constrained tokens" {
  let engine = fapi_engine(Ref(1000L))
  let id = engine.begin(fapi_request(), "browser").unwrap()
  let response = engine
    .login(id, "browser", Some("demo-user"), consent=true)
    .unwrap()
  let code = response.parameter("code").unwrap()
  // Without a DPoP key or a bound certificate the exchange is refused.
  assert_true(
    engine.exchange(
      code,
      "fapi-client",
      fapi_request().redirect_uri,
      verifier,
      tls_client_subject=Some("CN=fapi-client"),
    )
    is Err({ error: "invalid_request", .. }),
  )
  let second = engine.begin(fapi_request(), "browser").unwrap()
  let again = engine
    .login(second, "browser", Some("demo-user"), consent=true)
    .unwrap()
  let tokens = engine
    .exchange(
      again.parameter("code").unwrap(),
      "fapi-client",
      fapi_request().redirect_uri,
      verifier,
      tls_client_subject=Some("CN=fapi-client"),
      dpop_jkt=Some("fapi-jkt"),
    )
    .unwrap()
  guard tokens
    is { "access_token": String(access), "refresh_token": String(refresh), .. } else {
    fail("expected tokens")
  }
  assert_true(
    engine.introspect(access, "fapi-client")
    is { "active": True, "cnf": { "jkt": String("fapi-jkt"), .. }, .. },
  )
  // The refresh token inherited the DPoP binding, so dropping the proof is a
  // grant error before the profile rule is even consulted.
  assert_true(
    engine.refresh(
      refresh,
      "fapi-client",
      tls_client_subject=Some("CN=fapi-client"),
    )
    is Err({ error: "invalid_grant", .. }),
  )
  assert_true(
    engine.refresh(
      refresh,
      "fapi-client",
      tls_client_subject=Some("CN=fapi-client"),
      dpop_jkt=Some("fapi-jkt"),
    )
    is Ok(_),
  )
}
