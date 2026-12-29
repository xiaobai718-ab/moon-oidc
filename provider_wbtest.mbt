///|
fn demo_client() -> Client {
  {
    client_id: "demo-web",
    application_type: "web",
    client_name: None,
    grant_types: ["authorization_code", "refresh_token"],
    response_modes: [],
    default_max_age: None,
    redirect_uris: ["http://127.0.0.1:8080/callback"],
    scopes: ["openid", "profile", "email", "offline_access"],
    response_types: ["code", "code id_token", "id_token", "none"],
    subject_type: "public",
    sector_identifier_uri: None,
    sector_identifier: None,
    auth_method: client_auth_none,
    secret_hash: None,
    jwt_secret: None,
    jwks: [],
    tls_client_subject: None,
    backchannel_logout_uri: Some("http://127.0.0.1:8080/backchannel-logout"),
    backchannel_logout_session_required: false,
    post_logout_redirect_uris: ["http://127.0.0.1:8080/after-logout"],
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
/// A public client that registered the CIBA grant. Upstream refuses the
/// backchannel endpoint for a client whose `grant_types` omit it
/// (`lib/actions/authorization/client.js#checkClientGrantType`); CIBA tests use
/// this client so they exercise the eligible path rather than the refusal.
fn ciba_client() -> Client {
  {
    ..demo_client(),
    grant_types: ["authorization_code", "refresh_token", grant_type_ciba],
    ciba: CibaClient::new(delivery_mode=Some("poll")).unwrap(),
  }
}

///|
fn provider() -> Provider {
  Provider::new(
    "https://id.example.com",
    [demo_client()],
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
}

///|
/// The same deployment with every response type this profile renders, including
/// the implicit-token ones that upstream leaves off by default (`responseTypes`).
fn hybrid_provider() -> Provider {
  Provider::new(
    "https://id.example.com",
    [
      {
        ..demo_client(),
        response_types: [
          "code", "code id_token", "code token", "code id_token token", "id_token",
          "id_token token", "none",
        ],
      },
    ],
    response_types=[
      "code", "code id_token", "code token", "code id_token token", "id_token", "id_token token",
      "none",
    ],
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
}

///|
fn valid_request() -> AuthorizationRequest {
  {
    client_id: "demo-web",
    redirect_uri: "http://127.0.0.1:8080/callback",
    response_type: "code",
    response_mode: None,
    scope: "openid profile",
    code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
    code_challenge_method: "S256",
    state: Some("caller-state"),
    nonce: Some("caller-nonce"),
    prompt: None,
    max_age: None,
    acr_values: None,
    claims: None,
    resources: [],
    authorization_details: [],
    extra: Map([]),
  }
}

///|
/// A request that qualifies for a refresh token under the upstream
/// `issueRefreshToken` default: an `offline_access` grant that prompts for
/// consent, for a client allowed the `refresh_token` grant. Upstream ignores an
/// `offline_access` request otherwise (`lib/actions/authorization/scopes.js`).
fn refresh_request() -> AuthorizationRequest {
  {
    ..valid_request(),
    scope: "openid profile offline_access",
    prompt: Some("consent"),
  }
}

///|
test "issuer rejects insecure and ambiguous origins" {
  for
    issuer in [
      "http://id.example.com", "https://id.example.com/", "https://user@id.example.com",
      "https://id.example.com?next=evil", "https://id.example.com#fragment", "https://id.example.com\\evil",
      "https://id.example.com:0", "https://id.example.com:65536", "https://id.example.com:",
      "https://id..example.com", "https://-id.example.com", "https://id.example.com\n",
    ] {
    assert_true(
      Provider::new(
        issuer,
        [],
        features=Features::all_enabled(),
        formats=Formats::new(access_token=Some("jwt")).unwrap(),
      )
      is Err(InvalidIssuer),
    )
  }
}

///|
test "HTTP development requires explicit loopback opt in" {
  assert_true(
    Provider::new(
      "http://127.0.0.1:3000",
      [],
      features=Features::all_enabled(),
      formats=Formats::new(access_token=Some("jwt")).unwrap(),
    )
    is Err(InvalidIssuer),
  )
  for
    issuer in [
      "http://127.0.0.1:3000", "http://localhost:3000", "http://[::1]:3000",
    ] {
    assert_true(
      Provider::new(
        issuer,
        [],
        allow_loopback_http=true,
        features=Features::all_enabled(),
        formats=Formats::new(access_token=Some("jwt")).unwrap(),
      )
      is Ok(_),
    )
  }
  for
    issuer in [
      "http://localhost.evil", "http://127.0.0.2", "http://example.com",
    ] {
    assert_true(
      Provider::new(
        issuer,
        [],
        allow_loopback_http=true,
        features=Features::all_enabled(),
        formats=Formats::new(access_token=Some("jwt")).unwrap(),
      )
      is Err(InvalidIssuer),
    )
  }
}

///|
test "duplicate client identifiers are rejected" {
  assert_true(
    Provider::new(
      "https://id.example.com",
      [demo_client(), demo_client()],
      features=Features::all_enabled(),
      formats=Formats::new(access_token=Some("jwt")).unwrap(),
    )
    is Err(DuplicateClient("demo-web")),
  )
}

///|
test "client registration rejects unsafe callback addresses and scopes" {
  let client = demo_client()
  for
    uri in [
      "http://example.com/callback", "https://user@example.com/callback", "https://example.com/callback#fragment",
      "https://example.com\\evil/callback", "/callback", "javascript:alert(1)",
    ] {
    assert_true(
      Provider::new(
        "https://id.example.com",
        [{ ..client, redirect_uris: [uri], }],
        features=Features::all_enabled(),
        formats=Formats::new(access_token=Some("jwt")).unwrap(),
      )
      is Err(InvalidClient("demo-web")),
    )
  }
  assert_true(
    Provider::new(
      "https://id.example.com",
      [{ ..client, scopes: ["profile"], }],
      features=Features::all_enabled(),
      formats=Formats::new(access_token=Some("jwt")).unwrap(),
    )
    is Err(InvalidClient("demo-web")),
  )
}

///|
test "registered request retains identity scopes state and nonce" {
  let result = provider().validate_authorization(valid_request()).unwrap()
  assert_eq(result.client_id, "demo-web")
  assert_eq(result.scopes, ["openid", "profile"])
  assert_eq(result.state, Some("caller-state"))
  assert_eq(result.nonce, Some("caller-nonce"))
}

///|
test "unknown clients fail before an interaction can be created" {
  let request = { ..valid_request(), client_id: "attacker", }
  assert_true(
    provider().validate_authorization(request)
    is Err({ error: "invalid_request", .. }),
  )
}

///|
test "callback matching is exact rather than prefix host or wildcard matching" {
  for
    uri in [
      "http://127.0.0.1:8080/callback/evil", "http://127.0.0.1:8080/callback?next=evil",
      "http://127.0.0.1:8080/callback#fragment", "http://127.0.0.1:8081/callback",
      "http://evil.example/callback", "http://127.0.0.1:8080/%63allback",
    ] {
    assert_true(
      provider().validate_authorization({
        ..valid_request(),
        redirect_uri: uri,
      })
      is Err({ error: "invalid_request", .. }),
    )
  }
}

///|
test "implicit response type is outside this code flow profile" {
  assert_true(
    provider().validate_authorization({
      ..valid_request(),
      response_type: "token",
    })
    is Err({ error: "unsupported_response_type", .. }),
  )
}

///|
test "OIDC scope is required and privilege escalation is refused" {
  for scope in ["profile", "openid admin", "openid  profile", "openid\tprofile"] {
    assert_true(
      provider().validate_authorization({ ..valid_request(), scope, })
      is Err({ error: "invalid_scope", .. }),
    )
  }
  // An absent scope parameter is a missing field, not a malformed one.
  assert_true(
    provider().validate_authorization({ ..valid_request(), scope: "", })
    is Err({ error: "invalid_request", .. }),
  )
}

///|
test "S256 challenge syntax is mandatory" {
  for
    challenge in [
      "", "short", "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-c=", "!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!",
    ] {
    assert_true(
      provider().validate_authorization({
        ..valid_request(),
        code_challenge: challenge,
      })
      is Err({ error: "invalid_request", .. }),
    )
  }
  assert_true(
    provider().validate_authorization({
      ..valid_request(),
      code_challenge_method: "plain",
    })
    is Err({ error: "invalid_request", .. }),
  )
}

///|
test "configuration snapshots caller arrays" {
  let client = demo_client()
  let config = Provider::new(
    "https://id.example.com",
    [client],
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  client.redirect_uris.push("https://attacker.example/callback")
  client.scopes.push("admin")
  assert_true(
    config.validate_authorization({
      ..valid_request(),
      redirect_uri: "https://attacker.example/callback",
    })
    is Err(_),
  )
  assert_true(
    config.validate_authorization({ ..valid_request(), scope: "openid admin", })
    is Err(_),
  )
}

///|
test "metadata reports configured issuer scopes and only supported grants" {
  let metadata = provider().metadata()
  guard metadata is Object(fields) else { fail("Expected metadata object") }
  assert_eq(fields["issuer"], "https://id.example.com")
  assert_eq(fields["authorization_endpoint"], "https://id.example.com/auth")
  assert_eq(fields["jwks_uri"], "https://id.example.com/jwks")
  assert_eq(fields["token_endpoint"], "https://id.example.com/token")
  assert_eq(fields["userinfo_endpoint"], "https://id.example.com/me")
  assert_eq(
    fields["pushed_authorization_request_endpoint"],
    "https://id.example.com/request",
  )
  assert_eq(fields["registration_endpoint"], "https://id.example.com/reg")
  assert_true(fields["request_parameter_supported"] is True)
  assert_true(fields["request_uri_parameter_supported"] is False)
  assert_true(fields["claims_parameter_supported"] is True)
  assert_true(fields["authorization_response_iss_parameter_supported"] is True)
  assert_false(fields.contains("require_pushed_authorization_requests"))
  assert_eq(fields["request_object_signing_alg_values_supported"], [
    "HS256", "RS256", "PS256", "ES256", "Ed25519", "EdDSA",
  ])
  assert_eq(fields["dpop_signing_alg_values_supported"], [
    "ES256", "Ed25519", "EdDSA",
  ])
  assert_eq(fields["code_challenge_methods_supported"], ["S256"])
  assert_eq(fields["response_types_supported"], [
    "code id_token", "code", "id_token", "none",
  ])
  assert_eq(fields["response_modes_supported"], [
    "form_post", "fragment", "query", "web_message", "jwt", "query.jwt", "fragment.jwt",
    "form_post.jwt", "web_message.jwt",
  ])
  assert_eq(fields["authorization_signing_alg_values_supported"], [
    "RS256", "PS256", "ES256", "Ed25519", "EdDSA",
  ])
  assert_eq(fields["scopes_supported"], [
    "email", "openid", "profile", "offline_access",
  ])
  // Refresh, device, client-credentials and CIBA grants are implemented, so they
  // appear alongside the code grant. `implicit` is there because the default
  // response types include `id_token` (upstream lib/helpers/client_schema.js).
  assert_eq(fields["grant_types_supported"], [
    "implicit", "authorization_code", "refresh_token", "client_credentials", grant_type_device_code,
    grant_type_ciba, grant_type_token_exchange, grant_type_pre_authorized_code,
  ])
  assert_eq(
    fields["backchannel_authentication_endpoint"],
    "https://id.example.com/backchannel",
  )
  assert_eq(fields["backchannel_token_delivery_modes_supported"], ["poll"])
  assert_eq(
    fields["device_authorization_endpoint"],
    "https://id.example.com/device/auth",
  )
  assert_eq(
    fields["revocation_endpoint"],
    "https://id.example.com/token/revocation",
  )
  assert_eq(
    fields["introspection_endpoint"],
    "https://id.example.com/token/introspection",
  )
  assert_eq(
    fields["end_session_endpoint"],
    "https://id.example.com/session/end",
  )
  assert_true(fields["backchannel_logout_supported"] is True)
  assert_true(fields["backchannel_logout_session_supported"] is True)
  assert_false(fields.contains("revocation_endpoint_auth_methods_supported"))
  assert_false(fields.contains("introspection_endpoint_auth_methods_supported"))
}

///|
test "client registry exposes registered clients only" {
  let config = provider()
  assert_eq(config.client_ids(), ["demo-web"])
  assert_true(config.client("demo-web") is Some({ client_id: "demo-web", .. }))
  assert_true(config.client("other") is None)
}

///|
test "hybrid response types are order independent and modes are checked" {
  let code = hybrid_provider()
    .validate_authorization({ ..valid_request(), response_type: "code", })
    .unwrap()
  assert_eq(code.response_type, "code")
  assert_eq(code.response_mode, response_mode_query)
  let canonical = hybrid_provider()
    .validate_authorization({
      ..valid_request(),
      response_type: "id_token code",
    })
    .unwrap()
  assert_eq(canonical.response_type, "code id_token")
  assert_eq(canonical.response_mode, response_mode_fragment)
  for
    response_type in [
      "code token", "code id_token token", "token code id_token",
    ] {
    let validated = hybrid_provider()
      .validate_authorization({ ..valid_request(), response_type, })
      .unwrap()
    assert_eq(validated.response_mode, response_mode_fragment)
  }
  let post = hybrid_provider()
    .validate_authorization({
      ..valid_request(),
      response_type: "code token",
      response_mode: Some(response_mode_form_post),
    })
    .unwrap()
  assert_eq(post.response_mode, response_mode_form_post)
  // Query would put a front-channel token in the URL.
  for response_type in ["code id_token", "code token", "code id_token token"] {
    assert_true(
      hybrid_provider().validate_authorization({
        ..valid_request(),
        response_type,
        response_mode: Some(response_mode_query),
      })
      is Err({ error: "invalid_request", .. }),
    )
  }
  assert_true(
    hybrid_provider().validate_authorization({
      ..valid_request(),
      response_mode: Some("bogus"),
    })
    is Err({ error: "unsupported_response_mode", .. }),
  )
  // Unknown or uncombinable response types are refused.
  for
    response_type in [
      "token", "code foo", "code id_token id_token", "code none", "none code",
    ] {
    assert_true(
      hybrid_provider().validate_authorization({
        ..valid_request(),
        response_type,
      })
      is Err({ error: "unsupported_response_type", .. }),
    )
  }
  // Hybrid responses need a nonce.
  for response_type in ["code id_token", "code token", "code id_token token"] {
    assert_true(
      hybrid_provider().validate_authorization({
        ..valid_request(),
        response_type,
        nonce: None,
      })
      is Err({ error: "invalid_request", .. }),
    )
  }
}
