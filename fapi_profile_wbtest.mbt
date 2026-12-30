///|
test "FAPI feature requires a valid profile and accepts both upstream values" {
  assert_true(
    Features::new(fapi=Some(true))
    is Err("'profile' must be '1.0 Final' or '2.0'"),
  )
  assert_true(
    Features::new(fapi=Some(true), fapi_profile=Some("3.0"))
    is Err("'profile' must be '1.0 Final' or '2.0'"),
  )
  let legacy = Features::new(fapi=Some(true), fapi_profile=Some("1.0 Final")).unwrap()
  assert_eq(legacy.fapi_profile(), Some("1.0 Final"))
  let modern = Features::new(fapi=Some(true), fapi_profile=Some("2.0")).unwrap()
  assert_eq(modern.fapi_profile(), Some("2.0"))
  // A boolean features.fapi switch cannot select a profile.
  assert_true(
    load_config(
      "{\"issuer\":\"https://id.example.com\",\"features\":{\"fapi\":true},\"clients\":[],\"users\":[]}",
      None,
    )
    is Err(InvalidConfig("'profile' must be '1.0 Final' or '2.0'")),
  )
  let configured = load_config(
      "{\"issuer\":\"https://id.example.com\",\"features\":{\"fapi\":{\"enabled\":true,\"profile\":\"2.0\"}},\"clients\":[],\"users\":[]}",
      None,
    )
    .unwrap()
    .provider()
  assert_true(configured.fapi())
  assert_eq(configured.fapi_profile(), Some("2.0"))
  assert_true(
    load_config(
      "{\"issuer\":\"https://id.example.com\",\"features\":{\"fapi\":{\"enabled\":true,\"profile\":\"bogus\"}},\"clients\":[],\"users\":[]}",
      None,
    )
    is Err(InvalidConfig("'profile' must be '1.0 Final' or '2.0'")),
  )
  // The legacy top-level flag selects the stricter profile for compatibility.
  let legacy_provider = Provider::new(
    "https://id.example.com",
    [
      {
        ..fapi_client("fapi-client", client_auth_tls),
        backchannel_logout_uri: None,
      },
    ],
    fapi=true,
    trust_proxy_client_cert=true,
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  assert_eq(legacy_provider.fapi_profile(), Some("2.0"))
  assert_true(legacy_provider.fapi())
}

///|
test "FAPI 2.0 from features enforces client auth, redirect omission and assertion audience" {
  let features = Features::new(
    base=Features::all_enabled(),
    fapi=Some(true),
    fapi_profile=Some("2.0"),
  ).unwrap()
  // Public clients are refused now that the feature switch is wired.
  assert_true(
    Provider::new(
      "https://id.example.com",
      [fapi_client("public-client", client_auth_none)],
      features~,
      formats=Formats::new(access_token=Some("jwt")).unwrap(),
    )
    is Err(InvalidClient("public-client")),
  )
  let client = {
    ..fapi_client("fapi-client", client_auth_tls),
    backchannel_logout_uri: None,
  }
  let provider = Provider::new(
    "https://id.example.com",
    [client],
    trust_proxy_client_cert=true,
    features~,
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  // FAPI 2.0 does not allow omitting the single registered redirect URI.
  assert_true(
    provider.validate_authorization({
      ..valid_request(),
      client_id: "fapi-client",
      redirect_uri: "",
    })
    is Err(
      {
        error: "invalid_request",
        error_description: "redirect_uri is required",
      },
    ),
  )
  // A private_key_jwt assertion must use the issuer identifier as audience.
  let signing = JoseKey::new(
    generate_signing_jwk("ES256", "fapi-client-key").unwrap(),
  ).unwrap()
  let jwt_client = {
    ..fapi_client("assert-client", client_auth_private_key_jwt),
    jose: ClientJose::new(keys=[signing.public_json()], auth_alg=Some("ES256")).unwrap(),
  }
  let assertion_provider = Provider::new(
    "https://id.example.com",
    [jwt_client],
    features~,
  ).unwrap()
  let claims : Map[String, Json] = {
    "iss": "assert-client",
    "sub": "assert-client",
    "aud": "https://id.example.com/token",
    "exp": 2000,
    "iat": 1000,
    "jti": "fapi-assert-1",
  }
  let wrong_audience = signing.sign(Json::object(claims), "ES256").unwrap()
  assert_true(
    assertion_provider.authenticate_client(
      "assert-client",
      assertion=Some(wrong_audience),
      assertion_type=Some(client_assertion_type_jwt),
      audience="https://id.example.com/token",
      now=1000L,
    )
    is Err({ error: "invalid_client", .. }),
  )
  claims["aud"] = Json::string("https://id.example.com")
  let issuer_audience = signing.sign(Json::object(claims), "ES256").unwrap()
  assert_true(
    assertion_provider.authenticate_client(
      "assert-client",
      assertion=Some(issuer_audience),
      assertion_type=Some(client_assertion_type_jwt),
      audience="https://id.example.com/token",
      now=1000L,
    )
    is Ok(_),
  )
}

///|
test "FAPI 1.0 Final enforces JARM or id_token, nonce and PAR PKCE boundaries" {
  let features = Features::new(
    base=Features::all_enabled(),
    fapi=Some(true),
    fapi_profile=Some("1.0 Final"),
  ).unwrap()
  let client = {
    ..fapi_client("legacy-fapi", client_auth_tls),
    backchannel_logout_uri: None,
  }
  let provider = Provider::new(
    "https://id.example.com",
    [client],
    trust_proxy_client_cert=true,
    features~,
  ).unwrap()
  assert_eq(provider.fapi_profile(), Some("1.0 Final"))
  let base_request = {
    ..valid_request(),
    client_id: "legacy-fapi",
    code_challenge: "",
    code_challenge_method: "",
    nonce: Some("fapi-nonce"),
  }
  // A plain query code response is not allowed in FAPI 1.0 Final.
  assert_true(
    provider.validate_authorization(base_request)
    is Err(
      {
        error: "invalid_request",
        error_description: "requested response_mode is not allowed for this client or request",
      },
    ),
  )
  // JARM satisfies the response mode rule and the nonce requirement.
  let signed_response = { ..base_request, response_mode: Some("query.jwt"), }
  assert_true(provider.validate_authorization(signed_response) is Ok(_))
  // Missing nonce is refused when openid is requested.
  let no_nonce = { ..signed_response, nonce: None, }
  assert_true(
    provider.validate_authorization(no_nonce)
    is Err(
      { error: "invalid_request", error_description: "nonce is required", },
    ),
  )
  // FAPI 1.0 Final requires PKCE for PAR pushes, not for the confidential
  // authorization endpoint request itself.
  assert_true(provider.validate_authorization(signed_response) is Ok(_))
  assert_true(
    provider.validate_authorization(signed_response, pushed=true)
    is Err(
      {
        error: "invalid_request",
        error_description: "code_challenge is required",
      },
    ),
  )
  let with_pkce = {
    ..signed_response,
    code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
    code_challenge_method: "S256",
  }
  assert_true(provider.validate_authorization(with_pkce, pushed=true) is Ok(_))
}

///|
test "FAPI request objects require exp aud nbf with a bounded lifetime" {
  let key = JoseKey::new(generate_signing_jwk("ES256", "fapi-ro-key").unwrap()).unwrap()
  let client = {
    ..demo_client(),
    client_id: "fapi-ro-client",
    auth_method: client_auth_private_key_jwt,
    jose: ClientJose::new(keys=[key.public_json()]).unwrap(),
    request_object_signing_alg: Some("ES256"),
    response_types: ["code"],
  }
  let issuer = "https://id.example.com"
  let payload : Map[String, Json] = {
    "iss": "fapi-ro-client",
    "aud": issuer,
    "response_type": "code",
    "redirect_uri": "http://127.0.0.1:8080/callback",
    "scope": "openid",
    "code_challenge": "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
    "code_challenge_method": "S256",
    "exp": 1100,
    "iat": 1000,
    "nbf": 900,
  }
  let valid = key.sign(Json::object(payload), "ES256").unwrap()
  assert_true(
    authorization_request_from_request_object(
      client,
      valid,
      issuer,
      1000L,
      fapi_profile=Some("2.0"),
    )
    is Ok(_),
  )
  payload.remove("nbf")
  let missing_nbf = key.sign(Json::object(payload), "ES256").unwrap()
  assert_true(
    authorization_request_from_request_object(
      client,
      missing_nbf,
      issuer,
      1000L,
      fapi_profile=Some("2.0"),
    )
    is Err({ error: "invalid_request", .. }),
  )
  payload["nbf"] = Json::number(-3000)
  let too_long = key.sign(Json::object(payload), "ES256").unwrap()
  assert_true(
    authorization_request_from_request_object(
      client,
      too_long,
      issuer,
      1000L,
      fapi_profile=Some("2.0"),
    )
    is Err({ error: "invalid_request", .. }),
  )
}
