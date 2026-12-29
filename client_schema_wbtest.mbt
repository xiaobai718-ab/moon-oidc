///|
/// Copy a JSON object with overridden members, for test fixtures.
fn schema_json_with(base : Json, overrides : Map[String, Json]) -> Json {
  match base {
    Object(fields) => {
      let copy = fields.copy()
      for key, value in overrides {
        copy[key] = value
      }
      Json::object(copy)
    }
    _ => base
  }
}

///|
/// Upstream client_schema.js defaults: omitted metadata falls back to
/// clientDefaults (client_secret_basic, ["code"], ["authorization_code"]), while
/// an explicit empty response_types list stays empty and does not mean "all".
test "client metadata defaults match upstream for configured and registered clients" {
  let json =
    #|{"issuer": "https://id.example.com",
    #| "clients": [
    #|   {"client_id": "secret-client",
    #|    "redirect_uris": ["http://127.0.0.1:8080/callback"],
    #|    "scopes": ["openid"],
    #|    "client_secret_hash": "pbkdf2-sha256$10000$MDEyMzQ1Njc4OWFiY2RlZg$AA"}
    #| ],
    #| "users": []}
  let provider = load_config(json, None).unwrap().provider()
  let client = provider.client("secret-client").unwrap()
  assert_eq(client.auth_method, client_auth_basic)
  assert_eq(client.response_types, ["code"])
  assert_eq(client.grant_types, ["authorization_code"])
  // Dynamic registration with the same omitted metadata gets the same defaults.
  let registration : Json = {
    "redirect_uris": ["http://127.0.0.1:8080/callback"],
    "scope": "openid",
    "token_endpoint_auth_method": "none",
  }
  let parsed = parse_client_registration(
    registration,
    "dyn-default",
    None,
    None,
  ).unwrap()
  assert_eq(parsed.client.response_types, ["code"])
  assert_eq(parsed.client.grant_types, ["authorization_code"])
  // An explicit empty response_types array is preserved, and such a client may
  // request no authorization response type at all.
  let empty_json : Json = {
    "redirect_uris": ["http://127.0.0.1:8080/callback"],
    "scope": "openid",
    "token_endpoint_auth_method": "none",
    "response_types": [],
  }
  let empty = parse_client_registration(empty_json, "dyn-empty", None, None).unwrap()
  assert_eq(empty.client.response_types, [])
  assert_eq(empty.client.grant_types, [])
  let empty_provider = Provider::new(
    "https://id.example.com",
    [empty.client],
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  assert_true(
    empty_provider.validate_authorization({
      ..valid_request(),
      client_id: "dyn-empty",
    })
    is Err({ error: "invalid_request", .. }),
  )
  // A client naming a response type the deployment did not configure is refused.
  assert_true(
    Provider::new(
      "https://id.example.com",
      [{ ..demo_client(), response_types: ["code token"], }],
      features=Features::all_enabled(),
      formats=Formats::new(access_token=Some("jwt")).unwrap(),
    )
    is Err(InvalidClient("demo-web")),
  )
  // Grant types follow the response types the way upstream client_schema.js
  // adjusts them: code adds authorization_code, id_token adds implicit.
  let hybrid : Json = {
    "redirect_uris": ["http://127.0.0.1:8080/callback"],
    "scope": "openid",
    "token_endpoint_auth_method": "none",
    "response_types": ["code", "id_token"],
  }
  let hybrid_client = parse_client_registration(
      hybrid,
      "dyn-hybrid",
      None,
      None,
    ).unwrap().client
  assert_eq(hybrid_client.grant_types, ["authorization_code", "implicit"])
  let backend_only : Json = {
    "grant_types": ["client_credentials"],
    "response_types": [],
    "scope": "api",
    "token_endpoint_auth_method": "client_secret_basic",
  }
  // response_types [] with only a backend grant keeps the grant and no
  // authorization response type.
  let backend = parse_client_registration(
    backend_only,
    "dyn-backend",
    Some("pbkdf2-sha256$10000$MDEyMzQ1Njc4OWFiY2RlZg$AA"),
    None,
  ).unwrap()
  assert_eq(backend.client.grant_types, ["client_credentials"])
  assert_eq(backend.client.response_types, [])
}

///|
/// A test engine over an explicit provider and clock.
fn schema_test_engine(
  provider : Provider,
  now : Ref[Int64],
) -> AuthorizationServer {
  let count = Ref(0)
  AuthorizationServer::new(
    provider,
    accounts=test_accounts(),
    clock=() => now.val,
    random=() => {
      count.val += 1
      "schema-id-" + count.val.to_string()
    },
    sign=claims => claims.stringify(),
  )
}

///|
/// Upstream client_schema.js recognizes the request-object, PAR, DPoP and mTLS
/// binding metadata only while their feature is enabled, and applies
/// clientDefaults to omitted values.
test "client constraint metadata is feature gated and defaulted" {
  let metadata : Json = {
    "redirect_uris": ["http://127.0.0.1:8080/callback"],
    "scope": "openid",
    "token_endpoint_auth_method": "none",
    "require_signed_request_object": true,
    "require_pushed_authorization_requests": true,
    "request_object_encryption_alg": "RSA-OAEP",
    "request_object_encryption_enc": "A256GCM",
    "dpop_bound_access_tokens": true,
    "tls_client_certificate_bound_access_tokens": true,
  }
  let disabled = Features::new(
    request_objects=Some(false),
    encryption=Some(false),
    pushed_authorization_requests=Some(false),
    dpop=Some(false),
  ).unwrap()
  let stripped = parse_client_registration(
      metadata,
      "dyn-stripped",
      None,
      None,
      features=disabled,
    ).unwrap().client
  assert_false(stripped.require_signed_request_object)
  assert_false(stripped.require_pushed_authorization_requests)
  assert_eq(stripped.request_object_encryption_alg, None)
  assert_eq(stripped.request_object_encryption_enc, None)
  assert_false(stripped.dpop_bound_access_tokens)
  assert_false(stripped.tls_client_certificate_bound_access_tokens)
  // With the features on, all the metadata is retained and echoed.
  let retained = parse_client_registration(
    metadata,
    "dyn-retained",
    None,
    None,
    features=Features::all_enabled(),
    mtls_enabled=true,
    certificate_bound_access_tokens=true,
  )
  // Both proof-of-possession mechanisms at once is refused.
  assert_true(
    retained
    is Err(
      "only one proof of possession mechanism can be made required at a time",
    ),
  )
  let only_dpop = schema_json_with(metadata, {
    "tls_client_certificate_bound_access_tokens": false,
  })
  let parsed = parse_client_registration(
    only_dpop,
    "dyn-retained",
    None,
    None,
    features=Features::all_enabled(),
  ).unwrap()
  assert_true(parsed.client.require_signed_request_object)
  assert_true(parsed.client.require_pushed_authorization_requests)
  assert_true(parsed.client.dpop_bound_access_tokens)
  assert_eq(parsed.client.request_object_encryption_alg, Some("RSA-OAEP"))
  assert_eq(parsed.client.request_object_encryption_enc, Some("A256GCM"))
  guard parsed.metadata is Object(fields) else {
    fail("expected metadata object")
  }
  assert_equal_json(
    fields.get("require_signed_request_object"),
    Some(Json::boolean(true)),
  )
  assert_equal_json(
    fields.get("require_pushed_authorization_requests"),
    Some(Json::boolean(true)),
  )
  assert_equal_json(
    fields.get("dpop_bound_access_tokens"),
    Some(Json::boolean(true)),
  )
  assert_equal_json(
    fields.get("request_object_encryption_alg"),
    Some(Json::string("RSA-OAEP")),
  )
  // The TLS bound flag is recognized only when the deployment enables mTLS
  // certificate binding, and the enc default follows client_schema WHEN rules.
  let only_tls = {
    let base = schema_json_with(metadata, { "dpop_bound_access_tokens": false })
    match base {
      Object(fields) => {
        let copy = fields.copy()
        copy.remove("request_object_encryption_enc")
        Json::object(copy)
      }
      _ => base
    }
  }
  let without_mtls = parse_client_registration(
      only_tls,
      "dyn-tls",
      None,
      None,
      features=Features::all_enabled(),
    ).unwrap().client
  assert_false(without_mtls.tls_client_certificate_bound_access_tokens)
  assert_eq(without_mtls.request_object_encryption_enc, Some("A128CBC-HS256"))
  let with_mtls = parse_client_registration(
      only_tls,
      "dyn-tls",
      None,
      None,
      features=Features::all_enabled(),
      mtls_enabled=true,
      certificate_bound_access_tokens=true,
    ).unwrap().client
  assert_true(with_mtls.tls_client_certificate_bound_access_tokens)
  // Registering the client persists all the new metadata.
  let provider = Provider::new(
    "https://id.example.com",
    [],
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  let registered = parse_client_registration(
    only_dpop,
    "dyn-persisted",
    None,
    None,
    features=Features::all_enabled(),
  ).unwrap()
  provider
  .register_dynamic_client(registered, registration_token_hash("token"))
  .unwrap()
  let stored = provider.client("dyn-persisted").unwrap()
  assert_true(stored.require_signed_request_object)
  assert_true(stored.require_pushed_authorization_requests)
  assert_true(stored.dpop_bound_access_tokens)
  assert_eq(stored.request_object_encryption_alg, Some("RSA-OAEP"))
  assert_eq(stored.request_object_encryption_enc, Some("A256GCM"))
}

///|
/// Compare optional JSON values without a Show-bound assert_eq generic issue.
fn assert_equal_json(actual : Json?, expected : Json?) -> Unit raise {
  match (actual, expected) {
    (None, None) => ()
    (Some(a), Some(b)) =>
      if a.stringify() != b.stringify() {
        fail("expected \{b.stringify()}, got \{a.stringify()}")
      }
    _ => fail("optional JSON values differ")
  }
}

///|
test "client constraint metadata validation reports upstream errors" {
  let base : Json = {
    "redirect_uris": ["http://127.0.0.1:8080/callback"],
    "scope": "openid",
    "token_endpoint_auth_method": "none",
  }
  let enc_without_alg = schema_json_with(base, {
    "request_object_encryption_enc": "A128GCM",
  })
  assert_true(
    parse_client_registration(
      enc_without_alg,
      "dyn-bad",
      None,
      None,
      features=Features::all_enabled(),
    )
    is Err(
      "request_object_encryption_alg is mandatory property when request_object_encryption_enc is provided",
    ),
  )
  let bad_alg = schema_json_with(base, {
    "request_object_encryption_alg": "not-an-alg",
  })
  assert_true(
    parse_client_registration(
      bad_alg,
      "dyn-bad",
      None,
      None,
      features=Features::all_enabled(),
    )
    is Err("unsupported request_object_encryption_alg"),
  )
  let bad_enc = schema_json_with(base, {
    "request_object_encryption_alg": "RSA-OAEP",
    "request_object_encryption_enc": "not-an-enc",
  })
  assert_true(
    parse_client_registration(
      bad_enc,
      "dyn-bad",
      None,
      None,
      features=Features::all_enabled(),
    )
    is Err("unsupported request_object_encryption_enc"),
  )
  let pop_with_token = schema_json_with(base, {
    "response_types": Json::array([Json::string("code token")]),
    "dpop_bound_access_tokens": true,
  })
  assert_true(
    parse_client_registration(
      pop_with_token,
      "dyn-bad",
      None,
      None,
      features=Features::all_enabled(),
    )
    is Err(
      "response_types must not include \"token\" when a proof of possession mechanism is used",
    ),
  )
  // The same rules apply to programmatically constructed clients.
  let both = {
    ..demo_client(),
    dpop_bound_access_tokens: true,
    tls_client_certificate_bound_access_tokens: true,
  }
  assert_true(
    Provider::new(
      "https://id.example.com",
      [both],
      trust_proxy_client_cert=true,
      certificate_bound_access_tokens=true,
      features=Features::all_enabled(),
      formats=Formats::new(access_token=Some("jwt")).unwrap(),
    )
    is Err(InvalidClient("demo-web")),
  )
  let tls_without_deployment = {
    ..demo_client(),
    tls_client_certificate_bound_access_tokens: true,
  }
  assert_true(
    Provider::new(
      "https://id.example.com",
      [tls_without_deployment],
      features=Features::all_enabled(),
      formats=Formats::new(access_token=Some("jwt")).unwrap(),
    )
    is Err(InvalidClient("demo-web")),
  )
}

///|
test "configuration parses client constraint defaults and per-client overrides" {
  let json =
    #|{"issuer": "https://id.example.com",
    #| "features": {"requestObjects": true, "encryption": true},
    #| "clientDefaults": {
    #|   "require_signed_request_object": true,
    #|   "require_pushed_authorization_requests": true,
    #|   "dpop_bound_access_tokens": true,
    #|   "request_object_encryption_alg": "RSA-OAEP"
    #| },
    #| "clients": [
    #|   {"client_id": "defaulted",
    #|    "token_endpoint_auth_method": "none",
    #|    "redirect_uris": ["http://127.0.0.1:8080/callback"],
    #|    "scopes": ["openid"]},
    #|   {"client_id": "override",
    #|    "token_endpoint_auth_method": "none",
    #|    "redirect_uris": ["http://127.0.0.1:8080/callback"],
    #|    "scopes": ["openid"],
    #|    "require_signed_request_object": false,
    #|    "require_pushed_authorization_requests": false,
    #|    "dpop_bound_access_tokens": false}
    #| ],
    #| "users": []}
  let provider = load_config(json, None).unwrap().provider()
  let defaulted = provider.client("defaulted").unwrap()
  assert_true(defaulted.require_signed_request_object)
  assert_true(defaulted.require_pushed_authorization_requests)
  assert_true(defaulted.dpop_bound_access_tokens)
  assert_eq(defaulted.request_object_encryption_alg, Some("RSA-OAEP"))
  assert_eq(defaulted.request_object_encryption_enc, Some("A128CBC-HS256"))
  let overridden = provider.client("override").unwrap()
  assert_false(overridden.require_signed_request_object)
  assert_false(overridden.require_pushed_authorization_requests)
  assert_false(overridden.dpop_bound_access_tokens)
  assert_eq(overridden.request_object_encryption_alg, Some("RSA-OAEP"))
}

///|
test "feature policies force client requirements and publish them in discovery" {
  let json =
    #|{"issuer": "https://id.example.com",
    #| "features": {
    #|   "requestObjects": {"enabled": true, "requireSignedRequestObject": true},
    #|   "pushedAuthorizationRequests": {"enabled": true, "requirePushedAuthorizationRequests": true}
    #| },
    #| "clients": [
    #|   {"client_id": "pub",
    #|    "token_endpoint_auth_method": "none",
    #|    "redirect_uris": ["http://127.0.0.1:8080/callback"],
    #|    "scopes": ["openid", "profile"],
    #|    "require_signed_request_object": false,
    #|    "require_pushed_authorization_requests": false}
    #| ],
    #| "users": []}
  let provider = load_config(json, None).unwrap().provider()
  let client = provider.client("pub").unwrap()
  assert_true(client.require_signed_request_object)
  assert_true(client.require_pushed_authorization_requests)
  guard provider.metadata() is Object(fields) else { fail("metadata") }
  assert_equal_json(
    fields.get("require_signed_request_object"),
    Some(Json::boolean(true)),
  )
  assert_equal_json(
    fields.get("require_pushed_authorization_requests"),
    Some(Json::boolean(true)),
  )
  let request = { ..valid_request(), client_id: "pub", }
  assert_true(
    provider.validate_authorization(request)
    is Err(
      {
        error: "invalid_request",
        error_description: "Pushed Authorization Request must be used",
      },
    ),
  )
  assert_true(
    provider.validate_authorization(request, pushed=true)
    is Err(
      {
        error: "invalid_request",
        error_description: "Request Object must be used by this client",
      },
    ),
  )
  assert_true(
    provider.validate_authorization(request, pushed=true, request_object=true)
    is Ok(_),
  )
}

///|
test "authorization and PAR endpoints enforce client request constraints" {
  let constrained = {
    ..demo_client(),
    response_types: ["code"],
    require_signed_request_object: true,
    require_pushed_authorization_requests: true,
  }
  let provider = Provider::new(
    "https://id.example.com",
    [constrained],
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  let engine = schema_test_engine(provider, Ref(1000L))
  // A plain authorization request is reported back to the trusted client.
  match engine.authorize(valid_request(), "browser", None) {
    Err(Reported(_, error)) => {
      assert_eq(error.error, "invalid_request")
      assert_eq(
        error.error_description,
        "Pushed Authorization Request must be used",
      )
    }
    _ => fail("expected a reported authorization error")
  }
  // A PAR push must itself carry the signed request object this client requires.
  assert_true(
    engine.push_authorization(valid_request(), "demo-web")
    is Err(
      {
        error: "invalid_request",
        error_description: "Request Object must be used by this client",
      },
    ),
  )
  let pushed = engine
    .push_authorization(valid_request(), "demo-web", request_object=true)
    .unwrap()
  assert_true(pushed is { "request_uri": String(_), .. })
  // A PAR request and signed request object together satisfy the constraints.
  let outcome = engine.authorize(
    valid_request(),
    "browser",
    None,
    pushed=true,
    request_object=true,
  )
  assert_true(outcome is Ok(NeedsLogin(_)))
}

///|
test "client dpop_bound_access_tokens requires a DPoP binding at the token endpoint" {
  let client = {
    ..demo_client(),
    response_types: ["code"],
    dpop_bound_access_tokens: true,
  }
  let provider = Provider::new(
    "https://id.example.com",
    [client],
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  let engine = schema_test_engine(provider, Ref(1000L))
  let refused = engine.exchange(
    issue_code(engine),
    "demo-web",
    valid_request().redirect_uri,
    verifier,
  )
  assert_true(
    refused
    is Err(
      {
        error: "invalid_grant",
        error_description: "DPoP proof JWT not provided",
      },
    ),
  )
  let tokens = engine
    .exchange(
      issue_code(engine),
      "demo-web",
      valid_request().redirect_uri,
      verifier,
      dpop_jkt=Some("dpop-thumb"),
    )
    .unwrap()
  guard tokens
    is { "access_token": String(access), "token_type": String(kind_t), .. } else {
    fail("expected an access token")
  }
  assert_eq(kind_t, "DPoP")
  guard engine.introspect(access, "demo-web") is { "cnf": Object(cnf), .. } else {
    fail("expected cnf")
  }
  assert_equal_json(cnf.get("jkt"), Some(Json::string("dpop-thumb")))

  // The same requirement applies to client_credentials.
  let backend = {
    ..demo_client(),
    grant_types: ["client_credentials"],
    response_types: [],
    auth_method: client_auth_basic,
    secret_hash: Some(
      hash_password("client-secret", b"0123456789abcdef", iterations=10_000),
    ),
    dpop_bound_access_tokens: true,
  }
  let backend_provider = Provider::new(
    "https://id.example.com",
    [backend],
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  let backend_engine = schema_test_engine(backend_provider, Ref(1000L))
  assert_true(
    backend_engine.client_credentials(
      "demo-web",
      Some("openid"),
      client_secret=Some("client-secret"),
    )
    is Err(
      {
        error: "invalid_grant",
        error_description: "DPoP proof JWT not provided",
      },
    ),
  )
  assert_true(
    backend_engine.client_credentials(
      "demo-web",
      Some("openid"),
      client_secret=Some("client-secret"),
      dpop_jkt=Some("jkt"),
    )
    is Ok(_),
  )
}

///|
test "client tls_client_certificate_bound_access_tokens requires a bound certificate" {
  let client = {
    ..demo_client(),
    response_types: ["code"],
    tls_client_certificate_bound_access_tokens: true,
  }
  let provider = Provider::new(
    "https://id.example.com",
    [client],
    trust_proxy_client_cert=true,
    certificate_bound_access_tokens=true,
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  let engine = schema_test_engine(provider, Ref(1000L))
  assert_true(
    engine.exchange(
      issue_code(engine),
      "demo-web",
      valid_request().redirect_uri,
      verifier,
    )
    is Err(
      {
        error: "invalid_grant",
        error_description: "mutual TLS client certificate not provided",
      },
    ),
  )
  let tokens = engine
    .exchange(
      issue_code(engine),
      "demo-web",
      valid_request().redirect_uri,
      verifier,
      mtls_cert=Some("cert-thumb"),
    )
    .unwrap()
  guard tokens is { "access_token": String(access), .. } else {
    fail("expected an access token")
  }
  guard engine.introspect(access, "demo-web") is { "cnf": Object(cnf), .. } else {
    fail("expected cnf")
  }
  assert_equal_json(cnf.get("x5t#S256"), Some(Json::string("cert-thumb")))
}
