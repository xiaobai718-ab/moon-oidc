///|
/// Migrated upstream tests for the response_type dimension.
///
/// Each test ports an assertion from the fixed upstream baseline
/// (`oidc-provider@9.16.1`, commit `6b5d64a4028a641e0f372bea4338394dc506cddc`) and
/// runs against the MoonOIDC engine in-process.

///|
/// Upstream `test/oauth/oauth.test.js` ("response_type=code gets a code from the
/// authorization endpoint", lines 80-96) and
/// `test/core/basic/code.authorization.test.js` ("responds with a code in search").
test "migrated upstream: response_type=code responds with code and state in the query" {
  let now = Ref(1000L)
  let engine = test_engine(now)
  let request = {
    ..valid_request(),
    response_type: "code",
    response_mode: None,
  }
  let id = engine.begin(request, "browser").unwrap()
  let response = engine
    .login(id, "browser", Some("demo-user"), consent=true)
    .unwrap()
  assert_eq(response.mode, "query")
  assert_true(response.parameter("code") is Some(_))
  assert_eq(response.parameter("state"), Some("caller-state"))
  assert_true(response.parameter("id_token") is None)
  assert_true(response.parameter("access_token") is None)
}

///|
/// Upstream `test/core/basic/none.authorization.test.js` ("responds with a state in
/// search" / "in fragment") and `test/oauth/oauth.test.js` ("response_type=none gets
/// nothing from the authorization endpoint", lines 247-263).
test "migrated upstream: response_type=none returns only state" {
  let now = Ref(1000L)
  let engine = test_engine(now)
  let request = {
    ..valid_request(),
    response_type: "none",
    response_mode: None,
    code_challenge: "",
    code_challenge_method: "",
  }
  let id = engine.begin(request, "browser").unwrap()
  let response = engine
    .login(id, "browser", Some("demo-user"), consent=true)
    .unwrap()
  assert_eq(response.mode, "query")
  assert_eq(response.parameter("state"), Some("caller-state"))
  assert_true(response.parameter("code") is None)
  assert_true(response.parameter("id_token") is None)
  assert_true(response.parameter("access_token") is None)
  // The same response delivered in the fragment when asked for.
  let fragment_request = {
    ..valid_request(),
    response_type: "none",
    response_mode: Some("fragment"),
    code_challenge: "",
    code_challenge_method: "",
  }
  let fid = engine.begin(fragment_request, "browser").unwrap()
  let fragment = engine
    .login(fid, "browser", Some("demo-user"), consent=true)
    .unwrap()
  assert_eq(fragment.mode, "fragment")
  assert_eq(fragment.parameter("state"), Some("caller-state"))
}

///|
/// Upstream `test/core/hybrid/code+id_token.authorization.test.js` ("responds with a
/// id_token and code in fragment"; "handles mixed up response_type order").
test "migrated upstream: response_type=code id_token responds with code and id_token in the fragment" {
  let now = Ref(1000L)
  let engine = test_engine(now)
  for response_type in ["code id_token", "id_token code"] {
    let request = { ..valid_request(), response_type, response_mode: None, }
    let id = engine.begin(request, "browser").unwrap()
    let response = engine
      .login(id, "browser", Some("demo-user"), consent=true)
      .unwrap()
    assert_eq(response.mode, "fragment")
    assert_true(response.parameter("code") is Some(_))
    assert_true(response.parameter("id_token") is Some(_))
    assert_eq(response.parameter("state"), Some("caller-state"))
  }
}

///|
/// Upstream `test/core/implicit/id_token.authorization.test.js` ("responds with a
/// id_token in fragment"; "missing mandatory parameter nonce"; "ignores offline_access
/// scope for non code-including response_types").
test "migrated upstream: response_type=id_token responds with an ID Token in the fragment" {
  let now = Ref(1000L)
  let engine = test_engine(now)
  let request = {
    ..valid_request(),
    response_type: "id_token",
    response_mode: None,
    code_challenge: "",
    code_challenge_method: "",
  }
  let id = engine.begin(request, "browser").unwrap()
  let response = engine
    .login(id, "browser", Some("demo-user"), consent=true)
    .unwrap()
  assert_eq(response.mode, "fragment")
  assert_true(response.parameter("id_token") is Some(_))
  assert_eq(response.parameter("state"), Some("caller-state"))
  assert_true(response.parameter("code") is None)
  assert_true(response.parameter("access_token") is None)
  // OIDC Core 3.2.2.1: a nonce is required for an implicit ID Token.
  assert_true(
    provider().validate_authorization({
      ..valid_request(),
      response_type: "id_token",
      nonce: None,
      code_challenge: "",
      code_challenge_method: "",
    })
    is Err({ error: "invalid_request", .. }),
  )
  // offline_access is ignored for response types without a code, so the request
  // still completes with an ID Token.
  let offline_request = {
    ..valid_request(),
    response_type: "id_token",
    scope: "openid offline_access",
    response_mode: None,
    code_challenge: "",
    code_challenge_method: "",
  }
  match engine.begin(offline_request, "browser") {
    Ok(oid) => {
      let offline_response = engine
        .login(oid, "browser", Some("demo-user"), consent=true)
        .unwrap()
      assert_true(offline_response.parameter("id_token") is Some(_))
    }
    Err(_) =>
      fail("offline_access is not allowed to break an id_token response")
  }
}

///|
fn mirror_jarm_engine(now : Ref[Int64]) -> AuthorizationServer {
  let count = Ref(0)
  let engine = AuthorizationServer::new(
    provider(),
    accounts=test_accounts(),
    clock=() => now.val,
    random=() => {
      count.val += 1
      "mirror-id-" + count.val.to_string()
    },
    sign=claims => claims.stringify(),
  )
  engine.set_response_signer(claims => "sealed:" + claims.stringify())
  engine
}

///|
/// Upstream `test/jwt_response_modes/jwt_response_modes.test.js`
/// ("extends the well known config"; "response_mode=jwt defaults to query for code
/// response type"; "defaults to fragment for implicit and hybrid response types";
/// "defaults to query for none response type").
test "migrated upstream: response_mode=jwt defaults by response type and discovery lists the modes" {
  let metadata = provider().metadata()
  guard metadata is Object(fields) else { fail("expected metadata") }
  guard fields.get("response_modes_supported") is Some(Array(modes)) else {
    fail("expected response_modes_supported")
  }
  for
    wanted in [
      "jwt", "query.jwt", "fragment.jwt", "form_post.jwt", "web_message", "web_message.jwt",
    ] {
    let mut found = false
    for mode in modes {
      if mode is String(value) && value == wanted {
        found = true
      }
    }
    assert_true(found)
  }
  let now = Ref(1000L)
  let engine = mirror_jarm_engine(now)
  // code → query.jwt
  let code_id = engine
    .begin({ ..valid_request(), response_mode: Some("jwt"), }, "browser")
    .unwrap()
  let code_resp = engine
    .login(code_id, "browser", Some("demo-user"), consent=true)
    .unwrap()
  assert_eq(code_resp.mode, response_mode_query)
  guard code_resp.parameters is [("response", sealed_code)] else {
    fail("expected a single sealed response in the query")
  }
  assert_true(sealed_code.has_prefix("sealed:"))
  // id_token → fragment.jwt
  let id_id = engine
    .begin(
      {
        ..valid_request(),
        response_type: "id_token",
        response_mode: Some("jwt"),
        code_challenge: "",
        code_challenge_method: "",
      },
      "browser",
    )
    .unwrap()
  let id_resp = engine
    .login(id_id, "browser", Some("demo-user"), consent=true)
    .unwrap()
  assert_eq(id_resp.mode, response_mode_fragment)
  guard id_resp.parameters is [("response", sealed_id)] else {
    fail("expected a single sealed response in the fragment")
  }
  assert_true(sealed_id.has_prefix("sealed:"))
  // none → query.jwt
  let none_id = engine
    .begin(
      {
        ..valid_request(),
        response_type: "none",
        response_mode: Some("jwt"),
        code_challenge: "",
        code_challenge_method: "",
      },
      "browser",
    )
    .unwrap()
  let none_resp = engine
    .login(none_id, "browser", Some("demo-user"), consent=true)
    .unwrap()
  assert_eq(none_resp.mode, response_mode_query)
  guard none_resp.parameters is [("response", sealed_none)] else {
    fail("expected a single sealed response for none")
  }
  assert_true(sealed_none.has_prefix("sealed:"))
}

///|
/// Upstream `test/jwt_response_modes/jwt_response_modes.test.js`
/// ("is forbidden for implicit and hybrid response types unless encrypted";
/// "is allowed for code response type"; "is allowed for none response type").
test "migrated upstream: query.jwt is forbidden for implicit/hybrid and allowed for code/none" {
  let engine = mirror_jarm_engine(Ref(1000L))
  let hybrid_outcome = engine.authorize(
    {
      ..valid_request(),
      response_type: "code id_token",
      response_mode: Some("query.jwt"),
    },
    "browser",
    None,
  )
  guard hybrid_outcome is Err(Reported(response, error)) else {
    fail("expected a reported invalid_request")
  }
  assert_eq(error.error, "invalid_request")
  // The illegal mode is replaced by the signed default for that response type.
  assert_eq(response.mode, response_mode_fragment)
  assert_true(response.parameter("response") is Some(_))
  // code with query.jwt is allowed.
  assert_true(
    engine.authorize(
      { ..valid_request(), response_mode: Some("query.jwt"), },
      "browser",
      None,
    )
    is Ok(_),
  )
  // none with query.jwt is allowed.
  assert_true(
    engine.authorize(
      {
        ..valid_request(),
        response_type: "none",
        response_mode: Some("query.jwt"),
        code_challenge: "",
        code_challenge_method: "",
      },
      "browser",
      None,
    )
    is Ok(_),
  )
}

///|
/// Upstream `test/ciba/ciba.test.js` ("extends discovery", "minimal w/ login_hint",
/// approval and token polling).
test "migrated upstream: ciba discovers the backchannel endpoint and polls to tokens" {
  let metadata = provider().metadata()
  guard metadata is Object(fields) else { fail("expected metadata") }
  assert_eq(
    fields.get("backchannel_authentication_endpoint"),
    Some(Json::string("https://id.example.com/backchannel")),
  )
  guard fields.get("grant_types_supported") is Some(Array(grants)) else {
    fail("expected grant_types_supported")
  }
  let mut has_ciba = false
  for g in grants {
    if g is String(v) && v == grant_type_ciba {
      has_ciba = true
    }
  }
  assert_true(has_ciba)
  let now = Ref(1000L)
  let engine = ciba_engine(now)
  let document = engine
    .backchannel_authenticate(
      "demo-web",
      Some("openid profile"),
      login_hint=Some("demo-user"),
      binding_message=Some("channel-42"),
    )
    .unwrap()
  guard document is { "auth_req_id": String(id), .. } else {
    fail("expected an auth_req_id")
  }
  assert_true(
    engine.ciba_token(id, "demo-web")
    is Err({ error: "authorization_pending", .. }),
  )
  ignore(engine.ciba_approve(id, "demo-user", 1000L, consent=true).unwrap())
  now.val += 11L
  let tokens = engine.ciba_token(id, "demo-web").unwrap()
  guard tokens is { "access_token": String(_), "id_token": String(_), .. } else {
    fail("expected access and ID tokens")
  }
}

///|
/// Upstream `test/openid4vci/pre_authorized_code.test.js`
/// ("is advertised in the discovery document", "does not issue an ID token when the
/// source includes openid scope", "code is not already used").
test "migrated upstream: pre-authorized_code grant is advertised and exchanges without an ID token" {
  let metadata = provider().metadata()
  guard metadata is Object(fields) else { fail("expected metadata") }
  guard fields.get("grant_types_supported") is Some(Array(grants)) else {
    fail("expected grant_types_supported")
  }
  let mut advertised = false
  for g in grants {
    if g is String(v) && v == grant_type_pre_authorized_code {
      advertised = true
    }
  }
  assert_true(advertised)
  let engine = vci_engine(Ref(1000L))
  let offer = engine.credential_offer("identity", "demo-user").unwrap()
  let code = match offer {
    Object(fields) =>
      match fields.get("grants") {
        Some(Object(grants)) =>
          match grants.get(grant_type_pre_authorized_code) {
            Some(Object(grant)) =>
              match grant.get("pre-authorized_code") {
                Some(String(value)) => value
                _ => fail("the offer carries no pre-authorized_code")
              }
            _ => fail("the offer carries no pre-authorized code grant")
          }
        _ => fail("the offer carries no grants object")
      }
    _ => fail("the offer is not an object")
  }
  let tokens = engine.pre_authorized_code_token(code, "demo-web").unwrap()
  guard tokens is { "access_token": String(_), "c_nonce": String(_), .. } else {
    fail("expected an access token and c_nonce")
  }
  match tokens {
    Object(tokens_fields) => assert_false(tokens_fields.contains("id_token"))
    _ => fail("expected an object response")
  }
  // The pre-authorized code is single use.
  assert_true(engine.pre_authorized_code_token(code, "demo-web") is Err(_))
}

///|
/// Upstream `test/openid4vci/openid4vci.test.js` ("credential endpoint: issues
/// credentials through configured helper"; "rejects unknown access tokens").
test "migrated upstream: credential endpoint issues a credential and rejects unknown tokens" {
  let engine = vci_engine(Ref(1000L))
  let record = generate_key("mirror-vci-key", 1000L)
  let (_, access, nonce) = vci_start(engine)
  let proof = vci_proof(record, nonce, "https://id.example.com")
  let body : Json = {
    "credential_configuration_id": "identity",
    "proof": { "proof_type": "jwt", "jwt": proof },
  }
  let response = engine.issue_credential(access, body).unwrap()
  guard response is { "format": String(_), "credential": String(_), .. } else {
    fail("expected a credential document")
  }
  assert_true(
    engine.issue_credential("not-a-token", body)
    is Err({ error: "invalid_token", .. }),
  )
}

///|
/// Upstream `lib/actions/challenge.js` and
/// `test/openid4vci/openid4vci.test.js` ("issues c_nonce from challenge endpoint"):
/// when attestation client auth is enabled the endpoint is published and issues an
/// attestation challenge.
test "migrated upstream: challenge endpoint publishes an attestation challenge when attestClientAuth is enabled" {
  let features = Features::new(
    base=Features::all_enabled(),
    attest_client_auth=Some(true),
  ).unwrap()
  let challenge_provider = Provider::new(
    "https://id.example.com",
    [demo_client()],
    features~,
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  guard challenge_provider.metadata() is Object(fields) else {
    fail("expected metadata")
  }
  assert_eq(
    fields.get("challenge_endpoint"),
    Some(Json::string("https://id.example.com/challenge")),
  )
  let now = 1000L
  let challenge = challenge_provider.attest_challenge_next(now).unwrap()
  assert_true(challenge_provider.check_attest_challenge(challenge, now))
}

///| Migrated upstream tests for the feature dimension.

///|
/// Upstream `test/ciba/ciba.test.js` ("features.ciba extends discovery") and
/// `lib/helpers/features.js`.
test "migrated upstream: feature ciba switch gates the backchannel endpoint" {
  let on = provider().metadata()
  guard on is Object(on_fields) else { fail("expected metadata") }
  assert_true(on_fields.contains("backchannel_authentication_endpoint"))
  let disabled = Features::new(base=Features::all_enabled(), ciba=Some(false)).unwrap()
  let p = Provider::new(
    "https://id.example.com",
    [demo_client()],
    features=disabled,
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  guard p.metadata() is Object(off_fields) else { fail("expected metadata") }
  assert_false(off_fields.contains("backchannel_authentication_endpoint"))
}

///|
/// Upstream `test/claims/claims.test.js` and OIDC Core 5.5.
test "migrated upstream: feature claimsParameter releases the requested ID Token claim" {
  let metadata = provider().metadata()
  guard metadata is Object(fields) else { fail("expected metadata") }
  assert_true(fields["claims_parameter_supported"] is True)
  let engine = claims_engine()
  let id_token = id_token_for_claims(
    engine, "{\"id_token\":{\"name\":{\"essential\":true}}}",
  ).unwrap()
  assert_true(id_token is { "name": String("Alice (test)"), .. })
}

///|
/// Upstream `test/client_credentials/client_credentials.test.js`.
test "migrated upstream: feature clientCredentials issues tokens to confidential clients only" {
  let engine = mixed_engine(Ref(1000L))
  let tokens = engine
    .client_credentials(
      "confidential-app",
      Some("openid profile"),
      client_secret=Some("client-secret"),
    )
    .unwrap()
  guard tokens is { "access_token": String(_), .. } else {
    fail("expected an access token")
  }
  assert_true(
    engine.client_credentials("demo-web", None)
    is Err({ error: "unauthorized_client", .. }),
  )
}

///|
/// Upstream `test/device_code/*.test.js` and `lib/helpers/features.js`.
test "migrated upstream: feature deviceFlow switch gates the device endpoint" {
  let on = provider().metadata()
  guard on is Object(on_fields) else { fail("expected metadata") }
  assert_true(on_fields.contains("device_authorization_endpoint"))
  let disabled = Features::new(
    base=Features::all_enabled(),
    device_flow=Some(false),
  ).unwrap()
  let p = Provider::new(
    "https://id.example.com",
    [demo_client()],
    features=disabled,
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  guard p.metadata() is Object(off_fields) else { fail("expected metadata") }
  assert_false(off_fields.contains("device_authorization_endpoint"))
}

///|
/// Upstream `lib/actions/interaction.js` (devInteractions login and consent).
test "migrated upstream: feature devInteractions drives the login and consent interaction" {
  let engine = test_engine(Ref(1000L))
  let id = engine.begin(valid_request(), "browser").unwrap()
  let response = engine
    .login(id, "browser", Some("demo-user"), consent=true)
    .unwrap()
  assert_true(response.parameter("code") is Some(_))
}

///|
/// Upstream `test/dpop/dpop.test.js` and
/// `lib/actions/authorization/sender_constraints.js`.
test "migrated upstream: feature dPoP binds an access token to the proof key" {
  let now = Ref(1000L)
  let captured = Ref(Json::null())
  let engine = s7_engine(now, captured)
  let request = provider().validate_authorization(valid_request()).unwrap()
  let token = engine
    .issue_access_token(request, "demo-user", 1000L, None, Some("jkt-bound"))
    .unwrap()
  assert_true(engine.userinfo(token) is Err({ error: "invalid_token", .. }))
  assert_true(
    engine.userinfo(token, dpop_jkt=Some("other-jkt"))
    is Err({ error: "invalid_token", .. }),
  )
  assert_true(engine.userinfo(token, dpop_jkt=Some("jkt-bound")) is Ok(_))
}

///|
/// Upstream `test/fapi/fapi-final.test.js` (code-only response type) and
/// `lib/helpers/features/fapi.js`.
test "migrated upstream: feature fapi restricts the response type" {
  let engine = fapi_engine(Ref(1000L))
  assert_true(
    engine.begin(
      {
        ..fapi_request(),
        response_type: "code id_token",
        response_mode: Some("fragment"),
      },
      "browser",
    )
    is Err({ error: "invalid_request", .. }),
  )
  assert_true(engine.begin(fapi_request(), "browser") is Ok(_))
}

///|
/// Upstream `test/introspection/introspection.test.js` and
/// `lib/helpers/features.js`.
test "migrated upstream: feature introspection switch gates the introspection endpoint" {
  let on = provider().metadata()
  guard on is Object(on_fields) else { fail("expected metadata") }
  assert_true(on_fields.contains("introspection_endpoint"))
  let disabled = Features::new(
    base=Features::all_enabled(),
    introspection=Some(false),
  ).unwrap()
  let p = Provider::new(
    "https://id.example.com",
    [demo_client()],
    features=disabled,
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  guard p.metadata() is Object(off_fields) else { fail("expected metadata") }
  assert_false(off_fields.contains("introspection_endpoint"))
}

///|
/// Upstream `test/jwt_response_modes/jwt_response_modes.test.js`
/// ("features.jwtResponseModes extends the well known config").
test "migrated upstream: feature jwtResponseModes advertises the JARM response modes" {
  let metadata = provider().metadata()
  guard metadata is Object(fields) else { fail("expected metadata") }
  guard fields.get("response_modes_supported") is Some(Array(modes)) else {
    fail("expected response_modes_supported")
  }
  let mut has_query_jwt = false
  for m in modes {
    if m is String(value) && value == "query.jwt" {
      has_query_jwt = true
    }
  }
  assert_true(has_query_jwt)
}

///|
/// Upstream `test/jwt_introspection/jwt_introspection.test.js`.
test "migrated upstream: feature jwtIntrospection signs the introspection answer" {
  let engine = introspection_engine(Some("RS256"))
  let code = issue_refreshable_code(engine)
  let tokens = engine
    .exchange(code, "demo-web", valid_request().redirect_uri, verifier)
    .unwrap()
  let access = match tokens {
    { "access_token": String(value), .. } => value
    _ => fail("expected an access token")
  }
  assert_true(engine.introspect_for(access, "demo-web") is Signed(_))
  assert_true(engine.introspect_for(access, "plain-client") is Plain(_))
}

///|
/// Upstream `test/userinfo/userinfo.test.js` ("test/jwt introspection" sibling:
/// signed UserInfo when `userinfo_signed_response_alg` is registered).
test "migrated upstream: feature jwtUserinfo signs the UserInfo response" {
  let client = { ..demo_client(), userinfo_signed_response_alg: Some("RS256"), }
  let p = Provider::new(
    "https://id.example.com",
    [client],
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  let engine = s46_engine(p)
  let access = s46_access_token(engine)
  assert_true(engine.userinfo_response(access).unwrap() is Jwt(_))
}

///|
/// Upstream `test/certificate_bound_access_tokens/*.test.js` (RFC 8705).
test "migrated upstream: feature mTLS binds the access token to the certificate" {
  let engine = mtls_engine(Ref(1000L), true)
  let code = issue_refreshable_code(engine)
  let tokens = engine
    .exchange(
      code,
      "demo-web",
      valid_request().redirect_uri,
      verifier,
      mtls_cert=Some("thumb-a"),
    )
    .unwrap()
  let access = match tokens {
    { "access_token": String(value), .. } => value
    _ => fail("expected an access token")
  }
  assert_true(
    engine.userinfo(access, mtls_cert=Some("thumb-b"))
    is Err({ error: "invalid_token", .. }),
  )
  assert_true(engine.userinfo(access, mtls_cert=Some("thumb-a")) is Ok(_))
}

///|
/// Upstream `test/pushed_authorization_requests/*.test.js` (RFC 9126).
test "migrated upstream: feature pushedAuthorizationRequests is one-time and switchable" {
  let engine = test_engine(Ref(1000L))
  let pushed = engine.push_authorization(valid_request(), "demo-web").unwrap()
  guard pushed is { "request_uri": String(request_uri), .. } else {
    fail("expected a request_uri")
  }
  assert_true(
    engine.consume_pushed_authorization(request_uri, Some("demo-web")) is Ok(_),
  )
  assert_true(
    engine.consume_pushed_authorization(request_uri, Some("demo-web"))
    is Err({ error: "invalid_request", .. }),
  )
  let disabled = Features::new(
    base=Features::all_enabled(),
    pushed_authorization_requests=Some(false),
  ).unwrap()
  let p = Provider::new(
    "https://id.example.com",
    [demo_client()],
    features=disabled,
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  guard p.metadata() is Object(off_fields) else { fail("expected metadata") }
  assert_false(off_fields.contains("pushed_authorization_request_endpoint"))
}

///|
/// Upstream `test/dynamic_registration/*.test.js` (RFC 7591).
test "migrated upstream: feature registration parses and validates client metadata" {
  let json : Json = {
    "redirect_uris": ["http://127.0.0.1:8090/callback"],
    "grant_types": ["authorization_code", "refresh_token"],
    "response_types": ["code"],
    "token_endpoint_auth_method": "none",
    "scope": "openid profile",
  }
  let registration = parse_client_registration(json, "dyn-code", None, None).unwrap()
  assert_eq(registration.client.client_id, "dyn-code")
  let missing_redirect : Json = {
    "grant_types": ["authorization_code"],
    "response_types": ["code"],
    "scope": "openid",
  }
  assert_true(
    parse_client_registration(missing_redirect, "c1", None, None) is Err(_),
  )
  let disabled = Features::new(
    base=Features::all_enabled(),
    registration=Some(false),
    registration_management=Some(false),
  ).unwrap()
  let p = Provider::new(
    "https://id.example.com",
    [demo_client()],
    features=disabled,
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  guard p.metadata() is Object(off_fields) else { fail("expected metadata") }
  assert_false(off_fields.contains("registration_endpoint"))
}

///|
/// Upstream `test/request/jwt_request.test.js` (RFC 9101 request objects).
test "migrated upstream: feature requestObjects verifies a signed request object" {
  let (key, jwk) = test_rsa()
  let client = private_key_jwt_client(jwk)
  let issuer = "https://id.example.com"
  let now = 1000L
  let claims = jar_claims(
    client.client_id,
    issuer,
    "http://127.0.0.1:8084/callback",
    now,
    now + 300,
    None,
    "openid",
  )
  let good = rs256_assertion(claims, key, jwk.kid)
  let request = authorization_request_from_request_object(
    client, good, issuer, now,
  ).unwrap()
  assert_eq(request.client_id, "key-jwt-app")
  assert_eq(request.state, Some("jar-state"))
  assert_true(
    authorization_request_from_request_object(
      client,
      rs256_assertion(claims, key, "unknown-kid"),
      issuer,
      now,
    )
    is Err({ error: "invalid_request", .. }),
  )
}

///|
/// Upstream `test/resource_indicators/resource_indicators.test.js` (RFC 8707).
test "migrated upstream: feature resourceIndicators binds the access token audience" {
  let signed : Array[Json] = []
  let engine = resource_engine(Ref(1000L), signed)
  let id = engine
    .begin(resource_request("https://api.example.com"), "browser")
    .unwrap()
  let response = engine
    .login(id, "browser", Some("demo-user"), consent=true)
    .unwrap()
  let code = response.parameter("code").unwrap()
  let tokens = engine
    .exchange(code, "demo-web", valid_request().redirect_uri, verifier)
    .unwrap()
  guard tokens is { "access_token": String(_), .. } else {
    fail("expected an access token")
  }
  assert_eq(access_audience(signed), Some("https://api.example.com"))
}

///|
/// Upstream `test/revocation/revocation.test.js` (RFC 7009).
test "migrated upstream: feature revocation revokes tokens and gates the endpoint" {
  let engine = test_engine(Ref(1000L))
  let code = issue_refreshable_code(engine)
  let tokens = engine
    .exchange(code, "demo-web", valid_request().redirect_uri, verifier)
    .unwrap()
  let refresh = match tokens {
    { "refresh_token": String(value), .. } => value
    _ => fail("expected a refresh token")
  }
  engine.revoke(refresh, "demo-web")
  assert_true(
    engine.refresh(refresh, "demo-web") is Err({ error: "invalid_grant", .. }),
  )
  let disabled = Features::new(
    base=Features::all_enabled(),
    revocation=Some(false),
  ).unwrap()
  let p = Provider::new(
    "https://id.example.com",
    [demo_client()],
    features=disabled,
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  guard p.metadata() is Object(off_fields) else { fail("expected metadata") }
  assert_false(off_fields.contains("revocation_endpoint"))
}

///|
/// Upstream `test/end_session/end_session.test.js` and
/// `test/backchannel_logout/backchannel_logout.test.js`.
test "migrated upstream: feature rpInitiatedLogout issues a logout token and gates discovery" {
  let engine = test_engine(Ref(1000L))
  let session = engine.open_session("demo-user")
  assert_true(
    engine.logout_token("demo-web", session.sid, "demo-user") is Ok(_),
  )
  let disabled = Features::new(
    base=Features::all_enabled(),
    rp_initiated_logout=Some(false),
  ).unwrap()
  let p = Provider::new(
    "https://id.example.com",
    [demo_client()],
    features=disabled,
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  guard p.metadata() is Object(off_fields) else { fail("expected metadata") }
  assert_false(off_fields.contains("end_session_endpoint"))
}

///|
/// Upstream `test/configuration/client_metadata.test.js` (response-shape metadata
/// choices validated against enabledJWA).
test "migrated upstream: feature rpMetadataChoices validates response-shape metadata" {
  let (_, jwk) = test_rsa()
  let client = {
    ..private_key_jwt_client(jwk),
    authorization_signed_response_alg: Some("RS256"),
    request_object_signing_alg: Some("RS256"),
  }
  let p = Provider::new(
    "https://id.example.com",
    [client],
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  let loaded = p.client("key-jwt-app").unwrap()
  assert_eq(loaded.authorization_signed_response_alg, Some("RS256"))
  let bad = { ..client, request_object_signing_alg: Some("bogus"), }
  assert_true(
    Provider::new(
      "https://id.example.com",
      [bad],
      features=Features::all_enabled(),
      formats=Formats::new(access_token=Some("jwt")).unwrap(),
    )
    is Err(_),
  )
}

///|
/// Upstream `test/openid4vci/openid4vci.test.js` ("features.openid4vci").
test "migrated upstream: feature openid4vci gates discovery and issues a credential offer" {
  let engine = vci_engine(Ref(1000L))
  assert_true(engine.credential_offer("identity", "demo-user") is Ok(_))
  let disabled = Features::new(
    base=Features::all_enabled(),
    openid4vci=Some(false),
  ).unwrap()
  let p = Provider::new(
    "https://id.example.com",
    [demo_client()],
    features=disabled,
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  guard p.metadata() is Object(off_fields) else { fail("expected metadata") }
  guard off_fields.get("grant_types_supported") is Some(Array(grants)) else {
    fail("expected grant_types_supported")
  }
  let mut has_pre = false
  for g in grants {
    if g is String(value) && value == grant_type_pre_authorized_code {
      has_pre = true
    }
  }
  assert_false(has_pre)
}

///|
/// Upstream `test/web_message/web_message.test.js`
/// ("features.webMessageResponseMode extends the well known config").
test "migrated upstream: feature webMessageResponseMode switch gates the response mode" {
  let on = provider().metadata()
  guard on is Object(on_fields) else { fail("expected metadata") }
  guard on_fields.get("response_modes_supported") is Some(Array(modes)) else {
    fail("expected response_modes_supported")
  }
  let mut has_web = false
  for m in modes {
    if m is String(value) && value == "web_message" {
      has_web = true
    }
  }
  assert_true(has_web)
  let disabled = Features::new(
    base=Features::all_enabled(),
    web_message_response_mode=Some(false),
  ).unwrap()
  let p = Provider::new(
    "https://id.example.com",
    [demo_client()],
    features=disabled,
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  guard p.metadata() is Object(off_fields) else { fail("expected metadata") }
  guard off_fields.get("response_modes_supported") is Some(Array(off_modes)) else {
    fail("expected response_modes_supported")
  }
  let mut has_web_off = false
  for m in off_modes {
    if m is String(value) && value == "web_message" {
      has_web_off = true
    }
  }
  assert_false(has_web_off)
}

///|
/// Upstream `test/external_signing/*.test.js` (`features.externalSigningSupport`):
/// the host signs through a callback and the engine never holds key material.
test "migrated upstream: feature externalSigningSupport signs through the host callback" {
  let count = Ref(0)
  let engine = AuthorizationServer::new(
    provider(),
    accounts=test_accounts(),
    clock=() => 1000L,
    random=() => {
      count.val += 1
      "ext-id-" + count.val.to_string()
    },
    sign=claims => "host-signed:" + claims.stringify(),
  )
  let id = engine.begin(valid_request(), "browser").unwrap()
  let response = engine
    .login(id, "browser", Some("demo-user"), consent=true)
    .unwrap()
  let code = response.parameter("code").unwrap()
  let tokens = engine
    .exchange(code, "demo-web", valid_request().redirect_uri, verifier)
    .unwrap()
  guard tokens is { "id_token": String(id_token), .. } else {
    fail("expected an ID Token")
  }
  assert_true(id_token.has_prefix("host-signed:"))
}

///|
/// Upstream `lib/actions/challenge.js` and
/// `test/attest_bindings/attest_bindings.test.js`.
test "migrated upstream: feature attestClientAuth verifies the attestation and PoP and gates discovery" {
  let (attester_key, attester_jwk) = test_rsa()
  let (instance_key, instance_jwk) = test_rsa()
  let client = s60_attestation_client(
    "attest-app", client_auth_attest_jwt, attester_jwk,
  )
  let features = Features::new(
    base=Features::all_enabled(),
    attest_client_auth=Some(true),
  ).unwrap()
  let p = Provider::new(
    "https://id.example.com",
    [client],
    features~,
    enabled_jwa=EnabledJwa::new(
      attest_signing=Some(["RS256", "ES256", "Ed25519", "EdDSA"]),
    ).unwrap(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  guard p.metadata() is Object(fields) else { fail("expected metadata") }
  assert_eq(
    fields.get("challenge_endpoint"),
    Some(Json::string("https://id.example.com/challenge")),
  )
  let now = 1000L
  let challenge = p.attest_challenge_next(now).unwrap()
  assert_true(p.check_attest_challenge(challenge, now))
  let att = s60_jwt(
    "oauth-client-attestation+jwt",
    Some(attester_jwk.kid),
    s60_attestation_claims("attest-app", now, instance_jwk),
    attester_key,
  )
  let pop = s60_jwt(
    "oauth-client-attestation-pop+jwt",
    None,
    s60_pop_claims("https://id.example.com", now, "pop-1", challenge),
    instance_key,
  )
  assert_true(
    p.authenticate_client(
      "attest-app",
      attestation=Some(att),
      attestation_pop=Some(pop),
      now~,
    )
    is Ok(_),
  )
}

///|
/// Upstream `test/client_id_metadata_document/client_id_metadata_document.test.js`.
test "migrated upstream: feature clientIdMetadataDocument publishes the member and validates documents" {
  let features = Features::new(
    base=Features::all_enabled(),
    client_id_metadata_document=Some(true),
  ).unwrap()
  let p = Provider::new(
    "https://id.example.com",
    [demo_client()],
    features~,
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  guard p.metadata() is Object(fields) else { fail("expected metadata") }
  assert_true(fields["client_id_metadata_document_supported"] is True)
  let id = "https://client.example.com/client.json"
  let valid : Json = {
    "client_id": Json::string(id),
    "redirect_uris": [Json::string("https://client.example.com/callback")],
    "token_endpoint_auth_method": Json::string("private_key_jwt"),
  }
  assert_true(validate_client_id_metadata_document(valid, id) is Ok(_))
  let mismatch : Json = {
    "client_id": Json::string("https://other.example.com/client.json"),
  }
  assert_true(validate_client_id_metadata_document(mismatch, id) is Err(_))
}

///| Migrated upstream tests for the config dimension
/// (upstream `test/configuration/*.test.js` and `lib/helpers/defaults.js`).

///|
/// Upstream `test/configuration/configuration.test.js`: clients are loaded and
/// duplicate client ids are refused.
test "migrated upstream: config clients load and duplicates are refused" {
  let json =
    #|{"issuer": "https://id.example.com",
    #| "clients": [{"client_id": "web", "token_endpoint_auth_method": "none", "redirect_uris": ["https://web.example/cb"], "scopes": ["openid", "profile"]}],
    #| "users": []}
  let p = load_config(json, None).unwrap().provider()
  assert_true(p.client_ids().contains("web"))
  assert_true(p.client("web") is Some(_))
  let dup =
    #|{"issuer": "https://id.example.com",
    #| "clients": [
    #|   {"client_id": "web", "token_endpoint_auth_method": "none", "redirect_uris": ["https://web.example/cb"], "scopes": ["openid"]},
    #|   {"client_id": "web", "token_endpoint_auth_method": "none", "redirect_uris": ["https://web.example/cb2"], "scopes": ["openid"]}],
    #| "users": []}
  assert_true(load_config(dup, None) is Err(_))
}

///|
/// Upstream `lib/helpers/defaults.js#clientDefaults`: omitted client properties
/// are filled from the deployment defaults.
test "migrated upstream: config clientDefaults fill omitted client properties" {
  let json =
    #|{"issuer": "https://id.example.com",
    #| "clientDefaults": {"response_types": ["code"], "grant_types": ["authorization_code"]},
    #| "clients": [{"client_id": "web", "token_endpoint_auth_method": "none", "redirect_uris": ["https://web.example/cb"], "scopes": ["openid", "profile"]}],
    #| "users": []}
  let p = load_config(json, None).unwrap().provider()
  let client = p.client("web").unwrap()
  assert_eq(client.response_types, ["code"])
  assert_eq(client.grant_types, ["authorization_code"])
}

///|
/// Upstream `lib/helpers/defaults.js#routes` and `test/routing/*.test.js`.
test "migrated upstream: config routes default to upstream paths and accept overrides" {
  let p = provider()
  let routes = p.routes()
  assert_eq(routes.authorization(), "/auth")
  assert_eq(routes.token(), "/token")
  assert_eq(routes.userinfo(), "/me")
  assert_eq(routes.end_session(), "/session/end")
  let json =
    #|{"issuer": "https://id.example.com",
    #| "routes": {"authorization": "/oauth/auth"},
    #| "clients": [], "users": []}
  let custom = load_config(json, None).unwrap().provider()
  assert_eq(custom.routes().authorization(), "/oauth/auth")
  let bad =
    #|{"issuer": "https://id.example.com",
    #| "routes": {"authorization": "no-slash"},
    #| "clients": [], "users": []}
  assert_true(load_config(bad, None) is Err(_))
}

///|
/// Upstream `lib/helpers/defaults.js#pkce.required` and
/// `test/pkce/pkce.test.js`.
test "migrated upstream: config pkce default policy and callback" {
  let p = provider()
  let public_client = p.client("demo-web").unwrap()
  assert_true(p.requires_pkce(public_client))
  assert_false(p.requires_pkce(confidential_client()))
  let custom = Provider::new(
    "https://id.example.com",
    [demo_client()],
    pkce_required=Some(_c => false),
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  assert_false(custom.requires_pkce(public_client))
}

///|
/// Upstream `lib/helpers/defaults.js#clientBasedCORS` and
/// `test/cors/cors.test.js`.
test "migrated upstream: config clientBasedCORS default rule and callback" {
  let p = provider()
  let client = p.client("demo-web").unwrap()
  assert_true(p.allows_cors_origin("http://127.0.0.1:8080", client))
  assert_false(p.allows_cors_origin("https://evil.example", client))
  assert_false(p.allows_cors_origin("null", client))
  let custom = Provider::new(
    "https://id.example.com",
    [demo_client()],
    client_based_cors=Some((_origin, _client) => true),
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  assert_true(custom.allows_cors_origin("https://evil.example", client))
}

///|
/// Upstream `lib/helpers/defaults.js#acrValues` and `test/configuration`.
test "migrated upstream: config acrValues is published as supported" {
  let p = Provider::new(
    "https://id.example.com",
    [demo_client()],
    acr_values=["urn:example:acr"],
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  assert_eq(p.acr_values(), ["urn:example:acr"])
  guard p.metadata() is Object(fields) else { fail("expected metadata") }
  assert_eq(fields["acr_values_supported"], ["urn:example:acr"])
}

///|
/// Upstream `lib/helpers/defaults.js#claims` and
/// `test/configuration/scopes_claims.test.js`.
test "migrated upstream: config claims maps scopes to released claims" {
  let p = Provider::new(
    "https://id.example.com",
    [demo_client()],
    claims=Some({ "profile": ["name", "nickname"] }),
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  assert_true(p.claims_for_scope("profile").contains("name"))
  assert_true(p.claims_supported().contains("nickname"))
}

///|
/// Upstream `test/adapters/*.test.js`: the engine runs over a supplied Store
/// implementation without engine changes.
test "migrated upstream: config adapter swaps the storage implementation" {
  let store = memory_store()
  let now = Ref(1000L)
  let make = fn(prefix : String) -> AuthorizationServer {
    let count = Ref(0)
    AuthorizationServer::new(
      provider(),
      accounts=test_accounts(),
      clock=() => now.val,
      random=() => {
        count.val += 1
        prefix + count.val.to_string()
      },
      sign=claims => claims.stringify(),
      store~,
    )
  }
  let engine_a = make("adapter-a-")
  let engine_b = make("adapter-b-")
  let code = issue_code(engine_a)
  let tokens = engine_b
    .exchange(code, "demo-web", valid_request().redirect_uri, verifier)
    .unwrap()
  guard tokens is { "access_token": String(access), .. } else {
    fail("expected an access token")
  }
  assert_true(engine_a.userinfo(access) is Ok(_))
  assert_true(engine_b.userinfo(access) is Ok(_))
}

///|
/// Upstream `lib/helpers/defaults.js#cookies` and
/// `test/configuration/configuration.test.js`.
test "migrated upstream: config cookies names and attributes" {
  let p = provider()
  assert_eq(p.cookie_name("session"), Some("_session"))
  assert_eq(p.cookie_name("interaction"), Some("_interaction"))
  assert_eq(p.cookie_name("resume"), Some("_interaction_resume"))
  let cookies = p.cookies()
  assert_true(cookies.long().http_only())
  assert_eq(cookies.long().same_site(), "lax")
  assert_true(cookies.is_valid())
}

///|
/// Upstream `lib/helpers/defaults.js#discovery`: custom discovery members are
/// merged into the metadata document.
test "migrated upstream: config discovery merges custom members" {
  let p = Provider::new(
    "https://id.example.com",
    [demo_client()],
    discovery=Map([("custom_member", Json::string("value"))]),
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  guard p.metadata() is Object(fields) else { fail("expected metadata") }
  assert_eq(fields.get("custom_member"), Some(Json::string("value")))
}

///|
/// Upstream `lib/helpers/defaults.js#extraParams`.
test "migrated upstream: config extraParams lists deployment request parameters" {
  let p = Provider::new(
    "https://id.example.com",
    [demo_client()],
    extra_params=["custom_param"],
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  assert_eq(p.extra_params(), ["custom_param"])
}

///|
/// Upstream `test/configuration/configuration.test.js` (features block) and
/// `lib/helpers/features.js`.
test "migrated upstream: config features toggles are read from the JSON document" {
  let json =
    #|{"issuer": "https://id.example.com",
    #| "features": {"userinfo": false, "deviceFlow": {"enabled": false}},
    #| "clients": [], "users": []}
  let p = load_config(json, None).unwrap().provider()
  assert_false(p.features().userinfo())
  assert_false(p.features().device_flow())
  let bad =
    #|{"issuer": "https://id.example.com",
    #| "features": {"unknownFeature": true}, "clients": [], "users": []}
  assert_true(load_config(bad, None) is Err(_))
}

///|
/// Upstream `lib/helpers/defaults.js#formats` and `test/formats/*.test.js`.
test "migrated upstream: config formats selects opaque access tokens" {
  let formats = Formats::new(
    access_token=Some("opaque"),
    bits_of_opaque_randomness=Some(128),
  ).unwrap()
  let p = Provider::new(
    "https://id.example.com",
    [demo_client()],
    formats~,
    features=Features::all_enabled(),
  ).unwrap()
  assert_eq(p.formats().access_token(), "opaque")
  assert_eq(p.formats().bits_of_opaque_randomness(), 128)
  assert_true(Formats::new(access_token=Some("bogus")) is Err(_))
}

///|
/// Upstream `test/configuration/client_keystore.test.js`: inline RSA JWKS.
test "migrated upstream: config jwks parses general public client keys and refuses malformed material" {
  let ec_key = JoseKey::new(generate_signing_jwk("ES256", "ec-client").unwrap())
    .unwrap()
    .public_json()
  guard ec_key is Object(_) else { fail("public JWK") }
  let config : Json = {
    "issuer": "https://id.example.com",
    "users": [],
    "clients": [
      {
        "client_id": "web",
        "redirect_uris": ["https://web.example/cb"],
        "scopes": ["openid"],
        "token_endpoint_auth_method": "private_key_jwt",
        "client_jwks": Json::array([ec_key]),
      },
    ],
  }
  let p = load_config(config.stringify(), None).unwrap().provider()
  assert_eq(p.client("web").unwrap().jose_public_keys().length(), 1)
  let bad = "{\"issuer\":\"https://id.example.com\",\"clients\":[{\"client_id\":\"web\",\"redirect_uris\":[\"https://web.example/cb\"],\"scopes\":[\"openid\"],\"token_endpoint_auth_method\":\"private_key_jwt\",\"client_jwks\":[{\"kty\":\"EC\",\"kid\":\"k1\",\"n\":\"abc\",\"e\":\"AQAB\"}]}],\"users\":[]}"
  assert_true(load_config(bad, None) is Err(_))
}

///|
/// Upstream `lib/helpers/defaults.js#scopes` and
/// `test/configuration/response_types.test.js` (sibling: scopes_claims).
test "migrated upstream: config scopes registry drives discovery" {
  let p = Provider::new(
    "https://id.example.com",
    [demo_client()],
    scopes=Some(["openid", "profile", "email"]),
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  let scopes = p.scopes_supported()
  assert_true(scopes.contains("openid"))
  assert_true(scopes.contains("profile"))
  guard p.metadata() is Object(fields) else { fail("expected metadata") }
  guard fields.get("scopes_supported") is Some(Array(items)) else {
    fail("expected scopes_supported")
  }
  let mut has_email = false
  for item in items {
    if item is String(value) && value == "email" {
      has_email = true
    }
  }
  assert_true(has_email)
}

///|
/// Upstream `test/configuration/pairwise.test.js` and
/// `lib/helpers/defaults.js#subjectTypes`.
test "migrated upstream: config subjectTypes derives pairwise subjects" {
  let p = Provider::new(
    "https://id.example.com",
    [{ ..demo_client(), subject_type: "pairwise", }],
    subject_types=["public", "pairwise"],
    pairwise_identifier=Some((subject, _client) => "pair-" + subject),
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  assert_eq(p.subject_types(), ["public", "pairwise"])
  let client = p.client("demo-web").unwrap()
  assert_eq(p.subject_identifier(client, "demo-user"), "pair-demo-user")
  assert_true(
    Provider::new(
      "https://id.example.com",
      [demo_client()],
      subject_types=[],
      features=Features::all_enabled(),
      formats=Formats::new(access_token=Some("jwt")).unwrap(),
    )
    is Err(_),
  )
}

///|
/// Upstream `test/configuration/response_types.test.js`.
test "migrated upstream: config responseTypes published and validated" {
  let p = Provider::new(
    "https://id.example.com",
    [{ ..demo_client(), response_types: ["code", "id_token"], }],
    response_types=["code", "id_token"],
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  assert_eq(p.response_types(), ["code", "id_token"])
  guard p.metadata() is Object(fields) else { fail("expected metadata") }
  assert_eq(fields["response_types_supported"], ["code", "id_token"])
  assert_true(
    Provider::new(
      "https://id.example.com",
      [demo_client()],
      response_types=["bogus"],
      features=Features::all_enabled(),
      formats=Formats::new(access_token=Some("jwt")).unwrap(),
    )
    is Err(_),
  )
}

///|
/// Upstream `test/configuration/client_secrets.test.js` and
/// `lib/helpers/defaults.js#clientAuthMethods`.
test "migrated upstream: config clientAuthMethods filters methods and discovery" {
  let p = Provider::new(
    "https://id.example.com",
    [demo_client()],
    client_auth_methods=Some(["none"]),
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  assert_eq(p.client_auth_methods(), ["none"])
  guard p.metadata() is Object(fields) else { fail("expected metadata") }
  guard fields.get("token_endpoint_auth_methods_supported")
    is Some(Array(items)) else {
    fail("expected token_endpoint_auth_methods_supported")
  }
  let mut has_none = false
  for item in items {
    if item is String(value) && value == "none" {
      has_none = true
    }
  }
  assert_true(has_none)
}

///|
/// Upstream `test/configuration/custom_client_metadata.test.js`.
test "migrated upstream: config extraClientMetadata keeps listed properties" {
  let json =
    #|{"issuer": "https://id.example.com",
    #| "extra_client_metadata": {"properties": ["urn:example:tier"]},
    #| "clients": [{"client_id": "web", "token_endpoint_auth_method": "none", "redirect_uris": ["https://web.example/cb"], "scopes": ["openid"],
    #|   "urn:example:tier": "corporate", "urn:other": "dropped"}],
    #| "users": []}
  let p = load_config(json, None).unwrap().provider()
  let client = p.client("web").unwrap()
  assert_eq(
    client.extra_metadata.get("urn:example:tier"),
    Some(Json::string("corporate")),
  )
  assert_true(p.extra_client_metadata().properties.contains("urn:example:tier"))
}

///|
/// Upstream `test/configuration/omit_algs.test.js` and
/// `lib/helpers/defaults.js#enabledJWA`.
test "migrated upstream: config enabledJWA allow-lists are validated" {
  let json =
    #|{"issuer": "https://id.example.com",
    #| "enabledJWA": {"idTokenSigningAlgValues": ["RS256"]},
    #| "clients": [], "users": []}
  let p = load_config(json, None).unwrap().provider()
  assert_eq(p.enabled_jwa().id_token_signing_alg_values(), ["RS256"])
  let bad =
    #|{"issuer": "https://id.example.com",
    #| "enabledJWA": {"idTokenSigningAlgValues": ["bogus"]},
    #| "clients": [], "users": []}
  assert_true(load_config(bad, None) is Err(_))
}

///|
/// Upstream `lib/helpers/defaults.js#clockTolerance` and
/// `test/configuration/configuration.test.js`.
test "migrated upstream: config clockTolerance defaults and parses from JSON" {
  assert_eq(provider().clock_tolerance(), 15L)
  let p = Provider::new(
    "https://id.example.com",
    [demo_client()],
    clock_tolerance=30L,
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  assert_eq(p.clock_tolerance(), 30L)
  let json =
    #|{"issuer": "https://id.example.com", "clockTolerance": 30, "clients": [], "users": []}
  assert_eq(load_config(json, None).unwrap().provider().clock_tolerance(), 30L)
  let bad =
    #|{"issuer": "https://id.example.com", "clockTolerance": -1, "clients": [], "users": []}
  assert_true(load_config(bad, None) is Err(_))
}

///|
/// Upstream `test/id_token_claims/conform.test.js` and `non_conform.test.js`.
test "migrated upstream: config conformIdTokenClaims default and false" {
  assert_true(provider().conform_id_token_claims())
  let p = Provider::new(
    "https://id.example.com",
    [demo_client()],
    conform_id_token_claims=false,
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  assert_false(p.conform_id_token_claims())
  let engine = s46_engine(p)
  let tokens = s46_exchange_tokens(engine)
  guard tokens.get("id_token") is Some(String(raw)) else {
    fail("expected an ID Token")
  }
  guard @json.parse(raw) is { "name": String("Alice (test)"), .. } else {
    fail("expected the scope claim in the ID Token")
  }
}

///|
/// Upstream `lib/helpers/defaults.js#allowOmittingSingleRegisteredRedirectUri`.
test "migrated upstream: config allowOmittingSingleRegisteredRedirectUri toggles" {
  assert_true(provider().allow_omitting_single_registered_redirect_uri())
  let p = Provider::new(
    "https://id.example.com",
    [demo_client()],
    allow_omitting_single_registered_redirect_uri=false,
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  assert_false(p.allow_omitting_single_registered_redirect_uri())
}

///|
/// Upstream `lib/helpers/defaults.js#acceptQueryParamAccessTokens`.
test "migrated upstream: config acceptQueryParamAccessTokens toggles" {
  assert_false(provider().accept_query_param_access_tokens())
  let p = Provider::new(
    "https://id.example.com",
    [demo_client()],
    accept_query_param_access_tokens=true,
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  assert_true(p.accept_query_param_access_tokens())
}

///|
/// Upstream `lib/helpers/defaults.js#enableHttpPostMethods` and
/// `test/oauth/oauth.test.js` (the SameSite=none requirement).
test "migrated upstream: config enableHttpPostMethods requires SameSite=none" {
  assert_false(provider().enable_http_post_methods())
  let json =
    #|{"issuer": "https://id.example.com",
    #| "enable_http_post_methods": true,
    #| "cookies": {"long": {"sameSite": "None"}},
    #| "clients": [], "users": []}
  let p = load_config(json, None).unwrap().provider()
  assert_true(p.enable_http_post_methods())
  let bad =
    #|{"issuer": "https://id.example.com",
    #| "enable_http_post_methods": true,
    #| "clients": [], "users": []}
  assert_true(load_config(bad, None) is Err(_))
}

///|
/// Upstream `lib/helpers/defaults.js#fetch` response body limits.
test "migrated upstream: config fetch response body limits" {
  let p = provider()
  assert_eq(
    p.fetch_response_body_limit("client_id metadata document"),
    5 * 1024,
  )
  let custom = Provider::new(
    "https://id.example.com",
    [demo_client()],
    fetch_response_body_limits=Some(Map([("jwks_uri", 1024)])),
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  assert_eq(custom.fetch_response_body_limit("jwks_uri"), 1024)
}

///| Migrated upstream tests for the model and adapter dimensions
/// (upstream `lib/models/*.js`, `test/models.js`, `test/adapters/*`).

///|
/// Upstream `test/models.js` (Client.find / metadata views).
test "migrated upstream: model Client find and metadata views" {
  let p = provider()
  assert_true(Provider::find_client(p, "demo-web") is Some(_))
  let client = Client::find(p, "demo-web").unwrap()
  assert_eq(client.client_id, "demo-web")
  assert_eq(client.redirect_uris, ["http://127.0.0.1:8080/callback"])
  assert_true(Provider::find_client(p, "nope") is None)
}

///|
/// Upstream `test/sessions/*.test.js` and `test/session_bound_tokens/*`.
test "migrated upstream: model Session ends bound tokens when the session closes" {
  let engine = session_bound_engine(Ref(1000L), true)
  let (sid, tokens) = session_bound_flow(engine)
  guard tokens is { "access_token": String(access), .. } else {
    fail("expected an access token")
  }
  assert_true(engine.userinfo(access) is Ok(_))
  engine.close_session(sid)
  assert_true(engine.userinfo(access) is Err({ error: "invalid_token", .. }))
}

///|
/// Upstream `test/models.js` (Grant entity) and `test/refresh/*`.
test "migrated upstream: model Grant entity is listed and addressable" {
  let engine = test_engine(Ref(1000L))
  let code = issue_refreshable_code(engine)
  let tokens = engine
    .exchange(code, "demo-web", valid_request().redirect_uri, verifier)
    .unwrap()
  let refresh = match tokens {
    { "refresh_token": String(value), .. } => value
    _ => fail("expected a refresh token")
  }
  let entity = engine.find_refresh_token(refresh).unwrap()
  let grant = engine.find_grant(entity.family).unwrap()
  assert_eq(grant.id, entity.family)
  assert_eq(grant.client_id, "demo-web")
  assert_eq(grant.subject, "demo-user")
  assert_true(engine.list_grants().length() >= 1)
}

///|
/// Upstream `test/interaction/*.test.js` (Interaction model result handling).
test "migrated upstream: model Interaction saves results and finishes" {
  let engine = test_engine(Ref(1000L))
  let id = engine.begin(valid_request(), "browser").unwrap()
  let details = engine.interaction_details(id, "browser").unwrap()
  assert_eq(details.prompt, "login")
  assert_eq(details.client_id, "demo-web")
  ignore(
    engine
    .interaction_result(
      id,
      "browser",
      InteractionResult::new(subject=Some("demo-user")),
    )
    .unwrap(),
  )
  let saved = engine.interaction_details(id, "browser").unwrap()
  assert_eq(saved.result.unwrap().subject, Some("demo-user"))
  let response = engine
    .interaction_finished(
      id,
      "browser",
      InteractionResult::new(consent=Some(true)),
    )
    .unwrap()
  assert_true(response.parameter("code") is Some(_))
}

///|
/// Upstream `test/refresh/*.test.js` (RefreshToken rotation marks the old token
/// used and issues a fresh one).
test "migrated upstream: model RefreshToken rotates and marks the old token used" {
  let engine = test_engine(Ref(1000L))
  let code = issue_refreshable_code(engine)
  let tokens = engine
    .exchange(code, "demo-web", valid_request().redirect_uri, verifier)
    .unwrap()
  let refresh = match tokens {
    { "refresh_token": String(value), .. } => value
    _ => fail("expected a refresh token")
  }
  let rotated = engine.refresh(refresh, "demo-web").unwrap()
  let next = match rotated {
    { "refresh_token": String(value), .. } => value
    _ => fail("expected a rotated refresh token")
  }
  assert_true(engine.find_refresh_token(refresh).unwrap().used)
  assert_false(engine.find_refresh_token(next).unwrap().used)
}

///|
/// Upstream `test/models.js` (AuthorizationCode model and one-time consumption).
test "migrated upstream: model AuthorizationCode entity and consumption" {
  let engine = test_engine(Ref(1000L))
  let code = issue_code(engine)
  let entity = engine.find_authorization_code(code).unwrap()
  assert_eq(entity.client_id, "demo-web")
  assert_eq(entity.subject, "demo-user")
  assert_eq(entity.redirect_uri, "http://127.0.0.1:8080/callback")
  assert_true(entity.expires > 1000L)
  ignore(
    engine
    .exchange(code, "demo-web", valid_request().redirect_uri, verifier)
    .unwrap(),
  )
  assert_true(engine.find_authorization_code(code) is None)
}

///|
/// Upstream `test/device_code/*.test.js` (DeviceCode model lifecycle).
test "migrated upstream: model DeviceCode lifecycle" {
  let engine = test_engine(Ref(1000L))
  let start = engine
    .device_authorize("demo-web", Some("openid profile"))
    .unwrap()
  guard start
    is {
      "device_code": String(device_code),
      "user_code": String(user_code),
      ..
    } else {
    fail("expected a device authorization")
  }
  assert_eq(engine.device_info(user_code).unwrap().status, "pending")
  ignore(
    engine.device_approve(user_code, "demo-user", 1000L, consent=true).unwrap(),
  )
  let tokens = engine.device_token(device_code, "demo-web").unwrap()
  assert_true(tokens is { "access_token": String(_), .. })
}

///|
/// Upstream `test/ciba/ciba.test.js` (BackchannelAuthenticationRequest model).
test "migrated upstream: model BackchannelAuthenticationRequest lifecycle" {
  let now = Ref(1000L)
  let engine = ciba_engine(now)
  let document = engine
    .backchannel_authenticate(
      "demo-web",
      Some("openid profile"),
      login_hint=Some("demo-user"),
    )
    .unwrap()
  guard document is { "auth_req_id": String(id), .. } else {
    fail("expected an auth_req_id")
  }
  assert_true(engine.ciba_info(id) is Some(_))
  ignore(engine.ciba_approve(id, "demo-user", 1000L, consent=true).unwrap())
  now.val += 11L
  assert_true(engine.ciba_token(id, "demo-web") is Ok(_))
}

///|
/// Upstream `test/pushed_authorization_requests/*` (PushedAuthorizationRequest).
test "migrated upstream: model PushedAuthorizationRequest expires and is consumed once" {
  let engine = test_engine(Ref(1000L))
  let pushed = engine.push_authorization(valid_request(), "demo-web").unwrap()
  guard pushed
    is {
      "request_uri": String(request_uri),
      "expires_in": Number(expires_in, ..),
      ..
    } else {
    fail("expected a request_uri")
  }
  assert_eq(expires_in.to_int(), 90)
  assert_true(
    engine.consume_pushed_authorization(request_uri, Some("demo-web")) is Ok(_),
  )
  assert_true(
    engine.consume_pushed_authorization(request_uri, Some("demo-web")) is Err(_),
  )
}

///|
/// Upstream `lib/models/replay_detection.js` and `test/client_auth` JWT assertion
/// replay rejection.
test "migrated upstream: model ReplayDetection rejects a replayed assertion" {
  let (key, jwk) = test_rsa()
  let p = Provider::new(
    "https://id.example.com",
    [private_key_jwt_client(jwk)],
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  let audience = "https://id.example.com/token"
  let now = 1000L
  let claims : Json = {
    "iss": "key-jwt-app",
    "sub": "key-jwt-app",
    "aud": audience,
    "iat": Json::number(now.to_double()),
    "exp": Json::number((now + 300).to_double()),
    "jti": "jti-replay",
  }
  let good = rs256_assertion(claims, key, jwk.kid)
  assert_true(accepts_assertion(p, "key-jwt-app", good, audience, now))
  assert_false(accepts_assertion(p, "key-jwt-app", good, audience, now))
}

///|
/// Upstream `lib/models/claims.js` and `test/claims`.
test "migrated upstream: model Claims maps scopes and fails essential claims" {
  let p = provider()
  assert_true(p.claims_for_scope("profile").contains("name"))
  assert_true(p.claims_supported().contains("sub"))
  let engine = claims_engine()
  let claims = id_token_for_claims(engine, "{\"id_token\":{\"name\":null}}").unwrap()
  assert_true(claims is { "name": String("Alice (test)"), .. })
  let essential = id_token_for_claims(
    engine, "{\"id_token\":{\"department\":{\"essential\":true}}}",
  )
  assert_true(essential is Err({ error: "invalid_request", .. }))
}

///|
/// Upstream `lib/helpers/resource_server.js` and
/// `test/resource_indicators/*`.
test "migrated upstream: model ResourceServer accepts configured resources" {
  let p = Provider::new(
    "https://id.example.com",
    [demo_client()],
    resources=["https://api.example.com"],
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  assert_true(p.accepts_resource("https://api.example.com"))
  assert_false(p.accepts_resource("https://evil.example"))
}

///|
/// Upstream `test/openid4vci/pre_authorized_code.test.js`
/// (PreAuthorizedCode model: single use).
test "migrated upstream: model PreAuthorizedCode is single use" {
  let engine = vci_engine(Ref(1000L))
  let offer = engine.credential_offer("identity", "demo-user").unwrap()
  let code = match offer {
    Object(fields) =>
      match fields.get("grants") {
        Some(Object(grants)) =>
          match grants.get(grant_type_pre_authorized_code) {
            Some(Object(grant)) =>
              match grant.get("pre-authorized_code") {
                Some(String(value)) => value
                _ => fail("the offer carries no pre-authorized_code")
              }
            _ => fail("the offer carries no pre-authorized code grant")
          }
        _ => fail("the offer carries no grants object")
      }
    _ => fail("the offer is not an object")
  }
  assert_true(engine.pre_authorized_code_token(code, "demo-web") is Ok(_))
  assert_true(engine.pre_authorized_code_token(code, "demo-web") is Err(_))
}

///|
/// Upstream `lib/adapters/memory_adapter.js` (the adapter contract: get, put,
/// delete, atomic take, prefix list).
test "migrated upstream: adapter Store port contract" {
  let store = memory_store()
  let key = store_key("codes", "abc")
  assert_false(store.has(key))
  (store.put)(key, Json::string("v"))
  assert_true(store.has(key))
  assert_eq((store.get)(key), Some(Json::string("v")))
  assert_eq((store.take)(key), Some(Json::string("v")))
  assert_eq((store.take)(key), None)
  (store.put)(key, Json::string("v2"))
  (store.delete)(key)
  assert_false(store.has(key))
  (store.put)(store_key("codes", "a"), Json::string("1"))
  (store.put)(store_key("codes", "b"), Json::string("2"))
  assert_eq((store.list)("codes").length(), 2)
  store.clear("codes")
  assert_eq(store.count("codes"), 0)
}

///|
/// Upstream `test/models.js` (Grant.revoke cascades the family).
test "migrated upstream: adapter grant revocation cascades the family" {
  let engine = test_engine(Ref(1000L))
  let code = issue_refreshable_code(engine)
  let tokens = engine
    .exchange(code, "demo-web", valid_request().redirect_uri, verifier)
    .unwrap()
  guard tokens
    is { "access_token": String(access), "refresh_token": String(refresh), .. } else {
    fail("expected access and refresh tokens")
  }
  let entity = engine.find_refresh_token(refresh).unwrap()
  assert_true(engine.revoke_grant(entity.family))
  assert_true(engine.find_refresh_token(refresh) is None)
  assert_true(engine.userinfo(access) is Err({ error: "invalid_token", .. }))
} ///|
/// Upstream `test/custom_grants/custom_grants.test.js` ("custom token endpoint
/// grant types": registration with and without extra parameters, and the
/// handler receiving the authenticated client and form fields) and
/// `test/client_auth/client_auth.test.js` (a custom grant registered next to the
/// built-in ones).

///|
test "migrated upstream: api registerGrantType advertises and dispatches custom grants" {
  let p = Provider::new(
    "https://id.example.com",
    [demo_client()],
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  let calls : Array[(String, String)] = []
  let lotto : CustomGrantHandler = (engine, client, fields) => {
    ignore(engine)
    let name = fields.get("name").unwrap_or("")
    calls.push((client.client_id, name))
    Ok({ "winner": Json::string(name) })
  }
  let _ = p.register_grant_type("lotto", lotto, parameters=["name", "name"])
  // Extra parameters are deduplicated, and stored as the set of required names.
  guard p.custom_grant("lotto") is Some(registration) else {
    fail("expected the lotto registration")
  }
  assert_eq(registration.parameters, ["name"])
  // A registration does not need extra parameters.
  let _ = p.register_grant_type("lotto-2", (_, _, _) => {
    Ok({ "winner": Json::string("lotto-2") })
  })
  assert_eq(p.custom_grant_types(), ["lotto", "lotto-2"])
  // Discovery advertises registered grant types next to the built-in ones.
  guard p.metadata() is Object(fields) else { fail("expected metadata") }
  guard fields.get("grant_types_supported") is Some(Array(supported)) else {
    fail("expected grant_types_supported")
  }
  let mut has_lotto = false
  let mut has_lotto_2 = false
  for item in supported {
    if item is String(value) {
      if value == "lotto" {
        has_lotto = true
      }
      if value == "lotto-2" {
        has_lotto_2 = true
      }
    }
  }
  assert_true(has_lotto && has_lotto_2)
  // The handler runs with the authenticated client and a copy of the form.
  let engine = test_engine(Ref(1000L))
  guard (registration.handler)(engine, demo_client(), { "name": "John Doe" })
    is Ok(document) else {
    fail("expected the custom grant to succeed")
  }
  assert_true(document is { "winner": String("John Doe"), .. })
  assert_eq(calls.length(), 1)
  // Registering the same grant again replaces the previous handler, as
  // upstream's Map does.
  let _ = p.register_grant_type("lotto", (_, _, _) => {
    Ok({ "winner": Json::string("second") })
  })
  guard p.custom_grant("lotto") is Some(replaced) else {
    fail("expected the replaced registration")
  }
  assert_true(
    (replaced.handler)(engine, demo_client(), Map([]))
    is Ok({ "winner": String("second"), .. }),
  )
  assert_true(p.custom_grant("missing") is None)
}

///|
/// Upstream `test/custom_response_modes/custom_response_modes.test.js`:
/// registering a response mode does not throw, success and error authorization
/// results resolve to it, and an unregistered mode is rejected.
test "migrated upstream: api registerResponseMode renders success and error results" {
  let p = Provider::new(
    "https://id.example.com",
    [demo_client()],
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  let _ = p.register_response_mode("custom", (_, _) => {
    Redirect("http://127.0.0.1:8080/callback")
  })
  assert_eq(p.custom_response_modes(), ["custom"])
  let seen : Array[(String, Array[String])] = []
  let _ = p.register_response_mode("custom2", (redirect_uri, parameters) => {
    seen.push((redirect_uri, parameters.map(pair => pair.0)))
    Html("<p>ok</p>")
  })
  let _ = p.register_response_mode("custom3", (_, _) => {
    Text("text/plain", "error")
  })
  guard p.metadata() is Object(fields) else { fail("expected metadata") }
  guard fields.get("response_modes_supported") is Some(Array(modes)) else {
    fail("expected response_modes_supported")
  }
  let mut has_custom2 = false
  for item in modes {
    if item is String(value) && value == "custom2" {
      has_custom2 = true
    }
  }
  assert_true(has_custom2)
  let count = Ref(0)
  let engine = AuthorizationServer::new(
    p,
    accounts=test_accounts(),
    clock=() => 1000L,
    random=() => {
      count.val += 1
      "mirror-mode-" + count.val.to_string()
    },
    sign=claims => claims.stringify(),
  )
  let id = engine
    .begin({ ..valid_request(), response_mode: Some("custom2"), }, "browser")
    .unwrap()
  let response = engine
    .login(id, "browser", Some("demo-user"), consent=true)
    .unwrap()
  assert_eq(response.mode, "custom2")
  // The host handler receives the redirect URI and the response parameters.
  guard p.custom_response_mode("custom2") is Some(handler) else {
    fail("expected the custom2 handler")
  }
  let delivered = handler(response.redirect_uri, response.parameters)
  assert_true(delivered is Html(_))
  guard seen is [(redirect_uri, names)] else {
    fail("expected the handler to run once")
  }
  assert_eq(redirect_uri, "http://127.0.0.1:8080/callback")
  assert_true(names.contains("code"))
  assert_true(names.contains("state"))
  assert_true(names.contains("iss"))
  // Error authorization results also resolve the registered mode: prompt
  // "none login" is an invalid request, answered through custom3.
  let failed = engine.authorize(
    {
      ..valid_request(),
      response_mode: Some("custom3"),
      prompt: Some("none login"),
    },
    "browser",
    None,
  )
  guard failed is Err(Reported(error_response, error)) else {
    fail("expected a reported authorization error")
  }
  assert_eq(error.error, "invalid_request")
  assert_eq(error_response.mode, "custom3")
  assert_eq(error_response.status, 400)
  assert_eq(error_response.parameter("error"), Some("invalid_request"))
  assert_eq(error_response.parameter("state"), Some("caller-state"))
  // A response mode that was never registered is rejected.
  assert_true(
    p.validate_authorization({ ..valid_request(), response_mode: Some("foo"), })
    is Err({ error: "unsupported_response_mode", .. }),
  )
}

///|
/// Upstream `lib/provider.js#interactionResult`, `#interactionFinished` and
/// `#interactionDetails` (with `test/interaction/interaction.test.js` for the
/// login/consent/abort results host).
test "migrated upstream: api interactionDetails, interactionResult and interactionFinished" {
  let engine = test_engine(Ref(1000L))
  assert_true(
    engine.interaction_details("unknown", "browser")
    is Err({ error: "invalid_request", .. }),
  )
  let id = engine.begin(valid_request(), "browser").unwrap()
  let details = engine.interaction_details(id, "browser").unwrap()
  assert_eq(details.id, id)
  assert_eq(details.prompt, "login")
  assert_eq(details.client_id, "demo-web")
  assert_eq(details.scopes, ["openid", "profile"])
  assert_eq(details.state, Some("caller-state"))
  assert_true(details.result is None)
  // interactionResult stores the submission and returns the resume URL.
  let resume_url = engine
    .interaction_result(
      id,
      "browser",
      InteractionResult::new(
        subject=Some("demo-user"),
        acr=Some("urn:example:acr"),
      ),
    )
    .unwrap()
  assert_eq(resume_url, "https://id.example.com/auth/" + id)
  let saved = engine.interaction_details(id, "browser").unwrap()
  let result = match saved.result {
    Some(result) => result
    None => fail("expected a saved interaction result")
  }
  assert_eq(result.subject, Some("demo-user"))
  assert_eq(result.acr, Some("urn:example:acr"))
  // By default a later submission merges into the previous one.
  ignore(
    engine
    .interaction_result(
      id,
      "browser",
      InteractionResult::new(consent=Some(true), amr=["pwd"]),
    )
    .unwrap(),
  )
  let merged = match engine.interaction_details(id, "browser").unwrap().result {
    Some(result) => result
    None => fail("expected a merged result")
  }
  assert_eq(merged.subject, Some("demo-user"))
  assert_eq(merged.consent, Some(true))
  assert_eq(merged.acr, Some("urn:example:acr"))
  assert_eq(merged.amr, ["pwd"])
  // interactionFinished applies the result and consumes the interaction.
  let response = engine
    .interaction_finished(
      id,
      "browser",
      InteractionResult::new(),
      session_id=Some(engine.open_session("demo-user").sid),
    )
    .unwrap()
  assert_true(response.parameter("code") is Some(_))
  assert_true(
    engine.interaction_details(id, "browser")
    is Err({ error: "invalid_request", .. }),
  )
  // merge_with_last_submission=false replaces the saved result.
  let replaced_id = engine.begin(valid_request(), "browser").unwrap()
  ignore(
    engine
    .interaction_result(
      replaced_id,
      "browser",
      InteractionResult::new(subject=Some("demo-user")),
    )
    .unwrap(),
  )
  ignore(
    engine
    .interaction_result(
      replaced_id,
      "browser",
      InteractionResult::new(acr=Some("urn:other")),
      merge_with_last_submission=false,
    )
    .unwrap(),
  )
  let replaced = match
    engine.interaction_details(replaced_id, "browser").unwrap().result {
    Some(result) => result
    None => fail("expected a replaced result")
  }
  assert_eq(replaced.subject, None)
  assert_eq(replaced.acr, Some("urn:other"))
  // An error result denies the authorization request.
  let denied = engine
    .interaction_finished(
      replaced_id,
      "browser",
      InteractionResult::new(
        error=Some("access_denied"),
        error_description=Some("End-User aborted interaction"),
      ),
    )
    .unwrap()
  assert_eq(denied.parameter("error"), Some("access_denied"))
  // A different browser cannot inspect the interaction.
  let other = engine.begin(valid_request(), "browser-2").unwrap()
  assert_true(
    engine.interaction_details(other, "browser-3")
    is Err({ error: "invalid_request", .. }),
  )
}

///|
/// Upstream `test/ciba/ciba.test.js` (`Provider.prototype.backchannelResult`:
/// request identifiers, unknown requests, saving the result and the outcome
/// reaching the tokens) with the approval options upstream carries in its
/// result object.
test "migrated upstream: api backchannelResult approves or denies a stored request" {
  let now = Ref(1000L)
  let engine = ciba_engine(now)
  // Unknown request identifiers fail instead of creating a request.
  assert_true(
    engine.ciba_approve("notfound", "demo-user", 1000L, consent=true)
    is Err({ error: "expired_token", .. }),
  )
  assert_true(engine.ciba_info("notfound") is None)
  let id = ciba_start(engine, "openid profile offline_access")
  guard engine.ciba_info(id)
    is Some(
      {
        "client_id": String("demo-web"),
        "scope": String("openid profile offline_access"),
        "status": String("pending"),
        ..
      },
    ) else {
    fail("expected the pending backchannel request")
  }
  // Approving with the CIBA result options stores them with the request.
  let rar : Array[Json] = [{ "type": Json::string("tax_data") }]
  let delivered = engine.ciba_approve(
    id,
    "demo-user",
    1000L,
    consent=true,
    acr=Some("urn:example:acr"),
    amr=["pwd", "otp"],
    session_uid=Some("sid-ciba"),
    rar~,
  )
  assert_true(delivered is Ok(PollOnly))
  // A completed request cannot be decided again.
  assert_true(
    engine.ciba_approve(id, "demo-user", 1000L, consent=true)
    is Err({ error: "invalid_request", .. }),
  )
  let tokens = engine.ciba_token(id, "demo-web").unwrap()
  guard tokens
    is {
      "id_token": String(id_token),
      "access_token": String(access),
      "authorization_details": Array(details),
      ..
    } else {
    fail("expected CIBA tokens")
  }
  assert_eq(details.length(), 1)
  guard @json.parse(id_token)
    is {
      "sub": String("demo-user"),
      "acr": String("urn:example:acr"),
      "amr": Array(amr),
      "auth_time": Number(auth_time, ..),
      ..
    } else {
    fail("expected the CIBA result in the ID Token")
  }
  assert_eq(amr.length(), 2)
  assert_eq(amr[0], Json::string("pwd"))
  assert_eq(amr[1], Json::string("otp"))
  assert_eq(auth_time.to_int64(), 1000L)
  let access_entity = engine.find_access_token(access).unwrap()
  assert_eq(access_entity.auth_time, 1000L)
  assert_eq(access_entity.sid, Some("sid-ciba"))
  // A denied result answers the poll with access_denied.
  let denied_id = ciba_start(engine, "openid")
  assert_true(
    engine.ciba_approve(denied_id, "demo-user", 1000L, consent=false)
    is Ok(PollOnly),
  )
  assert_true(
    engine.ciba_token(denied_id, "demo-web")
    is Err({ error: "access_denied", .. }),
  )
}

///|
/// Upstream `test/configuration/interaction_url.test.js` (`pathFor` and the
/// interaction URL) and `lib/provider.js#urlFor` / `lib/helpers/defaults.js`
/// endpoint names.
test "migrated upstream: api urlFor and pathFor cover the route names and cookies" {
  let p = Provider::new(
    "https://id.example.com",
    [demo_client()],
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  // pathFor('authorization') === '/auth' and interaction URL /interaction/:uid.
  assert_eq(p.path_for("authorization"), Some("/auth"))
  assert_eq(
    p.path_for("interaction", uid=Some("foobar")),
    Some("/interaction/foobar"),
  )
  assert_eq(
    p.url_for("interaction", uid=Some("foobar")),
    Some("https://id.example.com/interaction/foobar"),
  )
  // Upstream throws for an unknown name; this port answers None.
  assert_eq(p.path_for("foobar"), None)
  assert_eq(p.path_for("interaction"), None)
  assert_eq(p.path_for("abort"), None)
  // Every endpoint name resolves to the upstream default route.
  let routes : Array[(String, String)] = [
    ("authorize", "/auth"),
    ("token", "/token"),
    ("userinfo", "/me"),
    ("jwks", "/jwks"),
    ("registration", "/reg"),
    ("revocation", "/token/revocation"),
    ("token_revocation", "/token/revocation"),
    ("introspection", "/token/introspection"),
    ("token_introspection", "/token/introspection"),
    ("end_session", "/session/end"),
    ("end_session_confirm", "/session/end/confirm"),
    ("end_session_success", "/session/end/success"),
    ("device_authorization", "/device/auth"),
    ("code_verification", "/device"),
    ("device_resume", "/device"),
    ("backchannel_authentication", "/backchannel"),
    ("pushed_authorization_request", "/request"),
    ("credential", "/credential"),
    ("challenge", "/challenge"),
  ]
  for (name, path) in routes {
    assert_eq(p.path_for(name), Some(path))
    assert_eq(p.url_for(name), Some("https://id.example.com" + path))
  }
  assert_eq(
    p.path_for("abort", uid=Some("abc")),
    Some("/interaction/abc/abort"),
  )
  assert_eq(p.path_for("resume", uid=Some("abc")), Some("/auth/abc"))
  assert_eq(p.cookie_name("session"), Some("_session"))
  assert_eq(p.cookie_name("interaction"), Some("_interaction"))
  assert_eq(p.cookie_name("resume"), Some("_interaction_resume"))
  assert_eq(p.cookie_name("other"), None)
  // A configured Routes table changes both pathFor and urlFor.
  let routes = Routes::new(token=Some("/oauth/token")).unwrap()
  let remapped = Provider::new(
    "https://id.example.com",
    [demo_client()],
    routes~,
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  assert_eq(remapped.path_for("token"), Some("/oauth/token"))
  assert_eq(
    remapped.url_for("token"),
    Some("https://id.example.com/oauth/token"),
  )
  assert_eq(remapped.path_for("userinfo"), Some("/me"))
}

///|
/// Upstream `test/helpers/model_api.test.js` (model find/consume/destroy over the
/// adapter) and `lib/models/*` entity views exposed by the provider getters.
test "migrated upstream: api entities view issued tokens, codes, grants and clients" {
  let engine = test_engine(Ref(1000L))
  let code = issue_refreshable_code(engine)
  let code_entity = engine.find_authorization_code(code).unwrap()
  assert_eq(code_entity.client_id, "demo-web")
  assert_eq(code_entity.subject, "demo-user")
  assert_eq(code_entity.redirect_uri, "http://127.0.0.1:8080/callback")
  assert_eq(code_entity.scopes, ["openid", "profile", "offline_access"])
  assert_true(code_entity.expires > 1000L)
  let tokens = engine
    .exchange(code, "demo-web", valid_request().redirect_uri, verifier)
    .unwrap()
  guard tokens
    is { "access_token": String(access), "refresh_token": String(refresh), .. } else {
    fail("expected access and refresh tokens")
  }
  // The consumed code is no longer an entity.
  assert_true(engine.find_authorization_code(code) is None)
  let access_entity = engine.find_access_token(access).unwrap()
  assert_eq(access_entity.client_id, "demo-web")
  assert_eq(access_entity.subject, "demo-user")
  assert_eq(access_entity.scopes, ["openid", "profile", "offline_access"])
  assert_true(access_entity.expires > 1000L)
  let refresh_entity = engine.find_refresh_token(refresh).unwrap()
  assert_eq(refresh_entity.client_id, "demo-web")
  assert_eq(refresh_entity.subject, "demo-user")
  assert_false(refresh_entity.used)
  let grant_entity = engine.find_grant(refresh_entity.family).unwrap()
  assert_eq(grant_entity.id, refresh_entity.family)
  assert_eq(grant_entity.client_id, "demo-web")
  assert_eq(grant_entity.subject, "demo-user")
  assert_eq(grant_entity.scopes, ["openid", "profile", "offline_access"])
  // list_grants returns the live grant families, sorted by id.
  let grants = engine.list_grants()
  assert_eq(grants.length(), 1)
  assert_eq(grants[0].id, grant_entity.id)
  // Unknown records are simply absent, never fabricated.
  assert_true(engine.find_access_token("missing") is None)
  assert_true(engine.find_authorization_code("missing") is None)
  assert_true(engine.find_refresh_token("missing") is None)
  assert_true(engine.find_grant("missing") is None)
  // Client lookups use the provider registry.
  assert_true(Provider::find_client(engine.provider, "demo-web") is Some(_))
  assert_true(Client::find(engine.provider, "demo-web") is Some(_))
  assert_true(Provider::find_client(engine.provider, "missing") is None)
  // Revoking the grant destroys every entity of the family.
  assert_true(engine.revoke_grant(grant_entity.id))
  assert_false(engine.revoke_grant(grant_entity.id))
  assert_true(engine.find_grant(grant_entity.id) is None)
  assert_true(engine.find_access_token(access) is None)
  assert_true(engine.find_refresh_token(refresh) is None)
  assert_eq(engine.list_grants().length(), 0)
}

///|
/// Upstream `types/events.js` and `lib/provider.js#on` / `#emit`: listeners
/// registered through `provider.on` receive JSON payloads, several listeners
/// for one event all run, `off` removes them, and the observe port receives
/// the event names.
test "migrated upstream: api events deliver provider listeners with JSON payloads" {
  let p = provider()
  let observed : Array[String] = []
  let received : Array[Json] = []
  let listener_count = Ref(0)
  let chained = p
    .on("token.issued", payload => {
      received.push(payload)
      listener_count.val += 1
    })
    .on("token.issued", _ => listener_count.val += 1)
  ignore(chained)
  let other = Ref(0)
  ignore(p.on("session.destroyed", _ => other.val += 1))
  let count = Ref(0)
  let engine = AuthorizationServer::new(
    p,
    accounts=test_accounts(),
    clock=() => 1000L,
    random=() => {
      count.val += 1
      "mirror-events-" + count.val.to_string()
    },
    sign=claims => claims.stringify(),
    observe=Some(event => observed.push(event)),
  )
  let session = engine.open_session("demo-user")
  let code = issue_refreshable_code(engine)
  ignore(
    engine
    .exchange(code, "demo-web", valid_request().redirect_uri, verifier)
    .unwrap(),
  )
  assert_eq(listener_count.val, 2)
  assert_eq(other.val, 0)
  assert_eq(received.length(), 1)
  assert_true(
    received[0]
    is { "event": String("token.issued"), "client_id": String("demo-web"), .. },
  )
  // The observe port receives the string event names.
  assert_true(observed.contains("token.issued"))
  assert_true(observed.contains("session.saved"))
  // emit delivers an arbitrary payload to the listeners of that event.
  let custom : Array[Json] = []
  ignore(p.on("custom.event", payload => custom.push(payload)))
  let payload : Json = {
    "event": Json::string("custom.event"),
    "value": Json::string("ok"),
  }
  p.emit("custom.event", payload)
  assert_eq(custom.length(), 1)
  assert_true(custom[0] is { "value": String("ok"), .. })
  // off removes the listeners for one event without touching the others.
  p.off("token.issued")
  let code2 = issue_refreshable_code(engine)
  ignore(
    engine
    .exchange(code2, "demo-web", valid_request().redirect_uri, verifier)
    .unwrap(),
  )
  assert_eq(listener_count.val, 2)
  engine.close_session(session.sid)
  assert_eq(other.val, 1)
}

///|
/// Upstream `types/events.js` and `lib/models/base_model.js`: model lifecycle
/// events are named `<snake_case model>.<saved|issued|consumed|destroyed>` and
/// every payload identifies the event. This build reports the implemented
/// subset with those names.
test "migrated upstream: event model lifecycle names follow upstream types/events.js" {
  let now = Ref(1000L)
  let p = provider()
  let payloads : Array[Json] = []
  let names : Array[String] = [
    "authorization.accepted", "authorization.success", "authorization_code.saved",
    "authorization_code.consumed", "authorization_code.destroyed", "access_token.issued",
    "access_token.destroyed", "refresh_token.saved", "refresh_token.consumed", "refresh_token.destroyed",
    "grant.saved", "grant.revoked", "grant.destroyed", "device_code.saved", "device_code.consumed",
    "device_code.destroyed", "replay_detection.saved", "interaction.started", "interaction.saved",
    "interaction.ended", "interaction.destroyed", "session.saved", "session.destroyed",
  ]
  for name in names {
    ignore(p.on(name, payload => payloads.push(payload)))
  }
  let count = Ref(0)
  let engine = AuthorizationServer::new(
    p,
    accounts=test_accounts(),
    clock=() => now.val,
    random=() => {
      count.val += 1
      "mirror-life-" + count.val.to_string()
    },
    sign=claims => claims.stringify(),
  )
  let session = engine.open_session("demo-user")
  let code = issue_refreshable_code(engine)
  let tokens = engine
    .exchange(code, "demo-web", valid_request().redirect_uri, verifier)
    .unwrap()
  guard tokens is { "refresh_token": String(refresh), .. } else {
    fail("expected a refresh token")
  }
  let rotated = engine.refresh(refresh, "demo-web").unwrap()
  guard rotated is { "refresh_token": String(next_refresh), .. } else {
    fail("expected a rotated refresh token")
  }
  ignore(engine.revoke(next_refresh, "demo-web"))
  engine.close_session(session.sid)
  // Device authorization lifecycle.
  let start = engine
    .device_authorize("demo-web", Some("openid profile"))
    .unwrap()
  guard start
    is {
      "device_code": String(device_code),
      "user_code": String(user_code),
      ..
    } else {
    fail("expected a device authorization")
  }
  ignore(
    engine
    .device_approve(user_code, "demo-user", now.val, consent=true)
    .unwrap(),
  )
  ignore(engine.device_token(device_code, "demo-web").unwrap())
  let second = engine.device_authorize("demo-web", Some("openid")).unwrap()
  guard second is { "user_code": String(second_code), .. } else {
    fail("expected a second device authorization")
  }
  now.val += 601L
  assert_true(
    engine.device_approve(second_code, "demo-user", 1000L, consent=true)
    is Err({ error: "expired_token", .. }),
  )
  // Replay detection.
  assert_true(
    p.remember_assertion(
      "demo-web",
      { jti: "life-jti", expires: now.val + 100L, },
      now.val,
    ),
  )
  // An abandoned interaction and an unused code are destroyed by cleanup.
  now.val = 1000L
  let stale_interaction = engine
    .begin(valid_request(), "browser-stale")
    .unwrap()
  ignore(issue_code(engine))
  now.val = 1000L + Ttl::default().interaction() + 1000L
  ignore(engine.authorize(valid_request(), "browser-clean", None))
  ignore(stale_interaction)
  let seen : Map[String, Int32] = Map([])
  for payload in payloads {
    if payload is { "event": String(name), .. } {
      let current = match seen.get(name) {
        Some(value) => value
        None => 0
      }
      seen[name] = current + 1
    }
  }
  for name in names {
    assert_true(seen.get(name) is Some(_))
  }
}

///|
/// Upstream `lib/shared/error_handler.js` (`<endpoint>.error` events) and
/// `types/events.js`: endpoint errors carry the event name, the OAuth error
/// fields and the client id only when one is known.
test "migrated upstream: event endpoint errors carry endpoint and error fields" {
  let p = provider()
  let captured : Array[Json] = []
  ignore(
    p
    .on("grant.error", payload => captured.push(payload))
    .on("authorization.error", payload => captured.push(payload))
    .on("introspection.error", payload => captured.push(payload)),
  )
  p.emit_endpoint_error(
    "grant",
    oauth_error("invalid_grant", "code is invalid"),
    client_id=Some("demo-web"),
  )
  p.emit_endpoint_error(
    "authorization",
    oauth_error("invalid_request", "bad request"),
  )
  p.emit_endpoint_error(
    "introspection",
    oauth_error("invalid_client", "client authentication failed"),
    client_id=Some("demo-web"),
  )
  assert_eq(captured.length(), 3)
  guard captured[0]
    is {
      "event": String("grant.error"),
      "error": String("invalid_grant"),
      "error_description": String("code is invalid"),
      "client_id": String("demo-web"),
      ..
    } else {
    fail("unexpected grant.error payload")
  }
  guard captured[1]
    is {
      "event": String("authorization.error"),
      "error": String("invalid_request"),
      "error_description": String("bad request"),
      ..
    } else {
    fail("unexpected authorization.error payload")
  }
  assert_false(captured[1].stringify().contains("client_id"))
  guard captured[2]
    is {
      "event": String("introspection.error"),
      "error": String("invalid_client"),
      "client_id": String("demo-web"),
      ..
    } else {
    fail("unexpected introspection.error payload")
  }
}

///|
/// Upstream `types/events.js` interaction/session group and
/// `lib/models/interaction.js` / `lib/models/session.js`: started, saved, ended
/// and destroyed interactions and saved/destroyed sessions reach listeners and
/// the observe counter with the identifiers the host needs.
test "migrated upstream: event interaction and session lifecycle events" {
  let now = Ref(1000L)
  let p = provider()
  let payloads : Array[Json] = []
  for
    name in [
      "interaction.started", "interaction.saved", "interaction.ended", "interaction.destroyed",
      "session.saved", "session.destroyed",
    ] {
    ignore(p.on(name, payload => payloads.push(payload)))
  }
  let counter = EventCounter::new()
  let count = Ref(0)
  let engine = AuthorizationServer::new(
    p,
    accounts=test_accounts(),
    clock=() => now.val,
    random=() => {
      count.val += 1
      "mirror-is-" + count.val.to_string()
    },
    sign=claims => claims.stringify(),
    observe=Some(event => counter.record(event)),
  )
  let session = engine.open_session("demo-user")
  assert_eq(counter.count("session.saved"), 1L)
  let id = engine.begin(valid_request(), "browser").unwrap()
  assert_eq(counter.count("interaction.started"), 1L)
  assert_eq(counter.count("interaction.saved"), 1L)
  ignore(
    engine
    .login(
      id,
      "browser",
      Some("demo-user"),
      consent=true,
      session_id=Some(session.sid),
    )
    .unwrap(),
  )
  assert_eq(counter.count("interaction.ended"), 1L)
  // An abandoned interaction is destroyed when it expires and cleanup runs.
  let stale = engine.begin(valid_request(), "browser-stale").unwrap()
  now.val += Ttl::default().interaction() + 1L
  let next_id = match
    engine.authorize(valid_request(), "browser-next", None).unwrap() {
    NeedsLogin(next_id) => next_id
    NeedsConsent(next_id) => next_id
    _ => fail("expected the next request to start an interaction")
  }
  assert_true(counter.count("interaction.destroyed") >= 1L)
  engine.close_session(session.sid)
  assert_eq(counter.count("session.destroyed"), 1L)
  let mut saw_session_saved = false
  let mut saw_session_destroyed = false
  let mut saw_started = false
  let mut saw_saved = false
  let mut saw_ended = false
  let mut saw_destroyed = false
  let first_interaction = id
  for payload in payloads {
    guard payload is { "event": String(event), .. } else { continue }
    if event == "session.saved" {
      match payload {
        { "subject": String(subject), "sid": String(sid), .. } => {
          assert_eq(subject, "demo-user")
          assert_eq(sid, session.sid)
          saw_session_saved = true
        }
        _ => fail("unexpected session.saved payload")
      }
    } else if event == "session.destroyed" {
      match payload {
        { "sid": String(sid), .. } => {
          assert_eq(sid, session.sid)
          saw_session_destroyed = true
        }
        _ => fail("unexpected session.destroyed payload")
      }
    } else if event == "interaction.started" {
      match payload {
        { "client_id": String(client_id), .. } => {
          assert_eq(client_id, "demo-web")
          saw_started = true
        }
        _ => fail("unexpected interaction.started payload")
      }
    } else if event == "interaction.saved" {
      match payload {
        {
          "client_id": String(client_id),
          "interaction_id": String(saved_id),
          ..
        } => {
          assert_eq(client_id, "demo-web")
          assert_true(
            saved_id == first_interaction ||
            saved_id == stale ||
            saved_id == next_id,
          )
          saw_saved = true
        }
        _ => fail("unexpected interaction.saved payload")
      }
    } else if event == "interaction.ended" {
      match payload {
        { "client_id": String(client_id), "subject": String(subject), .. } => {
          assert_eq(client_id, "demo-web")
          assert_eq(subject, "demo-user")
          saw_ended = true
        }
        _ => fail("unexpected interaction.ended payload")
      }
    } else if event == "interaction.destroyed" {
      match payload {
        {
          "client_id": String(client_id),
          "interaction_id": String(destroyed_id),
          ..
        } => {
          assert_eq(client_id, "demo-web")
          // BaseModel.destroy also emits for a successfully resumed interaction,
          // not just an abandoned one removed by expiry cleanup.
          assert_true(
            destroyed_id == first_interaction || destroyed_id == stale,
          )
          if destroyed_id == stale {
            saw_destroyed = true
          }
        }
        _ => fail("unexpected interaction.destroyed payload")
      }
    }
  }
  assert_true(saw_session_saved)
  assert_true(saw_session_destroyed)
  assert_true(saw_started)
  assert_true(saw_saved)
  assert_true(saw_ended)
  assert_true(saw_destroyed)
}

///|
/// Upstream `test/adapters/memory_adapter.test.js`: the adapter operations the
/// models rely on (upsert/find/consume/destroy and grant-family indexing). This
/// build exposes them through the synchronous Store port (D-024).
test "migrated upstream: api store port memory, journal and cached adapters" {
  // Memory adapter: upsert overwrites, find reads, consume takes once.
  let memory = memory_store()
  let key = store_key("AccessToken", "token")
  (memory.put)(key, { "accountId": Json::string("account") })
  assert_true(memory.has(key))
  assert_true((memory.get)(key) is Some({ "accountId": String("account"), .. }))
  (memory.put)(key, { "accountId": Json::string("account-2") })
  assert_true(
    (memory.get)(key) is Some({ "accountId": String("account-2"), .. }),
  )
  assert_true((memory.take)(key) is Some(_))
  assert_true((memory.get)(key) is None)
  assert_true((memory.take)(key) is None)
  // Grant family membership is addressed by grant:<id> keys and listed.
  (memory.put)(store_key("grant", "grant-a"), {
    "member": Json::string("token-1"),
  })
  (memory.put)(store_key("grant", "grant-b"), {
    "member": Json::string("token-2"),
  })
  assert_eq((memory.list)("grant"), [
    store_key("grant", "grant-a"),
    store_key("grant", "grant-b"),
  ])
  // The journal records upserts and deletes and replays into a fresh store.
  let (journaled, journal) = journal_store()
  (journaled.put)(key, { "n": 1 })
  (journaled.put)(store_key("grant", "g"), { "n": 2 })
  (journaled.delete)(store_key("grant", "g"))
  assert_eq(journal.length(), 3)
  let ops = journal.drain()
  assert_true(journal.is_empty())
  let replay = memory_store()
  apply_journal(replay, ops)
  assert_true(
    (replay.get)(key) is Some({ "n": Number(one, ..), .. }) && one.to_int() == 1,
  )
  assert_false(replay.has(store_key("grant", "g")))
  // A cache in front of a durable store reads through, writes both and takes
  // from both, and its listing is the union without duplicates.
  let back = memory_store()
  (back.put)(store_key("k", "a"), { "n": 1 })
  let front = memory_store()
  let cache = cached_store(front, back)
  assert_true((cache.get)(store_key("k", "a")) is Some(_))
  assert_true(front.has(store_key("k", "a")))
  (cache.put)(store_key("k", "b"), { "n": 2 })
  assert_true(back.has(store_key("k", "b")))
  assert_eq((cache.list)("k").length(), 2)
  assert_true((cache.take)(store_key("k", "a")) is Some(_))
  assert_false(front.has(store_key("k", "a")))
  assert_false(back.has(store_key("k", "a")))
}

///|
/// Upstream `test/external_signing/external_signing.test.js`: the deployment
/// signs through a host callback and the engine never holds signing keys.
/// Every JWT the engine emits goes through the callback the host supplied.
test "migrated upstream: api sign callback signs ID tokens, JARM, introspection and access tokens" {
  let client = {
    ..demo_client(),
    introspection_signed_response_alg: Some("RS256"),
  }
  let p = Provider::new(
    "https://id.example.com",
    [client],
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  let signed_id : Array[Json] = []
  let count = Ref(0)
  let engine = AuthorizationServer::new(
    p,
    accounts=test_accounts(),
    clock=() => 1000L,
    random=() => {
      count.val += 1
      "mirror-sign-" + count.val.to_string()
    },
    sign=claims => {
      signed_id.push(claims)
      "id:" + claims.stringify()
    },
  )
  let code = issue_refreshable_code(engine)
  let tokens = engine
    .exchange(code, "demo-web", valid_request().redirect_uri, verifier)
    .unwrap()
  guard tokens
    is { "access_token": String(access), "id_token": String(id_token), .. } else {
    fail("expected access and ID tokens")
  }
  assert_true(id_token.has_prefix("id:"))
  // Both the JWT access token (at+jwt) and the ID Token are signed by the host
  // callback; the ID Token carries the request nonce.
  assert_eq(signed_id.length(), 2)
  let mut saw_id_claims = false
  let mut saw_access_claims = false
  for claims in signed_id {
    if claims
      is {
        "iss": String("https://id.example.com"),
        "sub": String("demo-user"),
        "aud": String("demo-web"),
        ..
      } {
      if claims is { "nonce": String("caller-nonce"), .. } {
        saw_id_claims = true
      }
      if claims is { "jti": String(_), "scope": String(_), .. } {
        saw_access_claims = true
      }
    }
  }
  assert_true(saw_id_claims)
  assert_true(saw_access_claims)
  // A dedicated signer seals the JARM authorization response.
  let signed_response : Array[Json] = []
  engine.set_response_signer(claims => {
    signed_response.push(claims)
    "resp:" + claims.stringify()
  })
  let id = engine
    .begin({ ..valid_request(), response_mode: Some("query.jwt"), }, "browser")
    .unwrap()
  let response = engine
    .login(id, "browser", Some("demo-user"), consent=true)
    .unwrap()
  assert_true(response.parameter("response").unwrap().has_prefix("resp:"))
  assert_eq(signed_response.length(), 1)
  // The introspection answer uses the dedicated introspection signer.
  let signed_introspection : Array[Json] = []
  engine.set_introspection_signer(claims => {
    signed_introspection.push(claims)
    "intro:" + claims.stringify()
  })
  let introspected = match engine.introspect_for(access, "demo-web") {
    Signed(jwt) => jwt
    Plain(_) => fail("expected a signed introspection response")
  }
  assert_true(introspected.has_prefix("intro:"))
  assert_eq(signed_introspection.length(), 1)
  assert_true(
    signed_introspection[0]
    is {
      "iss": String("https://id.example.com"),
      "aud": String("demo-web"),
      "token_introspection": Object(_),
      ..
    },
  )
  // JWT access tokens use the dedicated access token signer.
  engine.set_access_token_signer(claims => "at:" + claims.stringify())
  let code2 = issue_refreshable_code(engine)
  let tokens2 = engine
    .exchange(code2, "demo-web", valid_request().redirect_uri, verifier)
    .unwrap()
  guard tokens2 is { "access_token": String(access2), .. } else {
    fail("expected a second access token")
  }
  assert_true(access2.has_prefix("at:"))
}

///|
/// Upstream `test/configuration/account_find_by_id.test.js` (the default
/// account resolves with claims containing `sub`) and
/// `test/helpers/account_claims.test.js` (claims are filtered by the granted
/// scopes without mutating the account).
test "migrated upstream: api accounts adapter resolves accounts and claims" {
  let record = hash_password(
    "correct horse",
    b"0123456789abcdef",
    iterations=10_000,
  )
  let store = AccountStore::new([
    {
      subject: "account-1",
      username: "user1",
      password_hash: record,
      name: None,
      email: None,
      email_verified: false,
    },
  ]).unwrap()
  assert_eq(store.length(), 1)
  // findAccount('id') resolves to an account with accountId and claims { sub }.
  let account = store.account("account-1").unwrap()
  assert_eq(account.subject, "account-1")
  let minimal = store.claims("account-1", ["openid"]).unwrap()
  assert_eq(minimal.length(), 1)
  assert_eq(minimal.get("sub"), Some(Json::string("account-1")))
  // Missing profile data is omitted rather than invented.
  let full = store.claims("account-1", ["openid", "profile", "email"]).unwrap()
  assert_eq(full.length(), 1)
  assert_eq(full.get("sub"), Some(Json::string("account-1")))
  let all = store.all_claims("account-1").unwrap()
  assert_eq(all.get("sub"), Some(Json::string("account-1")))
  assert_eq(all.get("email_verified"), Some(Json::boolean(false)))
  assert_false(all.contains("name"))
  assert_false(all.contains("email"))
  // Unknown subjects and wrong passwords resolve to nothing.
  assert_true(store.account("missing") is None)
  assert_true(store.claims("missing", ["openid"]) is None)
  assert_true(store.all_claims("missing") is None)
  assert_true(store.authenticate("user1", "correct horse") is Some(_))
  assert_true(store.authenticate("user1", "wrong password") is None)
  assert_true(store.authenticate("missing", "correct horse") is None)
  // Granted scopes release the account's profile and email claims.
  let store2 = AccountStore::new([
    {
      subject: "account-2",
      username: "user2",
      password_hash: hash_password(
        "password",
        b"0123456789abcdef",
        iterations=10_000,
      ),
      name: Some("User Two"),
      email: Some("two@example.test"),
      email_verified: true,
    },
  ]).unwrap()
  guard store2.claims("account-2", ["openid", "profile", "email"])
    is Some(claims) else {
    fail("expected claims for the known subject")
  }
  assert_eq(claims.get("name"), Some(Json::string("User Two")))
  assert_eq(claims.get("email"), Some(Json::string("two@example.test")))
  assert_eq(claims.get("email_verified"), Some(Json::boolean(true)))
  let openid_only = store2.claims("account-2", ["openid"]).unwrap()
  assert_eq(openid_only.length(), 1)
  // Duplicate or incomplete adapter records are refused.
  assert_true(
    AccountStore::new([
      {
        subject: "same",
        username: "u1",
        password_hash: record,
        name: None,
        email: None,
        email_verified: false,
      },
      {
        subject: "same",
        username: "u2",
        password_hash: record,
        name: None,
        email: None,
        email_verified: false,
      },
    ])
    is Err(_),
  )
  assert_true(
    AccountStore::new([
      {
        subject: "",
        username: "u1",
        password_hash: record,
        name: None,
        email: None,
        email_verified: false,
      },
    ])
    is Err(_),
  )
}

///|
/// Upstream `test/openid4vci/openid4vci.test.js` ("issues c_nonce from
/// challenge endpoint") and `lib/actions/openid_credential_issuer.js`
/// (`nonce_endpoint` in the credential issuer metadata).
test "migrated upstream: challenge endpoint issues c_nonce for openid4vci" {
  let engine = vci_engine(Ref(1000L))
  let p = engine.provider
  guard p.credential_issuer_metadata() is Object(fields) else {
    fail("expected credential issuer metadata")
  }
  assert_eq(
    fields.get("nonce_endpoint"),
    Some(Json::string("https://id.example.com/challenge")),
  )
  assert_eq(
    fields.get("credential_endpoint"),
    Some(Json::string("https://id.example.com/credential")),
  )
  // The issued nonce is non-empty and buys a credential with a valid proof.
  let nonce = engine.issue_vci_nonce()
  assert_true(!nonce.is_empty())
  let record = generate_key("mirror-nonce-key", 1000L)
  let (_, access, _) = vci_start(engine)
  let proof = vci_proof(record, nonce, "https://id.example.com")
  let body : Json = {
    "credential_configuration_id": "identity",
    "proof": { "proof_type": "jwt", "jwt": proof },
  }
  let response = engine.issue_credential(access, body).unwrap()
  assert_true(
    response
    is {
      "format": String("jwt_vc_json"),
      "credential": String(_),
      "c_nonce": String(_),
      ..
    },
  )
  // The nonce is single use: a second proof replaying it is refused.
  assert_true(
    engine.issue_credential(access, body) is Err({ error: "invalid_proof", .. }),
  )
}
