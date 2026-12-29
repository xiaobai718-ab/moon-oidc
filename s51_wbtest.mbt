///|
test "discovery publishes upstream boolean and endpoint-auth members" {
  let provider = provider()
  guard provider.metadata() is Object(fields) else { fail("expected metadata") }
  assert_true(fields["claims_parameter_supported"] is True)
  assert_true(fields["authorization_response_iss_parameter_supported"] is True)
  assert_true(fields["request_parameter_supported"] is True)
  assert_true(fields["request_uri_parameter_supported"] is False)
  assert_false(fields.contains("require_pushed_authorization_requests"))
  assert_false(fields.contains("revocation_endpoint_auth_methods_supported"))
  assert_false(fields.contains("introspection_endpoint_auth_methods_supported"))
  assert_true(fields["backchannel_logout_supported"] is True)
  assert_true(fields["backchannel_logout_session_supported"] is True)
  // Upstream discovery.js: ['form_post', 'fragment', 'query'], then the
  // web_message alias, then the jwt response modes.
  assert_eq(fields["response_modes_supported"], [
    "form_post", "fragment", "query", "web_message", "jwt", "query.jwt", "fragment.jwt",
    "form_post.jwt", "web_message.jwt",
  ])
  // The default clientAuthMethods include the JWT methods, so the algorithm
  // member is published from the default enabledJWA list.
  assert_eq(
    fields["token_endpoint_auth_signing_alg_values_supported"],
    Json::array(
      ["HS256", "RS256", "PS256", "ES256", "Ed25519", "EdDSA"].map(Json::string),
    ),
  )
}

///|
test "disabled backchannel logout leaves discovery and refuses logout tokens" {
  let features = Features::new(
    base=Features::all_enabled(),
    backchannel_logout=Some(false),
  ).unwrap()
  let provider = Provider::new(
    "https://id.example.com",
    [demo_client()],
    features~,
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  guard provider.metadata() is Object(fields) else { fail("expected metadata") }
  assert_false(fields.contains("backchannel_logout_supported"))
  assert_false(fields.contains("backchannel_logout_session_supported"))
  // The core boolean members stay.
  assert_true(fields["claims_parameter_supported"] is True)
  assert_true(fields["authorization_response_iss_parameter_supported"] is True)
  let engine = AuthorizationServer::new(
    provider,
    accounts=test_accounts(),
    clock=() => 1000L,
    random=() => "s51-id",
    sign=claims => claims.stringify(),
  )
  let session = engine.open_session("demo-user")
  assert_true(
    engine.logout_token("demo-web", session.sid, "demo-user")
    is Err({ error: "invalid_request", .. }),
  )
}
