///|
/// S32: OID4VCI's authorization-code variant. A wallet runs the ordinary code flow
/// with the scope that grants a credential, and the token response carries the
/// `c_nonce` the credential endpoint expects — so `/credential` serves both variants
/// without knowing which one produced the token.

///|
/// Run the code flow for one request scope and return the token response.
fn code_flow_tokens(engine : AuthorizationServer, scope : String) -> Json raise {
  // An offline-access grant is what upstream issues a refresh token for.
  let request = {
    ..valid_request(),
    scope: scope + " offline_access",
    prompt: Some("consent"),
  }
  let session = engine.open_session("demo-user")
  let outcome = engine
    .begin_session(request, "browser", Some(session.sid))
    .unwrap()
  let id = match outcome {
    NeedsConsent(id) => id
    _ => fail("expected a consent interaction")
  }
  let response = engine.approve(id, "browser", consent=true).unwrap()
  let code = response.parameter("code").unwrap()
  engine.exchange(code, "demo-web", request.redirect_uri, verifier).unwrap()
}

///|
test "a code-flow token carries the credential nonce" {
  let engine = vci_engine(Ref(1000L))
  let tokens = code_flow_tokens(engine, "openid profile")
  let (access, refresh, nonce) = match tokens {
    {
      "access_token": String(access),
      "refresh_token": String(refresh),
      "c_nonce": String(nonce),
      ..
    } => (access, refresh, nonce)
    _ => fail("expected a credential nonce on the token response")
  }
  let record = generate_key("code-flow-key", 1000L)
  let proof = vci_proof(record, nonce, "https://id.example.com")
  // The nonce the authorization-code variant handed out buys the credential.
  let issued = engine
    .issue_credential(access, {
      "credential_configuration_id": "identity",
      "proof": { "proof_type": "jwt", "jwt": proof },
    })
    .unwrap()
  let next = match issued {
    { "c_nonce": String(next), .. } => next
    _ => fail("expected the next nonce")
  }
  assert_false(next.is_empty())
  assert_true(next != nonce)
  // That nonce is single use, exactly as in the pre-authorized variant.
  assert_true(
    engine.issue_credential(access, {
      "credential_configuration_id": "identity",
      "proof": { "proof_type": "jwt", "jwt": proof },
    })
    is Err({ error: "invalid_proof", .. }),
  )
  // A refreshed token that still grants the credential carries a fresh nonce.
  let refreshed = engine.refresh(refresh, "demo-web").unwrap()
  assert_true(refreshed is { "c_nonce": String(_), .. })
}

///|
test "a token without a credential scope carries no nonce" {
  let count = Ref(0)
  let provider = Provider::new(
    "https://id.example.com",
    [demo_client()],
    credentials=[
      {
        id: "score",
        vct: "https://id.example.com/credential/score",
        scope: "credit_score",
        claims: ["profile"],
        selective: [],
        doc_type: "",
      },
    ],
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  let engine = AuthorizationServer::new(
    provider,
    accounts=test_accounts(),
    clock=() => 1000L,
    random=() => {
      count.val += 1
      "s32-id-" + count.val.to_string()
    },
    sign=claims => claims.stringify(),
  )
  let tokens = code_flow_tokens(engine, "openid profile")
  guard tokens is Object(fields) else { fail("expected a token response") }
  assert_false(fields.contains("c_nonce"))
  assert_false(fields.contains("c_nonce_expires_in"))
  // Discovery tells the wallet which authorization server issues these credentials.
  guard provider.credential_issuer_metadata()
    is { "authorization_servers": [String(server)], .. } else {
    fail("expected the credential issuer to name its authorization server")
  }
  assert_eq(server, "https://id.example.com")
}
