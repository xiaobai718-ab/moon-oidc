///|
/// S36: RFC 9396 authorization details, as OID4VCI uses them. A wallet may ask for a
/// credential by naming its configuration instead of relying on a scope; the issuer
/// validates the request, echoes what it granted with the token, and the credential
/// endpoint accepts the detail as a grant.

///|
/// An `openid_credential` detail for one configuration.
fn credential_detail(configuration : String) -> Json {
  {
    "type": Json::string("openid_credential"),
    "credential_configuration_id": Json::string(configuration),
    "locations": Json::array([Json::string("https://id.example.com")]),
  }
}

///|
/// An engine whose only credential is granted by a scope the request never asks for,
/// so anything that works here works through the authorization details alone.
fn detail_engine(now : Ref[Int64]) -> AuthorizationServer {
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
  AuthorizationServer::new(
    provider,
    accounts=test_accounts(),
    clock=() => now.val,
    random=() => {
      count.val += 1
      "s36-id-" + count.val.to_string()
    },
    sign=claims => claims.stringify(),
  )
}

///|
test "an authorization detail grants a credential its scope would not" {
  let engine = detail_engine(Ref(1000L))
  let request = {
    ..valid_request(),
    authorization_details: [credential_detail("score")],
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
  let tokens = engine
    .exchange(code, "demo-web", request.redirect_uri, verifier)
    .unwrap()
  // The token says what it was granted, and carries a nonce because a grant that
  // names a credential configuration is a credential grant.
  let (access, nonce, details) = match tokens {
    {
      "access_token": String(access),
      "c_nonce": String(nonce),
      "authorization_details": Array(details),
      ..
    } => (access, nonce, details)
    _ => fail("expected the token response to carry the details")
  }
  assert_eq(details.length(), 1)
  assert_true(
    details[0] is { "credential_configuration_id": String("score"), .. },
  )
  // The scope the token holds does not include `credit_score`; the detail does.
  let holder = generate_key("s36-key", 1000L)
  let issued = engine
    .issue_credential(access, {
      "credential_configuration_id": "score",
      "proof": {
        "proof_type": "jwt",
        "jwt": vci_proof(holder, nonce, "https://id.example.com"),
      },
    })
    .unwrap()
  assert_true(issued is { "format": String(_), .. })
}

///|
test "an authorization detail is checked before anything is granted" {
  let engine = detail_engine(Ref(1000L))
  // An unknown type, an unknown configuration and a detail without a configuration
  // are each refused as an authorization-details error, not silently ignored.
  let cases : Array[Json] = [
    {
      "type": Json::string("payment_initiation"),
      "credential_configuration_id": Json::string("score"),
    },
    credential_detail("passport"),
    { "type": Json::string("openid_credential") },
  ]
  for detail in cases {
    let request = { ..valid_request(), authorization_details: [detail], }
    let rejected = match engine.begin(request, "browser") {
      Ok(_) => ""
      Err(error) => error.error
    }
    assert_eq(rejected, "invalid_authorization_details")
  }
  // Without the detail, the same credential is out of reach of this token's scope.
  let plain = { ..valid_request(), authorization_details: [], }
  let session = engine.open_session("demo-user")
  let outcome = engine
    .begin_session(plain, "browser", Some(session.sid))
    .unwrap()
  let id = match outcome {
    NeedsConsent(id) => id
    _ => fail("expected a consent interaction")
  }
  let response = engine.approve(id, "browser", consent=true).unwrap()
  let code = response.parameter("code").unwrap()
  let tokens = engine
    .exchange(code, "demo-web", plain.redirect_uri, verifier)
    .unwrap()
  let access = match tokens {
    { "access_token": String(access), .. } => access
    _ => fail("expected an access token")
  }
  // No credential configuration is granted by these scopes, so no nonce is offered.
  let offered = match tokens {
    { "c_nonce": String(_), .. } => true
    _ => false
  }
  assert_false(offered)
  assert_true(
    engine.issue_credential(access, {
      "credential_configuration_id": "score",
      "proof": { "proof_type": "jwt", "jwt": "not-a-proof" },
    })
    is Err({ error: "insufficient_scope", .. }),
  )
}
