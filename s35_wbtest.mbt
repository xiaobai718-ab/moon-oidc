///|
/// S35: observability. The engine reports the decisions it makes through one port;
/// the host counts them and exposes the count. What is tested here is that the events
/// fire exactly where the protocol decides something, and that the rendering an
/// operator reads is well-formed.

///|
test "a counter renders a JSON snapshot and prometheus text" {
  let counter = EventCounter::new()
  counter.record("token.issued")
  counter.record("token.issued")
  counter.record("credential.issued")
  assert_eq(counter.count("token.issued"), 2L)
  assert_eq(counter.count("never.happened"), 0L)
  assert_eq(counter.total(), 3L)
  let snapshot = counter.snapshot()
  guard snapshot is { "token.issued": Number(two, ..), .. } else {
    fail("expected the counter in the snapshot")
  }
  assert_eq(two.to_int(), 2)
  let text = counter.prometheus()
  assert_true(text.has_prefix("# HELP moon_oidc_events_total"))
  assert_true(text.contains("# TYPE moon_oidc_events_total counter"))
  assert_true(
    text.contains("moon_oidc_events_total{event=\"token.issued\"} 2\n"),
  )
  assert_true(
    text.contains("moon_oidc_events_total{event=\"credential.issued\"} 1\n"),
  )
}

///|
test "a code flow reports the token and the refresh it issued" {
  let count = Ref(0)
  let events = EventCounter::new()
  let provider = Provider::new(
    "https://id.example.com",
    [demo_client()],
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  let engine = AuthorizationServer::new(
    provider,
    accounts=test_accounts(),
    clock=() => 1000L,
    random=() => {
      count.val += 1
      "s35-id-" + count.val.to_string()
    },
    sign=claims => claims.stringify(),
    observe=Some(event => events.record(event)),
  )
  let session = engine.open_session("demo-user")
  let request = refresh_request()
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
  assert_eq(events.count("token.issued"), 1L)
  let refresh_token = match tokens {
    { "refresh_token": String(value), .. } => value
    _ => fail("expected a refresh token")
  }
  ignore(engine.refresh(refresh_token, "demo-web").unwrap())
  assert_eq(events.count("refresh.issued"), 1L)
  // Nothing is counted for events that did not happen.
  assert_eq(events.count("credential.issued"), 0L)
}

///|
test "credential issuance, deferral and polling are counted" {
  let count = Ref(0)
  let events = EventCounter::new()
  let provider = Provider::new(
    "https://id.example.com",
    [demo_client()],
    credentials=[
      {
        id: "identity",
        vct: "https://id.example.com/credential/identity",
        scope: "openid",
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
      "s35-vci-" + count.val.to_string()
    },
    sign=claims => claims.stringify(),
    observe=Some(event => events.record(event)),
  )
  let holder = generate_key("s35-key", 1000L)
  // One immediate issuance.
  let (_, access, nonce) = vci_start(engine)
  ignore(
    engine
    .issue_credential(access, {
      "credential_configuration_id": "identity",
      "proof": {
        "proof_type": "jwt",
        "jwt": vci_proof(holder, nonce, "https://id.example.com"),
      },
    })
    .unwrap(),
  )
  assert_eq(events.count("credential.issued"), 1L)
  // One deferred issuance, polled once while pending and once after release.
  let (_, deferred_access, deferred_nonce) = vci_start(engine)
  let accepted = engine
    .defer_credential(deferred_access, {
      "credential_configuration_id": "identity",
      "proof": {
        "proof_type": "jwt",
        "jwt": vci_proof(holder, deferred_nonce, "https://id.example.com"),
      },
    })
    .unwrap()
  assert_eq(events.count("credential.deferred"), 1L)
  let transaction_id = match accepted {
    { "transaction_id": String(id), .. } => id
    _ => fail("expected a transaction")
  }
  assert_true(
    engine.deferred_credential(deferred_access, transaction_id)
    is Ok(Pending(_)),
  )
  assert_eq(events.count("credential.pending"), 1L)
  assert_true(engine.release_deferred(transaction_id))
  assert_true(
    engine.deferred_credential(deferred_access, transaction_id) is Ok(Ready(_)),
  )
  assert_eq(events.count("credential.issued"), 2L)
}
