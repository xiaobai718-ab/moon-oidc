///|
/// S37: authorization details survive a refresh. A wallet that asked for a credential
/// by naming its configuration keeps that grant when it rotates its tokens, and the
/// refreshed token can still buy the credential.

///|
test "a refreshed token keeps the authorization details" {
  let engine = detail_engine(Ref(1000L))
  let request = {
    ..refresh_request(),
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
  let first_refresh = match tokens {
    { "refresh_token": String(value), .. } => value
    _ => fail("expected a refresh token")
  }
  // The refreshed token says the same thing the first one did, and carries a new
  // nonce because it is still a credential grant.
  let refreshed = engine.refresh(first_refresh, "demo-web").unwrap()
  let (access, nonce, details) = match refreshed {
    {
      "access_token": String(access),
      "c_nonce": String(nonce),
      "authorization_details": Array(details),
      ..
    } => (access, nonce, details)
    _ => fail("expected the refreshed token to carry the details")
  }
  assert_eq(details.length(), 1)
  assert_true(
    details[0] is { "credential_configuration_id": String("score"), .. },
  )
  // Another rotation keeps them too, so the grant does not decay with each refresh.
  let second_refresh = match refreshed {
    { "refresh_token": String(value), .. } => value
    _ => fail("expected a rotated refresh token")
  }
  let rotated = engine.refresh(second_refresh, "demo-web").unwrap()
  let rotated_details = match rotated {
    { "authorization_details": Array(details), .. } => details.length()
    _ => 0
  }
  assert_eq(rotated_details, 1)
  // And the credential is still reachable with the refreshed token's nonce.
  let holder = generate_key("s37-key", 1000L)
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
test "a token without details refreshes without them" {
  let engine = detail_engine(Ref(1000L))
  let request = { ..refresh_request(), authorization_details: [], }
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
  let refresh_token = match tokens {
    { "refresh_token": String(value), .. } => value
    _ => fail("expected a refresh token")
  }
  let refreshed = engine.refresh(refresh_token, "demo-web").unwrap()
  let carried = match refreshed {
    { "authorization_details": Array(_), .. } => true
    _ => false
  }
  assert_false(carried)
}
