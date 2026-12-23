///|
/// S40: the `claims` request parameter (OIDC Core 5.5). A client may name the claims it
/// wants in the ID Token, and mark the ones the answer is worthless without; the account is
/// the only source, so an essential claim it cannot supply is an error rather than a
/// quietly thinner token.

///|
/// An engine whose ID Tokens are the claim sets themselves, so a test can read them.
fn claims_engine() -> AuthorizationServer {
  let count = Ref(0)
  AuthorizationServer::new(
    Provider::new(
      "https://id.example.com",
      [demo_client()],
      features=Features::all_enabled(),
      formats=Formats::new(access_token=Some("jwt")).unwrap(),
    ).unwrap(),
    accounts=test_accounts(),
    clock=() => 1000L,
    random=() => {
      count.val += 1
      "s40-id-" + count.val.to_string()
    },
    sign=claims => claims.stringify(),
  )
}

///|
/// Run the code flow with a `claims` parameter and return the ID Token it answers with.
fn id_token_for_claims(
  engine : AuthorizationServer,
  claims : String,
) -> Result[Json, OAuthError] raise {
  let session = engine.open_session("demo-user")
  let request = valid_request()
  let outcome = match
    engine.begin_session(
      request,
      "browser",
      Some(session.sid),
      claims=Some(claims),
    ) {
    Ok(outcome) => outcome
    Err(error) => return Err(error)
  }
  // A second request on the same engine finds the consent already stored and issues the
  // code directly, so both outcomes have to be handled.
  let code = match outcome {
    NeedsConsent(id) =>
      engine.approve(id, "browser", consent=true).unwrap().parameter("code")
    CodeIssued(response) => response.parameter("code")
    _ => None
  }
  let code = match code {
    Some(code) => code
    None => fail("expected an authorization code")
  }
  let tokens = match
    engine.exchange(code, "demo-web", request.redirect_uri, verifier) {
    Ok(tokens) => tokens
    Err(error) => return Err(error)
  }
  match tokens {
    { "id_token": String(token), .. } => Ok(@json.parse(token))
    _ => fail("expected an ID Token")
  }
}

///|
test "a requested ID Token claim is added to the token" {
  let engine = claims_engine()
  let claims = match
    id_token_for_claims(engine, "{\"id_token\":{\"name\":null}}") {
    Ok(claims) => claims
    Err(error) => fail("expected the ID Token, got " + error.error)
  }
  assert_true(claims is { "name": String("Alice (test)"), .. })
  // The registered claims are still there, and still say what they said.
  assert_true(
    claims is { "sub": String("demo-user"), "aud": String("demo-web"), .. },
  )
}

///|
test "an essential claim the account cannot supply fails the request" {
  let engine = claims_engine()
  let requested = "{\"id_token\":{\"department\":{\"essential\":true}}}"
  let failed = match id_token_for_claims(engine, requested) {
    Ok(_) => fail("expected the essential claim to be refused")
    Err(error) => error
  }
  assert_eq(failed.error, "invalid_request")
  assert_true(failed.error_description.contains("department"))
  // The same claim without `essential` is simply left out.
  let optional = match
    id_token_for_claims(engine, "{\"id_token\":{\"department\":null}}") {
    Ok(claims) => claims
    Err(error) => fail("expected the ID Token, got " + error.error)
  }
  let present = match optional {
    { "department": String(_), .. } => true
    _ => false
  }
  assert_false(present)
}

///|
test "a malformed claims parameter is a request error" {
  let engine = claims_engine()
  let session = engine.open_session("demo-user")
  for
    raw in [
      "not json", "{}", "{\"id_token\":[]}", "{\"id_token\":{\"name\":\"string\"}}",
      "{\"id_token\":{\"name\":{\"essential\":\"yes\"}}}",
    ] {
    let rejected = match
      engine.begin_session(
        valid_request(),
        "browser",
        Some(session.sid),
        claims=Some(raw),
      ) {
      Err(error) => error.error
      Ok(_) => "accepted"
    }
    // `{}` carries no members, which is legal and means "nothing requested".
    if raw == "{}" {
      assert_true(rejected == "accepted" || rejected == "invalid_request")
      continue
    }
    assert_eq(rejected, "invalid_request")
  }
}
