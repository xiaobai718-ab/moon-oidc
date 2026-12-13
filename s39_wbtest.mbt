///|
/// S39: the interaction policy. The rules OIDC Core 3.1.2.1 asks for are data now — each
/// check that applies contributes a named reason — so a deployment can add its own rule
/// without touching the authorization endpoint.

///|
/// An engine whose only difference from the default is deterministic randomness.
fn policy_engine() -> AuthorizationServer {
  let count = Ref(0)
  AuthorizationServer::new(
    provider(),
    accounts=test_accounts(),
    clock=() => 1000L,
    random=() => {
      count.val += 1
      "s39-id-" + count.val.to_string()
    },
    sign=claims => claims.stringify(),
  )
}

///|
test "the default policy reports why an interaction is needed" {
  let engine = policy_engine()
  // Without a session both a login and a consent decision are missing, and both reasons
  // are reported rather than only the first one hit.
  let fresh = match engine.begin_session(valid_request(), "browser", None) {
    Ok(NeedsLogin(id)) => id
    _ => fail("expected a login interaction")
  }
  assert_eq(
    engine.interaction_reasons(fresh),
    Some(["no_session", "consent_required"]),
  )
  // With a session, only the consent decision is left.
  let session = engine.open_session("demo-user")
  let request = { ..valid_request(), prompt: Some("consent"), }
  let consent = match
    engine.begin_session(request, "browser", Some(session.sid)) {
    Ok(NeedsConsent(id)) => id
    _ => fail("expected a consent interaction")
  }
  assert_eq(engine.interaction_reasons(consent), Some(["consent_required"]))
  // Approving records the consent, so the same request then needs no interaction at all.
  ignore(engine.approve(consent, "browser", consent=true).unwrap())
  assert_true(
    engine.begin_session(valid_request(), "browser", Some(session.sid))
    is Ok(CodeIssued(_)),
  )
  // A finished interaction no longer reports reasons.
  assert_eq(engine.interaction_reasons(consent), None)
}

///|
test "prompt=none turns a policy reason into an error response" {
  let engine = policy_engine()
  let request = { ..valid_request(), prompt: Some("none"), }
  let denied = match engine.begin_session(request, "browser", None) {
    Ok(Denied(response)) => response
    _ => fail("expected a denial instead of an interaction")
  }
  assert_eq(denied.parameter("error"), Some("login_required"))
  // With a session but no consent on file, the same request is a consent error.
  let session = engine.open_session("demo-user")
  let without_consent = match
    engine.begin_session(request, "browser", Some(session.sid)) {
    Ok(Denied(response)) => response
    _ => fail("expected a denial instead of a consent form")
  }
  assert_eq(without_consent.parameter("error"), Some("consent_required"))
}

///|
test "a deployment can add its own interaction check" {
  let engine = policy_engine()
  let session = engine.open_session("demo-user")
  // Approve once, so the stored consent alone would let the next request through.
  let first = match
    engine.begin_session(valid_request(), "browser", Some(session.sid)) {
    Ok(NeedsConsent(id)) => id
    _ => fail("expected a consent interaction")
  }
  ignore(engine.approve(first, "browser", consent=true).unwrap())
  assert_true(
    engine.begin_session(valid_request(), "browser", Some(session.sid))
    is Ok(CodeIssued(_)),
  )
  // A deployment rule that wants a fresh authentication on this client, on top of the
  // default checks. It reports under its own name, which is what a host renders.
  let checks = default_interaction_checks()
  checks.push({
    name: "mfa",
    applies: context => {
      if context.client_id == "demo-web" {
        Some(LoginRequired)
      } else {
        None
      }
    },
  })
  engine.set_interaction_checks(checks)
  let stepped = match
    engine.begin_session(valid_request(), "browser", Some(session.sid)) {
    Ok(NeedsLogin(id)) => id
    _ => fail("expected the deployment's own check to force a login")
  }
  assert_eq(engine.interaction_reasons(stepped), Some(["mfa"]))
  // And the reason is only a prompt: completing the login still finishes the request.
  let issued = match
    engine.login(stepped, "browser", Some("demo-user"), consent=true) {
    Ok(response) => response.parameter("code")
    Err(_) => None
  }
  assert_true(issued is Some(_))
}
