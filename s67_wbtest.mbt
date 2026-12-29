///|
/// S67: the structured interaction policy (upstream `interactions.policy`). Prompts are
/// named groups of checks; a failing prompt reports that prompt's own OAuth error, so a
/// deployment that registers its own prompt gets its own error under `prompt=none`.

///|
fn s67_policy_engine(policy : Array[InteractionPrompt]) -> AuthorizationServer {
  let count = Ref(0)
  AuthorizationServer::new(
    Provider::new(
      enabled_jwa=EnabledJwa::new(
        attest_signing=Some(["RS256", "ES256", "Ed25519", "EdDSA"]),
        dpop_signing=Some(["RS256", "PS256", "ES256", "Ed25519", "EdDSA"]),
      ).unwrap(),
      "https://id.example.com",
      [demo_client()],
      features=Features::all_enabled(),
      formats=Formats::new(access_token=Some("jwt")).unwrap(),
    ).unwrap(),
    accounts=test_accounts(),
    clock=() => 1000L,
    random=() => {
      count.val += 1
      "s67-id-" + count.val.to_string()
    },
    sign=claims => claims.stringify(),
    interaction_policy=policy,
  )
}

///|
test "the default policy groups the default checks into login and consent" {
  let policy = default_interaction_policy()
  assert_eq(policy.map(entry => entry.name), ["login", "consent"])
  assert_true(policy[0].requestable)
  assert_true(policy[1].requestable)
  assert_eq(policy[0].error(), "login_required")
  assert_eq(policy[1].error(), "consent_required")
}

///|
test "a failing prompt reports its own error" {
  let policy = default_interaction_policy()
  let context : InteractionContext = {
    client_id: "demo-web",
    scopes: ["openid", "profile"],
    prompts: [],
    max_age: None,
    session: None,
    consented: false,
    now: 1000L,
    acr: None,
    claims: None,
  }
  let decision = evaluate_policy(policy, context)
  assert_eq(decision.prompt, Some("login"))
  assert_eq(decision.error, "login_required")
  assert_true(decision.names.contains("no_session"))
}

///|
test "a deployment prompt supplies its own error under prompt=none" {
  // A policy that requires a second factor on every request, under its own name.
  let policy : Array[InteractionPrompt] = [
    InteractionPrompt::new("login", [], requestable=true),
    InteractionPrompt::new("consent", [], requestable=true),
    InteractionPrompt::new("mfa", [
      { name: "mfa_required", applies: _context => Some(LoginRequired), },
    ]),
  ]
  let engine = s67_policy_engine(policy)
  let request = { ..valid_request(), prompt: Some("none"), }
  // With no session, `prompt=none` answers through the redirect with the policy's error.
  let response = match engine.begin_session(request, "browser", None) {
    Ok(Denied(response)) => response
    _ => fail("expected a denied authorization response")
  }
  assert_eq(response.parameter("error"), Some("interaction_required"))
}

///|
test "installing a policy replaces the flat checks it groups" {
  let policy : Array[InteractionPrompt] = [
    InteractionPrompt::new("login", [], requestable=true),
    InteractionPrompt::new("consent", [], requestable=true),
    InteractionPrompt::new("mfa", [
      { name: "mfa_required", applies: _context => Some(LoginRequired), },
    ]),
  ]
  let engine = s67_policy_engine(default_interaction_policy())
  engine.set_interaction_policy(policy)
  assert_eq(engine.interaction_policy().map(entry => entry.name), [
    "login", "consent", "mfa",
  ])
  let id = match engine.begin_session(valid_request(), "browser", None) {
    Ok(NeedsLogin(id)) => id
    _ => fail("expected the deployment's mfa check to force a login")
  }
  assert_eq(engine.interaction_reasons(id), Some(["mfa_required"]))
}
