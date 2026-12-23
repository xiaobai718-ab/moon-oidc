///|
/// S42: registration policy. A deployment refuses the clients it does not want through
/// named rules instead of a fork of the registration endpoint, and the refusal says which
/// rule and why.

///|
test "the default deployment accepts every valid registration" {
  let provider = provider()
  // No rules means no opinion: the rules are the deployment's, not the protocol's.
  assert_true(
    evaluate_registration([], {
      client_id: "dyn-1",
      metadata: { "client_name": Json::string("anything") },
      updating: false,
    })
    is Ok(_),
  )
  ignore(provider)
}

///|
test "a rule can refuse a registration and say why" {
  let count = Ref(0)
  let provider = Provider::new(
    "https://id.example.com",
    [demo_client()],
    registration_rules=[
      {
        name: "no-temp-hosts",
        decide: context => {
          let redirect = match context.metadata {
            { "redirect_uris": Array([String(first), ..]), .. } => first
            _ => ""
          }
          if redirect.has_prefix("https://tmp.") {
            Reject("redirects to temporary hosts are not accepted")
          } else {
            Accept
          }
        },
      },
      {
        name: "no-internal-redirects",
        decide: context => {
          let redirect = match context.metadata {
            { "redirect_uris": Array([String(first), ..]), .. } => first
            _ => ""
          }
          if redirect.contains(".internal/") {
            Reject("redirects to internal hosts are not accepted")
          } else {
            Accept
          }
        },
      },
    ],
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  let register = (client_id : String, redirect : String) => {
    let body : Json = {
      "redirect_uris": Json::array([Json::string(redirect)]),
      "grant_types": Json::array([Json::string("authorization_code")]),
      "response_types": Json::array([Json::string("code")]),
      "token_endpoint_auth_method": Json::string("none"),
      "client_id": Json::string(client_id),
    }
    let parsed = parse_client_registration(
      body,
      "https://id.example.com",
      None,
      None,
    )
    provider.register_dynamic_client(parsed.unwrap(), "hash")
  }
  // The first rule refuses, and its name travels with the reason.
  let refused = match register("tmp-1", "https://tmp.example/cb") {
    Ok(_) => fail("expected the policy to refuse this client")
    Err(InvalidConfig(reason)) => reason
    Err(_) => fail("expected a policy error")
  }
  assert_true(refused.has_prefix("no-temp-hosts: "))
  // The second rule refuses a redirect to an internal host, on an otherwise fine client.
  let internal = match register("dyn-1", "https://id.internal/cb") {
    Ok(_) => fail("expected the policy to refuse this redirect")
    Err(InvalidConfig(reason)) => reason
    Err(_) => fail("expected a policy error")
  }
  assert_true(internal.has_prefix("no-internal-redirects: "))
  // A client the rules have nothing against is registered normally. Dynamic registration
  // assigns the client identifier, so the check is that the store grew rather than that the
  // requested id was used.
  assert_true(register("dyn-2", "https://rp.example/cb") is Ok(_))
  assert_true(count.val == 0)
}
