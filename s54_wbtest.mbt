///|
/// S54: pairwise subject identifiers (upstream `configuration.subjectTypes`,
/// `pairwiseIdentifier`, `client_schema.js`, `helpers/sector_identifier.js`).
/// A pairwise client sees a per-sector identifier in every client-facing
/// artifact, while a public client keeps the account identifier.

///|
fn pairwise_test_identifier(subject : String, client : Client) -> String {
  subject + "@" + client.sector_identifier.unwrap_or("none")
}

///|
fn pairwise_test_client() -> Client {
  {
    ..demo_client(),
    client_id: "pair-client",
    redirect_uris: ["https://pair.example/cb"],
    scopes: ["openid", "profile", "offline_access"],
    subject_type: "pairwise",
    sector_identifier_uri: Some("https://pair.example/sector"),
    backchannel_logout_uri: Some("https://pair.example/backchannel-logout"),
    backchannel_logout_session_required: false,
  }
}

///|
fn pairwise_test_provider() -> Provider {
  Provider::new(
    "https://id.example.com",
    [demo_client(), pairwise_test_client()],
    subject_types=["public", "pairwise"],
    pairwise_identifier=Some(pairwise_test_identifier),
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
}

///|
fn pairwise_test_engine(now : Ref[Int64]) -> AuthorizationServer {
  let count = Ref(0)
  AuthorizationServer::new(
    pairwise_test_provider(),
    accounts=test_accounts(),
    clock=() => now.val,
    random=() => {
      count.val += 1
      "pairwise-id-" + count.val.to_string()
    },
    sign=claims => claims.stringify(),
  )
}

///|
fn pairwise_request() -> AuthorizationRequest {
  {
    ..valid_request(),
    client_id: "pair-client",
    redirect_uri: "https://pair.example/cb",
    scope: "openid profile offline_access",
    prompt: Some("consent"),
  }
}

///|
fn parsed_claims(token : String) -> Map[String, Json] raise {
  match (@json.parse(token) catch { _ => fail("expected JSON claims") }) {
    Object(fields) => fields
    _ => fail("expected a JSON object")
  }
}

///|
test "subjectTypes defaults to public and validates its members" {
  assert_eq(provider().subject_types(), ["public"])
  assert_eq(
    match provider().metadata() {
      Object(fields) => fields.get("subject_types_supported")
      _ => None
    },
    Some(Json::array([Json::string("public")])),
  )
  assert_true(
    Provider::new(
      "https://id.example.com",
      [],
      subject_types=[],
      features=Features::all_enabled(),
      formats=Formats::new(access_token=Some("jwt")).unwrap(),
    )
    is Err(_),
  )
  assert_true(
    Provider::new(
      "https://id.example.com",
      [],
      subject_types=["public", "foobar"],
      features=Features::all_enabled(),
      formats=Formats::new(access_token=Some("jwt")).unwrap(),
    )
    is Err(_),
  )
  // Deduplication mirrors upstream's Set-backed subjectTypes.
  let both = Provider::new(
    "https://id.example.com",
    [],
    subject_types=["pairwise", "public", "pairwise"],
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  assert_eq(both.subject_types(), ["pairwise", "public"])
  // A pairwise client needs a pairwiseIdentifier implementation.
  assert_true(
    Provider::new(
      "https://id.example.com",
      [pairwise_test_client()],
      subject_types=["public", "pairwise"],
      features=Features::all_enabled(),
      formats=Formats::new(access_token=Some("jwt")).unwrap(),
    )
    is Err(_),
  )
}

///|
test "pairwise sector identifiers derive from the URI or redirect host" {
  let client = pairwise_test_client()
  let provider = pairwise_test_provider()
  let resolved = provider.client("pair-client").unwrap()
  assert_eq(resolved.subject_type, "pairwise")
  assert_eq(resolved.sector_identifier, Some("pair.example"))
  assert_eq(resolved.sector_identifier_uri, Some("https://pair.example/sector"))
  // The callback receives the derived sector on the client it is handed.
  assert_eq(
    provider.subject_identifier(resolved, "demo-user"),
    "demo-user@pair.example",
  )
  // Without a sector_identifier_uri the first redirect URI's host (with its
  // explicit port, like URL.host) is the sector.
  let redirect_sector = Provider::new(
    "https://id.example.com",
    [{ ..client, sector_identifier_uri: None, }],
    subject_types=["public", "pairwise"],
    pairwise_identifier=Some(pairwise_test_identifier),
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  let resolved_redirect = redirect_sector.client("pair-client").unwrap()
  assert_eq(resolved_redirect.sector_identifier, Some("pair.example"))
  // A sector_identifier_uri is kept for public clients too, and multiple
  // redirect hosts require one for pairwise clients.
  let public_with_sector = Provider::new(
    "https://id.example.com",
    [
      {
        ..demo_client(),
        sector_identifier_uri: Some("https://sector.example/list"),
      },
    ],
    features=Features::all_enabled(),
    formats=Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  assert_eq(
    public_with_sector.client("demo-web").unwrap().sector_identifier,
    Some("sector.example"),
  )
  let two_hosts : Array[String] = [
    "https://one.example/cb", "https://two.example/cb",
  ]
  assert_true(
    Provider::new(
      "https://id.example.com",
      [{ ..client, redirect_uris: two_hosts, sector_identifier_uri: None, }],
      subject_types=["public", "pairwise"],
      pairwise_identifier=Some(pairwise_test_identifier),
      features=Features::all_enabled(),
      formats=Formats::new(access_token=Some("jwt")).unwrap(),
    )
    is Err(_),
  )
  assert_true(
    Provider::new(
      "https://id.example.com",
      [{ ..client, redirect_uris: two_hosts, }],
      subject_types=["public", "pairwise"],
      pairwise_identifier=Some(pairwise_test_identifier),
      features=Features::all_enabled(),
      formats=Formats::new(access_token=Some("jwt")).unwrap(),
    )
    is Ok(_),
  )
  // A non-https sector_identifier_uri is refused at configuration time.
  assert_true(
    Provider::new(
      "https://id.example.com",
      [{ ..client, sector_identifier_uri: Some("http://pair.example/sector"), }],
      subject_types=["public", "pairwise"],
      pairwise_identifier=Some(pairwise_test_identifier),
      features=Features::all_enabled(),
      formats=Formats::new(access_token=Some("jwt")).unwrap(),
    )
    is Err(_),
  )
}

///|
test "pairwise clients see their pairwise sub in every client-facing artifact" {
  let now = Ref(1000L)
  let engine = pairwise_test_engine(now)
  let id = engine.begin(pairwise_request(), "browser").unwrap()
  let authorized = engine
    .login(id, "browser", Some("demo-user"), consent=true)
    .unwrap()
  let code = authorized.parameter("code").unwrap()
  let tokens = engine
    .exchange(code, "pair-client", "https://pair.example/cb", verifier)
    .unwrap()
  let access_token = match tokens {
    { "access_token": String(value), .. } => value
    _ => fail("expected an access token")
  }
  let refresh_token = match tokens {
    { "refresh_token": String(value), .. } => value
    _ => fail("expected a refresh token")
  }
  let id_token = match tokens {
    { "id_token": String(value), .. } => value
    _ => fail("expected an ID token")
  }
  assert_eq(
    parsed_claims(id_token).get("sub"),
    Some(Json::string("demo-user@pair.example")),
  )
  assert_eq(
    parsed_claims(access_token).get("sub"),
    Some(Json::string("demo-user@pair.example")),
  )
  // UserInfo and introspection report the same pairwise identifier.
  guard engine.userinfo(access_token) is Ok(info) else {
    fail("userinfo refused the token")
  }
  guard info is Object(info_fields) else { fail("expected userinfo object") }
  assert_eq(
    info_fields.get("sub"),
    Some(Json::string("demo-user@pair.example")),
  )
  guard engine.introspect(access_token, "pair-client")
    is { "active": True, "sub": String(introspected), .. } else {
    fail("expected an active introspection answer")
  }
  assert_eq(introspected, "demo-user@pair.example")
  // Refreshing repeats the same subject in the new ID Token.
  let refreshed = engine.refresh(refresh_token, "pair-client").unwrap()
  let refreshed_id = match refreshed {
    { "id_token": String(value), .. } => value
    _ => fail("expected a refreshed ID token")
  }
  assert_eq(
    parsed_claims(refreshed_id).get("sub"),
    Some(Json::string("demo-user@pair.example")),
  )
  // Back-channel logout tokens carry the pairwise sub for that client.
  let logout = engine.logout_token("pair-client", "sid-1", "demo-user").unwrap()
  assert_eq(
    parsed_claims(logout).get("sub"),
    Some(Json::string("demo-user@pair.example")),
  )
  // The public client in the same deployment still sees the raw account id.
  let public_id = engine.begin(valid_request(), "browser").unwrap()
  let public_response = engine
    .login(public_id, "browser", Some("demo-user"), consent=true)
    .unwrap()
  let public_code = public_response.parameter("code").unwrap()
  let public_tokens = engine
    .exchange(public_code, "demo-web", valid_request().redirect_uri, verifier)
    .unwrap()
  let public_id_token = match public_tokens {
    { "id_token": String(value), .. } => value
    _ => fail("expected an ID token")
  }
  assert_eq(
    parsed_claims(public_id_token).get("sub"),
    Some(Json::string("demo-user")),
  )
}

///|
test "registration parses subject_type and validates pairwise clients" {
  let sector_docs : Map[String, String] = {
    "https://client.example/sector": "[\"https://client.example/cb\"]",
  }
  let pairwise_registration : Json = {
    "redirect_uris": ["https://client.example/cb"],
    "grant_types": ["authorization_code"],
    "response_types": ["code"],
    "token_endpoint_auth_method": "none",
    "scope": "openid profile",
    "subject_type": "pairwise",
    "sector_identifier_uri": "https://client.example/sector",
  }
  let parsed = parse_client_registration(
    pairwise_registration,
    "pairwise-registered",
    None,
    None,
    documents=sector_docs,
    subject_types=["public", "pairwise"],
  ).unwrap()
  assert_eq(parsed.client.subject_type, "pairwise")
  assert_eq(parsed.client.sector_identifier, Some("client.example"))
  guard parsed.metadata is Object(fields) else {
    fail("expected metadata object")
  }
  assert_eq(fields.get("subject_type"), Some(Json::string("pairwise")))
  assert_eq(
    fields.get("sector_identifier_uri"),
    Some(Json::string("https://client.example/sector")),
  )
  // The default subject_type follows configuration.subjectTypes.
  let plain : Json = {
    "redirect_uris": ["http://127.0.0.1:8080/callback"],
    "token_endpoint_auth_method": "none",
    "scope": "openid",
  }
  let default_public = parse_client_registration(plain, "plain", None, None, subject_types=[
    "public", "pairwise",
  ]).unwrap()
  assert_eq(default_public.client.subject_type, "public")
  let default_pairwise = parse_client_registration(
    plain,
    "plain-pair",
    None,
    None,
    subject_types=["pairwise"],
  ).unwrap()
  assert_eq(default_pairwise.client.subject_type, "pairwise")
  // A pairwise client without a supporting configuration is refused.
  assert_true(
    parse_client_registration(
      pairwise_registration,
      "pairwise-rejected",
      None,
      None,
      documents=sector_docs,
      subject_types=["public"],
    )
    is Err(_),
  )
  // Multiple redirect hosts need a sector identifier document.
  let multi_host : Json = {
    "redirect_uris": ["https://one.example/cb", "https://two.example/cb"],
    "token_endpoint_auth_method": "none",
    "scope": "openid",
    "subject_type": "pairwise",
  }
  assert_true(
    parse_client_registration(multi_host, "multi-host", None, None, subject_types=[
      "public", "pairwise",
    ])
    is Err("sector_identifier_uri is mandatory property"),
  )
  // Pairwise device clients require private_key_jwt and a sector document that
  // lists the client's jwks_uri.
  let key = generate_key("pairwise-device-key", 1000L)
  let jwks_doc : Json = {
    "keys": [{ "kty": "RSA", "kid": key.kid, "n": key.n, "e": key.e }],
  }
  let device_sector : Map[String, String] = {
    "https://client.example/sector": "[\"https://client.example/jwks\"]",
    "https://client.example/jwks": jwks_doc.stringify(),
  }
  let device_registration : Json = {
    "grant_types": ["urn:ietf:params:oauth:grant-type:device_code"],
    "response_types": [],
    "token_endpoint_auth_method": "client_secret_basic",
    "scope": "openid",
    "subject_type": "pairwise",
    "jwks_uri": "https://client.example/jwks",
    "sector_identifier_uri": "https://client.example/sector",
  }
  assert_true(
    parse_client_registration(
      device_registration,
      "pairwise-device",
      None,
      None,
      documents=device_sector,
      subject_types=["public", "pairwise"],
    )
    is Err(_),
  )
  let good_device : Json = {
    "grant_types": ["urn:ietf:params:oauth:grant-type:device_code"],
    "response_types": [],
    "token_endpoint_auth_method": "private_key_jwt",
    "scope": "openid",
    "subject_type": "pairwise",
    "jwks_uri": "https://client.example/jwks",
    "sector_identifier_uri": "https://client.example/sector",
  }
  let device_parsed = parse_client_registration(
    good_device,
    "pairwise-device",
    None,
    None,
    documents=device_sector,
    subject_types=["public", "pairwise"],
  ).unwrap()
  assert_eq(device_parsed.client.sector_identifier, Some("client.example"))
  // The sector document must list the jwks_uri of a backend-grant client.
  let missing_jwks : Map[String, String] = {
    "https://client.example/sector": "[\"https://client.example/cb\"]",
    "https://client.example/jwks": jwks_doc.stringify(),
  }
  assert_true(
    parse_client_registration(
      good_device,
      "pairwise-device",
      None,
      None,
      documents=missing_jwks,
      subject_types=["public", "pairwise"],
    )
    is Err(
      "client's jwks_uri must be included in the sector_identifier_uri response",
    ),
  )
}

///|
test "the configuration file reads subject_types and a salted pairwise identifier" {
  let text =
    #|{
    #|  "issuer": "https://id.example.com",
    #|  "subject_types": ["public", "pairwise"],
    #|  "pairwise_identifier": { "salt": "deployment-pepper" },
    #|  "clients": [
    #|    {
    #|      "client_id": "pair-one",
    #|      "token_endpoint_auth_method": "none",
    #|      "redirect_uris": ["https://one.example/cb"],
    #|      "scopes": ["openid", "profile"],
    #|      "subject_type": "pairwise"
    #|    },
    #|    {
    #|      "client_id": "pair-two",
    #|      "token_endpoint_auth_method": "none",
    #|      "redirect_uris": ["https://two.example/cb"],
    #|      "scopes": ["openid"],
    #|      "subject_type": "pairwise"
    #|    },
    #|    {
    #|      "client_id": "plain",
    #|      "token_endpoint_auth_method": "none",
    #|      "redirect_uris": ["https://plain.example/cb"],
    #|      "scopes": ["openid"]
    #|    }
    #|  ],
    #|  "users": []
    #|}
  let config = load_config(text, None).unwrap()
  let provider = config.provider()
  assert_eq(provider.subject_types(), ["public", "pairwise"])
  assert_true(provider.pairwise_identifier() is Some(_))
  let one = provider.client("pair-one").unwrap()
  let two = provider.client("pair-two").unwrap()
  assert_eq(one.subject_type, "pairwise")
  assert_eq(one.sector_identifier, Some("one.example"))
  assert_eq(provider.client("plain").unwrap().subject_type, "public")
  let sub_one = provider.subject_identifier(one, "demo-user")
  let sub_two = provider.subject_identifier(two, "demo-user")
  assert_true(sub_one != "demo-user")
  assert_true(sub_one != sub_two)
  assert_eq(sub_one.length(), 64)
  assert_true(
    sub_one.iter().all(c => (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')),
  )
  // The same implementation is stable across calls.
  assert_eq(sub_one, provider.subject_identifier(one, "demo-user"))
  // When pairwise is the only supported type it becomes the client default.
  let pairwise_only_text =
    #|{
    #|  "issuer": "https://id.example.com",
    #|  "subject_types": ["pairwise"],
    #|  "pairwise_identifier": { "salt": "pepper" },
    #|  "clients": [
    #|    { "client_id": "pw", "token_endpoint_auth_method": "none", "redirect_uris": ["https://pw.example/cb"], "scopes": ["openid"] }
    #|  ],
    #|  "users": []
    #|}
  let pairwise_only = load_config(pairwise_only_text, None).unwrap()
  assert_eq(
    pairwise_only.provider().client("pw").unwrap().subject_type,
    "pairwise",
  )
  // A pairwise client without a configured identifier is refused.
  let no_identifier_text =
    #|{
    #|  "issuer": "https://id.example.com",
    #|  "subject_types": ["public", "pairwise"],
    #|  "clients": [
    #|    { "client_id": "pw", "token_endpoint_auth_method": "none", "redirect_uris": ["https://pw.example/cb"], "scopes": ["openid"], "subject_type": "pairwise" }
    #|  ],
    #|  "users": []
    #|}
  assert_true(load_config(no_identifier_text, None) is Err(_))
  let empty_subject_types_text =
    #|{
    #|  "issuer": "https://id.example.com",
    #|  "subject_types": [],
    #|  "clients": [],
    #|  "users": []
    #|}
  assert_true(load_config(empty_subject_types_text, None) is Err(_))
  let bad_identifier_text =
    #|{
    #|  "issuer": "https://id.example.com",
    #|  "pairwise_identifier": { "salt": "x", "extra": 1 },
    #|  "clients": [],
    #|  "users": []
    #|}
  assert_true(load_config(bad_identifier_text, None) is Err(_))
}
