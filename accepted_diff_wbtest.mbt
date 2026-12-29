///|
test "upstream defaults opt in to extensions and use opaque access tokens" {
  let p = Provider::new("https://id.example.com", [demo_client()]).unwrap()
  let f = p.features()
  assert_true(
    f.userinfo() && f.pushed_authorization_requests() && f.rp_initiated_logout(),
  )
  assert_false(
    f.introspection() || f.revocation() || f.ciba() || f.device_flow(),
  )
  assert_false(f.registration() || f.backchannel_logout() || f.jwt_userinfo())
  assert_false(f.jwt_response_modes() || f.claims_parameter() || f.openid4vci())
  assert_false(f.token_exchange() || f.client_credentials() || f.encryption())
  assert_eq(p.formats().access_token(), "opaque")
  guard p.metadata() is Object(m) else { fail("metadata") }
  assert_eq(m.get("claims_parameter_supported"), Some(Json::boolean(false)))
  for
    name in [
      "request_parameter_supported", "registration_endpoint", "introspection_endpoint",
      "credential_endpoint", "authorization_signing_alg_values_supported", "id_token_encryption_alg_values_supported",
    ] {
    assert_true(m.get(name) is None)
  }
  assert_eq(
    m.get("response_modes_supported"),
    Some(Json::array(["form_post", "fragment", "query"].map(Json::string))),
  )
  let engine = AuthorizationServer::new(
    p,
    accounts=test_accounts(),
    clock=() => 1000L,
    random=() => "random-id",
    sign=claims => claims.stringify(),
  )
  assert_true(
    engine.client_credentials("demo-web", None)
    is Err({ error: "unsupported_grant_type", .. }),
  )
  assert_true(
    engine.token_exchange("demo-web", "unused", token_type_access)
    is Err({ error: "unsupported_grant_type", .. }),
  )
  assert_true(
    engine.open_request_object("not-a-jwt")
    is Err({ error: "request_not_supported", .. }),
  )
  assert_true(
    p.validate_authorization({
      ..valid_request(),
      response_mode: Some("query.jwt"),
    })
    is Err({ error: "unsupported_response_mode", .. }),
  )
}

///|
test "extraParams validators see absent values and preserve trusted error delivery" {
  let seen : Array[Json?] = []
  let validators : Map[String, ExtraParamValidator] = Map([])
  validators["tenant"] = (request, value, client) => {
    if request.client_id != client.client_id {
      return Err(oauth_error("invalid_request", "wrong context"))
    }
    seen.push(value)
    match value {
      Some(String("allowed")) => Ok(())
      _ => Err(oauth_error("invalid_request", "tenant is required"))
    }
  }
  let p = Provider::new(
    "https://id.example.com",
    [demo_client()],
    extra_param_validators=validators,
  ).unwrap()
  assert_true(
    p.validate_authorization(valid_request())
    is Err({ error_description: "tenant is required", .. }),
  )
  assert_eq(seen.length(), 1)
  assert_true(seen[0] is None)
  let accepted = p
    .validate_authorization({
      ..valid_request(),
      extra: Map([
        ("tenant", Json::string("allowed")),
        ("unknown", Json::string("drop")),
      ]),
    })
    .unwrap()
  assert_eq(accepted.extra.get("tenant"), Some(Json::string("allowed")))
  assert_true(accepted.extra.get("unknown") is None)
  // Mutating the caller's map must not remove a configured policy.
  validators.clear()
  assert_true(p.validate_authorization(valid_request()) is Err(_))
}

///|
test "attestation secret can be shared across instances and loaded from JSON" {
  let features = Features::new(attest_client_auth=Some(true)).unwrap()
  let secret = @utf8.encode("0123456789abcdef0123456789abcdef")
  let p = Provider::new(
    "https://id.example.com",
    [],
    features~,
    challenge_secret=Some(secret),
  ).unwrap()
  let other = Provider::new(
    "https://id.example.com",
    [],
    features~,
    challenge_secret=Some(secret),
  ).unwrap()
  assert_eq(p.attest_challenge_next(1000L), other.attest_challenge_next(1000L))
  let json : Json = {
    "issuer": "https://id.example.com",
    "clients": [],
    "users": [],
    "features": { "attestClientAuth": true },
    "challengeSecret": Json::string(
      @base64.encode(secret, padding=false, url_safe=true),
    ),
  }
  let loaded = load_config(json.stringify(), None).unwrap().provider()
  assert_eq(p.attest_challenge_next(1000L), loaded.attest_challenge_next(1000L))
  assert_true(
    Provider::new("https://id.example.com", [], challenge_secret=Some(b"short"))
    is Err(_),
  )
}

///|
test "attester key resolver and verified assertion policy are independent of client keys" {
  let (attester_key, attester_jwk) = test_rsa()
  let (instance_key, instance_jwk) = test_rsa()
  let client = {
    ..s60_attestation_client("attest-app", client_auth_attest_jwt, instance_jwk),
    jwks: [],
  }
  let features = Features::new(attest_client_auth=Some(true)).unwrap()
  let resolved = Ref(0)
  let validated = Ref(0)
  let p = Provider::new(
    "https://id.example.com",
    [client],
    features~,
    enabled_jwa=EnabledJwa::new(
      attest_signing=Some(["RS256", "ES256", "Ed25519", "EdDSA"]),
    ).unwrap(),
    attestation_key_resolver=Some((header, payload, client) => {
      if jws_header_string(header, "typ") !=
        Some("oauth-client-attestation+jwt") ||
        !(payload is Object(_)) ||
        client.client_id != "attest-app" {
        return Err("wrong resolver context")
      }
      resolved.val += 1
      Ok([attester_jwk])
    }),
    attestation_validator=Some((_, att, pop) => {
      if !(att is Object(_)) || !(pop is Object(_)) {
        return Err(oauth_error("invalid_client", "wrong verified context"))
      }
      validated.val += 1
      Err(oauth_error("invalid_client", "attester policy denied"))
    }),
  ).unwrap()
  let att = s60_jwt(
    "oauth-client-attestation+jwt",
    Some(attester_jwk.kid),
    s60_attestation_claims("attest-app", 1000L, instance_jwk),
    attester_key,
  )
  let pop = s60_jwt(
    "oauth-client-attestation-pop+jwt",
    None,
    s60_pop_claims(
      "https://id.example.com",
      1000L,
      "resolver-pop",
      p.attest_challenge_next(1000L).unwrap(),
    ),
    instance_key,
  )
  assert_true(
    p.authenticate_client(
      "attest-app",
      attestation=Some(att),
      attestation_pop=Some(pop),
      now=1000L,
    )
    is Err({ error_description: "attester policy denied", .. }),
  )
  assert_eq(resolved.val, 1)
  assert_eq(validated.val, 1)
  // The policy is never called when signature verification fails.
  ignore(
    p.authenticate_client(
      "attest-app",
      attestation=Some(att + "bad"),
      attestation_pop=Some(pop),
      now=1000L,
    ),
  )
  assert_eq(validated.val, 1)
}

///|
test "metadata cache respects max-age expiry and reevaluates allowClient on cache hits" {
  let now = Ref(1000L)
  let allowed = Ref(true)
  let checks = Ref(0)
  let policy = MetadataDocumentPolicy::new(clock=() => now.val, allow_client=_ => {
    checks.val += 1
    allowed.val
  }).unwrap()
  let cache = MetadataDocumentCache::new(policy)
  let client = demo_client()
  cache.put(client, cache_control=Some("private, MAX-AGE = 60"))
  assert_true(cache.get(client.client_id) is Some(_))
  allowed.val = false
  assert_true(cache.get(client.client_id) is None)
  allowed.val = true
  now.val = 1059L
  assert_true(cache.get(client.client_id) is Some(_))
  assert_eq(checks.val, 3)
  now.val = 1060L
  assert_true(cache.get(client.client_id) is None)
  // A cache hit did not slide the expiry forward.
  assert_eq(checks.val, 3)
  cache.put(client, cache_control=Some("max-age=0"))
  now.val = 1089L
  assert_true(cache.get(client.client_id) is Some(_))
  now.val = 1090L
  assert_true(cache.get(client.client_id) is None)
}

///|
test "metadata cache falls back to Expires and uses the upstream generational eviction" {
  assert_eq(
    metadata_http_expiry("Sun, 06 Nov 1994 08:49:37 GMT"),
    Some(784111777L),
  )
  assert_true(metadata_http_expiry("invalid date") is None)
  let now = Ref(0L)
  let cache = MetadataDocumentCache::new(
    MetadataDocumentPolicy::new(clock=() => now.val).unwrap(),
  )
  cache.put(demo_client(), expires=Some("Thu, 01 Jan 1970 00:01:00 GMT"))
  now.val = 59L
  assert_true(cache.get("demo-web") is Some(_))
  now.val = 60L
  assert_true(cache.get("demo-web") is None)
  let many = MetadataDocumentCache::new(
    MetadataDocumentPolicy::new(clock=() => 0L).unwrap(),
  )
  for i in 0..<100 {
    many.put({ ..demo_client(), client_id: "cache-" + i.to_string(), })
  }
  // Reading an old-generation key promotes it to the recent generation.
  assert_true(many.get("cache-0") is Some(_))
  for i in 100..<199 {
    many.put({ ..demo_client(), client_id: "cache-" + i.to_string(), })
  }
  assert_true(many.get("cache-0") is Some(_))
  assert_true(many.get("cache-1") is None)
}

///|
test "metadata fetch policy refuses issuer and JSON cache bounds are validated" {
  let f = Features::new(client_id_metadata_document=Some(true)).unwrap()
  let policy = MetadataDocumentPolicy::new(allow_fetch=id => {
    id.has_prefix("https://trusted.example/")
  }).unwrap()
  let p = Provider::new(
    "https://trusted.example",
    [],
    features=f,
    metadata_document_policy=policy,
  ).unwrap()
  assert_false(p.metadata_document_fetch_allowed(p.issuer()))
  assert_false(
    p.metadata_document_fetch_allowed("https://other.example/client"),
  )
  assert_true(
    p.metadata_document_fetch_allowed("https://trusted.example/client"),
  )
  let bad = "{\"issuer\":\"https://id.example.com\",\"clients\":[],\"users\":[],\"features\":{\"clientIdMetadataDocument\":{\"enabled\":true,\"cacheDuration\":{\"min\":60,\"max\":30}}}}"
  assert_true(load_config(bad, None) is Err(InvalidConfig(_)))
}

///|
test "demo extension configuration accepts boolean RAR switch" {
  let json = "{\"issuer\":\"https://id.example.com\",\"clients\":[],\"users\":[],\"features\":{\"richAuthorizationRequests\":true}}"
  assert_true(
    load_config(json, None)
    .unwrap()
    .provider()
    .features()
    .rich_authorization_requests(),
  )
}
