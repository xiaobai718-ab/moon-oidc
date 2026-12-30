///|
fn assertion_with_subject(subject : String) -> String {
  let header = @base64.encode(
    @utf8.encode("{\"alg\":\"RS256\"}"),
    padding=false,
    url_safe=true,
  )
  let payload = @base64.encode(
    @utf8.encode("{\"sub\":\"" + subject + "\"}"),
    padding=false,
    url_safe=true,
  )
  header + "." + payload + ".signature"
}

///|
test "resolve_client reads JWT assertion fields and derives client_id" {
  let assertion = assertion_with_subject("jwt-app")
  let fields = form_of({
    "client_assertion": assertion,
    "client_assertion_type": @oidc.client_assertion_type_jwt,
  })
  let (client_id, secret, parsed, assertion_type, tls) = resolve_client(
    "",
    fields,
    None,
  )
  assert_eq(client_id, "jwt-app")
  assert_eq(secret, None)
  assert_eq(parsed, Some(assertion))
  assert_eq(assertion_type, Some(@oidc.client_assertion_type_jwt))
  assert_eq(tls, None)
}

///|
test "resolve_client refuses two credential kinds at once" {
  let assertion = assertion_with_subject("jwt-app")
  let fields = form_of({
    "client_id": "jwt-app",
    "client_secret": "secret",
    "client_assertion": assertion,
  })
  let rejected = Ref(false)
  (resolve_client("", fields, None) |> ignore) catch {
    BadInput(_) => rejected.val = true
    Deliver(_) => ()
  }
  assert_true(rejected.val)
}

///|
test "form_post rendering escapes parameters" {
  let response : @oidc.AuthorizationResponse = {
    redirect_uri: "http://127.0.0.1:8080/cb?a=1&b=2",
    parameters: [("code", "a&b"), ("state", "<x>")],
    mode: @oidc.response_mode_form_post,
    status: 200,
  }
  let page = form_post_page(response)
  assert_true(page.contains("action=\"http://127.0.0.1:8080/cb?a=1&amp;b=2\""))
  assert_true(page.contains("value=\"a&amp;b\""))
  assert_true(page.contains("value=\"&lt;x&gt;\""))
  assert_eq(
    encode_authorization_parameters(response.parameters),
    "code=a%26b&state=%3Cx%3E",
  )
}

///|
test "authorization locations use query or fragment and keep existing query" {
  let query_response : @oidc.AuthorizationResponse = {
    redirect_uri: "http://127.0.0.1:8080/cb?x=1",
    parameters: [("code", "a&b"), ("state", "s")],
    mode: @oidc.response_mode_query,
    status: 200,
  }
  assert_eq(
    authorization_location(query_response),
    "http://127.0.0.1:8080/cb?x=1&code=a%26b&state=s",
  )
  let fragment_response : @oidc.AuthorizationResponse = {
    redirect_uri: "http://127.0.0.1:8080/cb?x=1",
    parameters: [("code", "c"), ("id_token", "i")],
    mode: @oidc.response_mode_fragment,
    status: 200,
  }
  assert_eq(
    authorization_location(fragment_response),
    "http://127.0.0.1:8080/cb?x=1#code=c&id_token=i",
  )
}

///|
test "device pages escape client and user-supplied values" {
  let info : @oidc.DeviceAuthorization = {
    client_id: "<app>",
    user_code: "ABCD-EFGH",
    scopes: ["openid"],
    status: "pending",
    expires: 2000L,
  }
  let page = device_consent_page(info, false, "<bad>")
  assert_true(page.contains("&lt;app&gt;"))
  assert_true(page.contains("&lt;bad&gt;"))
  assert_true(page.contains("name=\"user_code\" value=\"ABCD-EFGH\""))
  assert_true(device_code_page("<bad>").contains("&lt;bad&gt;"))
  assert_true(device_result_page("ok", "<bad>").contains("&lt;bad&gt;"))
}

///|
async test "request_uri parameters cannot be tampered with at authorize" {
  let client : @oidc.Client = {
    client_id: "demo-web",
    application_type: "web",
    client_name: None,
    grant_types: ["authorization_code"],
    response_modes: [],
    default_max_age: None,
    redirect_uris: ["http://127.0.0.1:8080/callback"],
    scopes: ["openid", "profile"],
    response_types: ["code"],
    subject_type: "public",
    sector_identifier_uri: None,
    sector_identifier: None,
    auth_method: @oidc.client_auth_none,
    secret_hash: None,
    jwt_secret: None,
    jwks: [],
    tls_client_subject: None,
    backchannel_logout_uri: None,
    backchannel_logout_session_required: false,
    post_logout_redirect_uris: [],
    client_notification_endpoint: None,
    id_token_encrypted_response_alg: None,
    introspection_signed_response_alg: None,
    userinfo_signed_response_alg: None,
    userinfo_encrypted_response_alg: None,
    userinfo_encrypted_response_enc: None,
    introspection_encrypted_response_alg: None,
    introspection_encrypted_response_enc: None,
    authorization_signed_response_alg: None,
    authorization_encrypted_response_alg: None,
    authorization_encrypted_response_enc: None,
    request_object_signing_alg: None,
    require_signed_request_object: false,
    require_pushed_authorization_requests: false,
    request_object_encryption_alg: None,
    request_object_encryption_enc: None,
    dpop_bound_access_tokens: false,
    tls_client_certificate_bound_access_tokens: false,
    default_acr_values: [],
    require_auth_time: false,
    extra_metadata: Map([]),
    jose: @oidc.ClientJose::default(),
    tls_subject_selector: None,
    ciba: @oidc.CibaClient::default(),
    id_token_encrypted_response_enc: None,
  }
  let provider = @oidc.Provider::new(
    "https://id.example.com",
    [client],
    features=@oidc.Features::all_enabled(),
    formats=@oidc.Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  let engine = @oidc.AuthorizationServer::new(
    provider,
    accounts=@oidc.AccountStore::new([]).unwrap(),
    clock=() => 1000L,
    random=() => "par-id",
    sign=claims => claims.stringify(),
  )
  let original : @oidc.AuthorizationRequest = {
    client_id: "demo-web",
    redirect_uri: "http://127.0.0.1:8080/callback",
    response_type: "code",
    response_mode: None,
    scope: "openid profile",
    code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
    code_challenge_method: "S256",
    state: Some("state"),
    nonce: Some("nonce"),
    prompt: None,
    max_age: None,
    acr_values: None,
    claims: None,
    resources: [],
    authorization_details: [],
    extra: Map([]),
  }
  let pushed = engine.push_authorization(original, "demo-web").unwrap()
  guard pushed is { "request_uri": String(request_uri), .. } else {
    fail("expected a request_uri")
  }
  let fields = form_of({
    "request_uri": request_uri,
    "client_id": "demo-web",
    "scope": "openid profile email",
    "redirect_uri": "https://evil.example/callback",
  })
  let request = resolve_authorization_request(engine, provider, fields, 1000L)
  assert_eq(request.scope, "openid profile")
  assert_eq(request.redirect_uri, "http://127.0.0.1:8080/callback")
}

///|
test "registration responses do not mutate stored metadata" {
  let metadata : Json = {
    "client_id": "c",
    "redirect_uris": [],
    "token_endpoint_auth_method": "none",
  }
  let response = registration_response(
    metadata,
    Some("secret"),
    Some("token"),
    "https://id.example.com",
    "c",
  )
  assert_true(response is { "client_secret": String("secret"), .. })
  guard metadata is Object(fields) else { fail("expected metadata") }
  assert_false(fields.contains("client_secret"))
  assert_false(fields.contains("registration_access_token"))
  assert_false(fields.contains("client_id_issued_at"))
}

///|
fn server_test_jwt(claims : Json, key : @rsa.PrivateKey) -> String {
  let header : Json = { "alg": "RS256", "typ": "JWT" }
  let encoded_header = @base64.encode(
    @utf8.encode(header.stringify()),
    padding=false,
    url_safe=true,
  )
  let encoded_payload = @base64.encode(
    @utf8.encode(claims.stringify()),
    padding=false,
    url_safe=true,
  )
  let input = encoded_header + "." + encoded_payload
  input +
  "." +
  @base64.encode(key.sign(@utf8.encode(input)), padding=false, url_safe=true)
}

///|
test "id_token_hint verifies signature issuer and expiry" {
  let record = @oidc.generate_key("hint-test", 1000L) catch {
    _ => fail("key generation failed")
  }
  let key = record.private_key() catch { _ => fail("key restore failed") }
  let issuer = "https://id.example.com"
  let claims : Json = {
    "iss": issuer,
    "aud": "demo-web",
    "sub": "demo-user",
    "sid": "sid-1",
    "iat": Json::number(1000.0),
    "exp": Json::number(2000.0),
  }
  let token = server_test_jwt(claims, key)
  let payload = verify_id_token_hint(token, key.public(), issuer, 1000L)
  assert_eq(id_token_audience(payload), Some("demo-web"))
  assert_eq(id_token_string_claim(payload, "sid"), Some("sid-1"))
  let rejected = Ref(false)
  (verify_id_token_hint(token, key.public(), "https://other.example.com", 1000L)
  |> ignore) catch {
    BadInput(_) => rejected.val = true
    Deliver(_) => ()
  }
  assert_true(rejected.val)
  let expired = Ref(false)
  (verify_id_token_hint(token, key.public(), issuer, 2001L) |> ignore) catch {
    BadInput(_) => expired.val = true
    Deliver(_) => ()
  }
  assert_true(expired.val)
}

///|
test "DPoP proofs verify and reject replay and target mismatch" {
  let key = rsa_test_key("dpop-es256-replacement")
  let header = dpop_rsa_header("RS256", key)
  let claims : Json = {
    "htm": "POST",
    "htu": "https://id.example.com/token",
    "iat": Json::number(1000.0),
    "jti": "dpop-1",
  }
  let proof = dpop_test_jwt(header, claims, key)
  let replays : Map[String, Int64] = Map([])
  let jkt = @oidc.verify_dpop_proof(
    proof,
    "POST",
    "https://id.example.com/token",
    None,
    replays,
    1000L,
    allowed_algs=["ES256", "RS256", "PS256"],
  )
  assert_false(jkt.is_empty())
  let replayed = Ref(false)
  (@oidc.verify_dpop_proof(
    proof,
    "POST",
    "https://id.example.com/token",
    None,
    replays,
    1000L,
    allowed_algs=["ES256", "RS256", "PS256"],
  )
  |> ignore) catch {
    @oidc.DpopInvalid(_) => replayed.val = true
    _ => ()
  }
  assert_true(replayed.val)
  let wrong_htu : Json = {
    "htm": "POST",
    "htu": "https://id.example.com/other",
    "iat": Json::number(1000.0),
    "jti": "dpop-2",
  }
  let htu_rejected = Ref(false)
  (@oidc.verify_dpop_proof(
    dpop_test_jwt(header, wrong_htu, key),
    "POST",
    "https://id.example.com/token",
    None,
    replays,
    1000L,
    allowed_algs=["ES256", "RS256", "PS256"],
  )
  |> ignore) catch {
    @oidc.DpopInvalid(_) => htu_rejected.val = true
    _ => ()
  }
  assert_true(htu_rejected.val)
  let no_ath : Json = {
    "htm": "GET",
    "htu": "https://id.example.com/userinfo",
    "iat": Json::number(1000.0),
    "jti": "dpop-3",
  }
  let ath_rejected = Ref(false)
  (@oidc.verify_dpop_proof(
    dpop_test_jwt(header, no_ath, key),
    "GET",
    "https://id.example.com/userinfo",
    Some("expected-ath"),
    replays,
    1000L,
    allowed_algs=["ES256", "RS256", "PS256"],
  )
  |> ignore) catch {
    @oidc.DpopInvalid(_) => ath_rejected.val = true
    _ => ()
  }
  assert_true(ath_rejected.val)
}

///|
test "the DPoP replay cache drops proofs that can no longer be replayed" {
  let key = rsa_test_key("dpop-replay-replacement")
  let header = dpop_rsa_header("RS256", key)
  let claims : Json = {
    "htm": "POST",
    "htu": "https://id.example.com/token",
    "iat": Json::number(1000.0),
    "jti": "dpop-fresh",
  }
  // A cache at its bound holds only proofs older than the acceptance window.
  let replays : Map[String, Int64] = Map([])
  for i in 0..<4096 {
    replays["stale-\{i}"] = 1L
  }
  let jkt = @oidc.verify_dpop_proof(
    dpop_test_jwt(header, claims, key),
    "POST",
    "https://id.example.com/token",
    None,
    replays,
    1000L,
    allowed_algs=["ES256", "RS256", "PS256"],
  )
  assert_false(jkt.is_empty())
  assert_eq(replays.length(), 1)
}

///|
test "userinfo maps scope failures to 403 and malformed requests to 400" {
  assert_eq(
    userinfo_error_response("insufficient_scope"),
    (403, "Forbidden", "Bearer error=\"insufficient_scope\""),
  )
  assert_eq(
    userinfo_error_response("invalid_request"),
    (400, "Bad Request", "Bearer error=\"invalid_request\""),
  )
  assert_eq(
    userinfo_error_response("invalid_token"),
    (401, "Unauthorized", "Bearer error=\"invalid_token\""),
  )
}

///|
test "the client certificate thumbprint hashes the decoded certificate" {
  // The header carries base64 DER; the thumbprint is SHA-256 over those bytes.
  let der : Array[Byte] = [48, 3, 2, 1, 1]
  let header = @base64.encode(Bytes::from_array(der))
  let expected = @base64.encode(
    @sha2.hash(Bytes::from_array(der), kind=Sha256),
    padding=false,
    url_safe=true,
  )
  assert_eq(client_cert_thumbprint(true, Some(header)), Some(expected))
  // A different certificate is a different thumbprint.
  assert_true(
    client_cert_thumbprint(true, Some(@base64.encode(Bytes::from_array([1]))))
    is Some(other) &&
    other != expected,
  )
  // Disabled means the header is ignored, and an absent header binds nothing.
  assert_eq(client_cert_thumbprint(false, Some(header)), None)
  assert_eq(client_cert_thumbprint(true, None), None)
  let rejected = Ref(false)
  (client_cert_thumbprint(true, Some("")) |> ignore) catch {
    BadInput(_) => rejected.val = true
    Deliver(_) => ()
  }
  assert_true(rejected.val)
}

///|
test "DPoP nonces are required only when the deployment asks for them" {
  let key = rsa_test_key("dpop-nonce-replacement")
  let header = dpop_rsa_header("RS256", key)
  let bare : Json = {
    "htm": "POST",
    "htu": "https://id.example.com/token",
    "iat": Json::number(1000.0),
    "jti": "nonce-1",
  }
  let stamped : Json = {
    "htm": "POST",
    "htu": "https://id.example.com/token",
    "iat": Json::number(1000.0),
    "jti": "nonce-2",
    "nonce": "nonce-a",
  }
  // Without the requirement the nonce claim is simply not consulted.
  assert_false(
    @oidc.verify_dpop_proof(
      dpop_test_jwt(header, bare, key),
      "POST",
      "https://id.example.com/token",
      None,
      Map([]),
      1000L,
      allowed_algs=["ES256", "RS256", "PS256"],
    ).is_empty(),
  )
  let missing = Ref(false)
  (@oidc.verify_dpop_proof(
    dpop_test_jwt(header, bare, key),
    "POST",
    "https://id.example.com/token",
    None,
    Map([]),
    1000L,
    nonce=Some("nonce-a"),
    allowed_algs=["ES256", "RS256", "PS256"],
  )
  |> ignore) catch {
    @oidc.DpopNonceMissing(_) => missing.val = true
    _ => ()
  }
  assert_true(missing.val)
  // The stamped proof is accepted, but an old nonce is not.
  assert_false(
    @oidc.verify_dpop_proof(
      dpop_test_jwt(header, stamped, key),
      "POST",
      "https://id.example.com/token",
      None,
      Map([]),
      1000L,
      nonce=Some("nonce-a"),
      allowed_algs=["ES256", "RS256", "PS256"],
    ).is_empty(),
  )
  let stale = Ref(false)
  (@oidc.verify_dpop_proof(
    dpop_test_jwt(header, stamped, key),
    "POST",
    "https://id.example.com/token",
    None,
    Map([]),
    1000L,
    nonce=Some("nonce-b"),
    allowed_algs=["ES256", "RS256", "PS256"],
  )
  |> ignore) catch {
    @oidc.DpopNonceMissing(_) => stale.val = true
    _ => ()
  }
  assert_true(stale.val)
}

///|
test "the DPoP nonce rotates on expiry and names its challenge" {
  let count = Ref(0)
  let random = () => {
    count.val += 1
    "nonce-" + count.val.to_string()
  }
  let state : @oidc.DpopNonce = { value: "", expires: 0L, }
  assert_eq(@oidc.dpop_nonce_for(state, random, 1000L), "nonce-1")
  // Inside the window the same value is handed out.
  assert_eq(@oidc.dpop_nonce_for(state, random, 1100L), "nonce-1")
  assert_eq(@oidc.dpop_nonce_for(state, random, 1300L), "nonce-2")
  assert_eq(@oidc.dpop_nonce_challenge(401), "DPoP error=\"use_dpop_nonce\"")
  assert_eq(@oidc.dpop_nonce_challenge(400), "")
}

///|
test "a signed authorization response advertises its JOSE type" {
  let record = @oidc.generate_key("jarm-test", 1000L) catch {
    _ => fail("key generation failed")
  }
  let key = record.private_key() catch { _ => fail("key restore failed") }
  let token = sign_jwt(key, record.kid, "oauth-authz-resp+jwt", {
    "iss": "https://id.example.com",
    "aud": "demo-web",
    "code": "abc",
  })
  let parts = token.split(".").collect()
  assert_eq(parts.length(), 3)
  let header = @json.parse(
    @utf8.decode(
      @base64.decode(parts[0].to_owned(), url_safe=true) catch {
        _ => fail("header is not base64url")
      },
    ) catch {
      _ => fail("header is not utf8")
    },
  ) catch {
    _ => fail("header is not json")
  }
  // JARM requires its own `typ`, which is why the host passes a second signer.
  assert_true(
    header
    is { "typ": String("oauth-authz-resp+jwt"), "alg": String("RS256"), .. },
  )
  let payload = @json.parse(
    @utf8.decode(
      @base64.decode(parts[1].to_owned(), url_safe=true) catch {
        _ => fail("payload is not base64url")
      },
    ) catch {
      _ => fail("payload is not utf8")
    },
  ) catch {
    _ => fail("payload is not json")
  }
  assert_true(
    payload is { "code": String("abc"), "aud": String("demo-web"), .. },
  )
}

///|
/// A JOSE JWT with an arbitrary header, signed by `key` with the key's own
/// padding, which is what a DPoP proof needs.
fn dpop_test_jwt(header : Json, claims : Json, key : @rsa.PrivateKey) -> String {
  let encoded_header = @base64.encode(
    @utf8.encode(header.stringify()),
    padding=false,
    url_safe=true,
  )
  let encoded_payload = @base64.encode(
    @utf8.encode(claims.stringify()),
    padding=false,
    url_safe=true,
  )
  let input = encoded_header + "." + encoded_payload
  input +
  "." +
  @base64.encode(key.sign(@utf8.encode(input)), padding=false, url_safe=true)
}

///|
test "DPoP proofs verify with an RSA key under RS256" {
  let claims : Json = {
    "htm": "POST",
    "htu": "https://id.example.com/token",
    "iat": Json::number(1000.0),
    "jti": "rsa-proof",
  }
  let record = @oidc.generate_key("dpop-rsa", 1000L) catch {
    _ => fail("key generation failed")
  }
  let key = record.private_key() catch { _ => fail("key restore failed") }
  let alg = "RS256"
  let public = key.public()
  let n = @base64.encode(public.modulus(), padding=false, url_safe=true)
  let e = @base64.encode(public.exponent(), padding=false, url_safe=true)
  let header : Json = {
    "typ": "dpop+jwt",
    "alg": alg,
    "jwk": { "kty": "RSA", "n": n, "e": e },
  }
  let proof = dpop_test_jwt(header, claims, key)
  let jkt = @oidc.verify_dpop_proof(
    proof,
    "POST",
    "https://id.example.com/token",
    None,
    Map([]),
    1000L,
    allowed_algs=["ES256", "RS256", "PS256"],
  )
  // RFC 7638 over an RSA key sorts `e`, `kty`, `n`.
  let canonical = "{\"e\":\"" + e + "\",\"kty\":\"RSA\",\"n\":\"" + n + "\"}"
  assert_eq(
    jkt,
    @base64.encode(
      @sha2.hash(@utf8.encode(canonical), kind=Sha256),
      padding=false,
      url_safe=true,
    ),
  )
}

///|
fn rsa_test_key(kid : String) -> @rsa.PrivateKey raise {
  let record = @oidc.generate_key(kid, 1000L) catch {
    _ => fail("key generation failed")
  }
  record.private_key() catch {
    _ => fail("key restore failed")
  }
}

///|
fn dpop_rsa_header(alg : String, key : @rsa.PrivateKey) -> Json {
  let public = key.public()
  let n = @base64.encode(public.modulus(), padding=false, url_safe=true)
  let e = @base64.encode(public.exponent(), padding=false, url_safe=true)
  { "typ": "dpop+jwt", "alg": alg, "jwk": { "kty": "RSA", "n": n, "e": e } }
}

///|
/// A parsed-parameter record with no resource indicators, which is what every
/// request that does not name a resource server carries.
fn form_of(values : Map[String, String]) -> Form {
  { values, resources: [], }
}

///|
test "parse_form accepts repeated resource parameters only" {
  // RFC 8707 §2 lets `resource` appear more than once; every other name stays
  // single-valued, so a duplicate is still a request error.
  let parsed = parse_form(
    "client_id=demo-web&resource=https%3A%2F%2Fapi.example.com&resource=https%3A%2F%2Fb.example.com",
  )
  assert_eq(parsed.get("client_id"), Some("demo-web"))
  assert_eq(parsed.resources, [
    "https://api.example.com", "https://b.example.com",
  ])
  // An empty POST body carries no parameters instead of failing to parse.
  let empty = parse_form("")
  assert_eq(empty.get("client_id"), None)
  assert_true(empty.resources.is_empty())
  let duplicate = Ref(false)
  (parse_form("a=1&a=2") |> ignore) catch {
    _ => duplicate.val = true
  }
  assert_true(duplicate.val)
}

///|
test "parse_form applies the upstream 56 KiB body cap" {
  // upstream shared/selective_body.js LIMIT is 56 KiB: a form larger than the
  // old 8 KiB cap is accepted, and a body past the upstream cap is refused.
  let accepted = StringBuilder()
  accepted.write_string("client_id=demo-web&pad=")
  for _ in 0..<12000 {
    accepted.write_string("x")
  }
  assert_eq(parse_form(accepted.to_string()).get("client_id"), Some("demo-web"))
  let refused_input = StringBuilder()
  refused_input.write_string("pad=")
  for _ in 0..<60000 {
    refused_input.write_string("x")
  }
  let refused = Ref(false)
  (parse_form(refused_input.to_string()) |> ignore) catch {
    _ => refused.val = true
  }
  assert_true(refused.val)
}

///|
/// A client that registered one post-logout redirect, for the logout tests.
fn logout_client() -> @oidc.Client {
  {
    client_id: "demo-web",
    application_type: "web",
    client_name: None,
    grant_types: ["authorization_code"],
    response_modes: [],
    default_max_age: None,
    redirect_uris: ["http://127.0.0.1:8080/callback"],
    scopes: ["openid", "profile"],
    response_types: ["code"],
    subject_type: "public",
    sector_identifier_uri: None,
    sector_identifier: None,
    auth_method: @oidc.client_auth_none,
    secret_hash: None,
    jwt_secret: None,
    jwks: [],
    tls_client_subject: None,
    backchannel_logout_uri: None,
    backchannel_logout_session_required: false,
    post_logout_redirect_uris: ["http://127.0.0.1:8080/after-logout"],
    client_notification_endpoint: None,
    id_token_encrypted_response_alg: None,
    introspection_signed_response_alg: None,
    userinfo_signed_response_alg: None,
    userinfo_encrypted_response_alg: None,
    userinfo_encrypted_response_enc: None,
    introspection_encrypted_response_alg: None,
    introspection_encrypted_response_enc: None,
    authorization_signed_response_alg: None,
    authorization_encrypted_response_alg: None,
    authorization_encrypted_response_enc: None,
    request_object_signing_alg: None,
    require_signed_request_object: false,
    require_pushed_authorization_requests: false,
    request_object_encryption_alg: None,
    request_object_encryption_enc: None,
    dpop_bound_access_tokens: false,
    tls_client_certificate_bound_access_tokens: false,
    default_acr_values: [],
    require_auth_time: false,
    extra_metadata: Map([]),
    jose: @oidc.ClientJose::default(),
    tls_subject_selector: None,
    ciba: @oidc.CibaClient::default(),
    id_token_encrypted_response_enc: None,
  }
}

///|
test "the registration endpoint is closed once an initial access token is set" {
  // Unset or empty keeps the endpoint open, which is the demo default.
  assert_true(initial_access_ok(None, ""))
  assert_true(initial_access_ok(Some(""), "Bearer anything"))
  // Set: only the exact bearer credential gets through.
  assert_true(
    initial_access_ok(Some("registry-secret"), "Bearer registry-secret"),
  )
  assert_false(initial_access_ok(Some("registry-secret"), "Bearer other"))
  assert_false(initial_access_ok(Some("registry-secret"), ""))
  assert_false(
    initial_access_ok(Some("registry-secret"), "Basic registry-secret"),
  )
}

///|
test "a post_logout_redirect_uri must be one the client registered" {
  let provider = @oidc.Provider::new(
    "https://id.example.com",
    [logout_client()],
    features=@oidc.Features::all_enabled(),
    formats=@oidc.Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  // The registered value is honoured.
  assert_true(
    post_logout_target_allowed(
      provider,
      Some("demo-web"),
      Some("http://127.0.0.1:8080/after-logout"),
    ),
  )
  // Anything else is refused: an unregistered value, an unknown client, a
  // redirect with no client, and a client with no redirect.
  assert_false(
    post_logout_target_allowed(
      provider,
      Some("demo-web"),
      Some("https://evil.example/after-logout"),
    ),
  )
  assert_false(
    post_logout_target_allowed(
      provider,
      Some("other"),
      Some("http://127.0.0.1:8080/after-logout"),
    ),
  )
  assert_false(
    post_logout_target_allowed(
      provider,
      None,
      Some("http://127.0.0.1:8080/after-logout"),
    ),
  )
  assert_false(post_logout_target_allowed(provider, Some("demo-web"), None))
  // Ending a session without a redirect needs neither.
  assert_true(post_logout_target_allowed(provider, None, None))
}

///|
test "userinfo header parsing is case-insensitive and rejects malformed schemes" {
  assert_true(userinfo_header_token(None, false) is Ok(None))
  assert_true(userinfo_header_token(Some(""), false) is Ok(None))
  assert_true(
    userinfo_header_token(Some("bearer token-1"), false) is Ok(Some("token-1")),
  )
  // RFC 6750 / upstream bearer parser: scheme case and repeated ASCII spaces are fine.
  assert_true(
    userinfo_header_token(Some("BEARER    token-2"), false)
    is Ok(Some("token-2")),
  )
  assert_true(
    userinfo_header_token(Some("DPoP token-3"), true) is Ok(Some("token-3")),
  )
  // A DPoP scheme needs the proof header; a proof header needs the DPoP scheme.
  assert_true(
    userinfo_header_token(Some("DPoP token-4"), false)
    is Err("`DPoP` header not provided"),
  )
  assert_true(userinfo_header_token(Some("Bearer token-5"), true) is Err(_))
  assert_true(userinfo_header_token(Some("Basic token-6"), false) is Err(_))
  assert_true(userinfo_header_token(Some("Bearer"), false) is Err(_))
  assert_true(userinfo_header_token(Some("Bearer a b"), false) is Err(_))
}

///|
test "userinfo POST parameters carry an access token and reject duplicates" {
  let post = parse_userinfo_parameters(
    "scope=openid%20profile&access_token=body-token&claims=%7B%7D",
    allow_access_token=true,
  )
  assert_eq(post.scope, Some("openid profile"))
  assert_eq(post.claims, Some("{}"))
  assert_eq(post.access_token, Some("body-token"))
  // A query-string token is ignored by default, including an empty value.
  let query = parse_userinfo_parameters(
    "scope=openid&access_token=first&access_token=second",
    allow_access_token=false,
  )
  assert_eq(query.scope, Some("openid"))
  assert_eq(query.access_token, None)
  // A duplicated body access_token or scope is an invalid_request.
  let duplicate_token = Ref("")
  (parse_userinfo_parameters(
    "access_token=first&access_token=second",
    allow_access_token=true,
  )
  |> ignore) catch {
    BadInput(message) => duplicate_token.val = message
    Deliver(_) => ()
  }
  assert_eq(
    duplicate_token.val,
    "'access_token' parameter must not be provided twice",
  )
  let duplicate_scope = Ref(false)
  (parse_userinfo_parameters(
    "scope=openid&scope=openid",
    allow_access_token=true,
  )
  |> ignore) catch {
    BadInput(_) => duplicate_scope.val = true
    Deliver(_) => ()
  }
  assert_true(duplicate_scope.val)
  // An empty body is fine, as upstream parses it to an empty object.
  let empty = parse_userinfo_parameters("", allow_access_token=true)
  assert_eq(empty.access_token, None)
  // With acceptQueryParamAccessTokens on, a query token is parsed too.
  let allowed_query = parse_userinfo_parameters(
    "scope=openid&access_token=query-token",
    allow_access_token=true,
  )
  assert_eq(allowed_query.access_token, Some("query-token"))
}

///|
test "introspection JWT content negotiation recognizes the RFC 9701 media type" {
  assert_true(accepts_introspection_jwt("application/token-introspection+jwt"))
  assert_true(
    accepts_introspection_jwt(
      "application/json, Application/Token-Introspection+JWT; q=0.9",
    ),
  )
  assert_false(accepts_introspection_jwt(""))
  assert_false(accepts_introspection_jwt("application/json"))
}

///|
test "userinfo CORS follows the client's redirect origins and upstream profiles" {
  let redirects = [
    "http://127.0.0.1:8080/callback", "https://rp.example.com/cb?x=1",
  ]
  let client : @oidc.Client = { ..logout_client(), redirect_uris: redirects, }
  let provider = @oidc.Provider::new(
    "https://id.example.com",
    [client],
    features=@oidc.Features::all_enabled(),
    formats=@oidc.Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  assert_true(provider.allows_cors_origin("http://127.0.0.1:8080", client))
  assert_true(provider.allows_cors_origin("https://rp.example.com", client))
  assert_false(provider.allows_cors_origin("https://evil.example", client))
  // Upstream's default clientBasedCORS refuses opaque origins.
  assert_false(provider.allows_cors_origin("null", client))
  assert_false(provider.allows_cors_origin("", client))
  let preflight = userinfo_preflight_headers(
    "https://rp.example.com",
    Some("GET"),
    Some("authorization,dpop"),
  )
  assert_eq(
    preflight.get("Access-Control-Allow-Origin"),
    Some("https://rp.example.com"),
  )
  assert_eq(preflight.get("Access-Control-Max-Age"), Some("3600"))
  assert_eq(preflight.get("Access-Control-Allow-Methods"), Some("GET,POST"))
  assert_eq(
    preflight.get("Access-Control-Allow-Headers"),
    Some("authorization,dpop"),
  )
  assert_eq(preflight.get("Vary"), Some("Origin"))
  // An OPTIONS without Access-Control-Request-Method is not a preflight.
  let bare = userinfo_preflight_headers("https://rp.example.com", None, None)
  assert_eq(bare.get("Access-Control-Allow-Origin"), None)
  assert_eq(bare.get("Vary"), Some("Origin"))
  let provider = @oidc.Provider::new(
    "https://id.example.com",
    [logout_client()],
    features=@oidc.Features::all_enabled(),
    formats=@oidc.Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  let headers = userinfo_cors_headers(provider, "http://127.0.0.1:8080")
  assert_eq(
    headers.get("Access-Control-Allow-Origin"),
    Some("http://127.0.0.1:8080"),
  )
  assert_eq(
    headers.get("Access-Control-Expose-Headers"),
    Some("WWW-Authenticate"),
  )
  assert_eq(headers.get("Vary"), Some("Origin"))
  let wildcard = userinfo_cors_headers(provider, "")
  assert_eq(wildcard.get("Access-Control-Allow-Origin"), Some("*"))
  // With DPoP nonce required, the browser must be able to read the nonce.
  let nonce_provider = @oidc.Provider::new(
    "https://id.example.com",
    [logout_client()],
    require_dpop_nonce=true,
    features=@oidc.Features::all_enabled(),
    formats=@oidc.Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  assert_eq(
    userinfo_cors_headers(nonce_provider, "http://127.0.0.1:8080").get(
      "Access-Control-Expose-Headers",
    ),
    Some("DPoP-Nonce,WWW-Authenticate"),
  )
}

///|
test "web_message page escapes script data and keeps numeric expires_in" {
  let response : @oidc.AuthorizationResponse = {
    redirect_uri: "http://127.0.0.1:8080/cb",
    parameters: [
      ("state", "</script><img src=x onerror=alert(1)>&"),
      ("expires_in", "3600"),
    ],
    mode: @oidc.response_mode_web_message,
    status: 200,
  }
  let page = web_message_page(response)
  assert_true(page.contains("\"expires_in\":3600"))
  assert_false(page.contains("<img"))
  assert_false(page.contains("</script><"))
  assert_true(page.contains("\\u003C/script\\u003E"))
  // The page's one script block is the one we render.
  assert_eq(page.split("</script>").collect().length(), 2)
  assert_eq(script_safe_json("\"<>&\""), "\"\\u003C\\u003E\\u0026\"")
}

///|
test "interaction page renders login and consent forms with an abort link" {
  let login : @oidc.InteractionDetails = {
    id: "uid-1",
    prompt: "login",
    client_id: "demo-web",
    scopes: ["openid", "profile"],
    state: Some("s"),
    redirect_uri: "http://127.0.0.1:8080/callback",
    reasons: ["login_required"],
    extra: Map([]),
    result: None,
  }
  let login_page = interaction_page(login)
  assert_true(login_page.contains("action='/interaction/uid-1'"))
  assert_true(login_page.contains("name='username'"))
  assert_true(login_page.contains("name='password'"))
  assert_true(login_page.contains("href='/interaction/uid-1/abort'"))
  let consent : @oidc.InteractionDetails = { ..login, prompt: "consent", }
  let consent_page = interaction_page(consent)
  assert_true(consent_page.contains("name='prompt' value='consent'"))
  assert_true(consent_page.contains("允许此应用"))
  assert_true(consent_page.contains("href='/interaction/uid-1/abort'"))
}

///|
test "CORS profiles follow upstream's endpoint table" {
  let provider = @oidc.Provider::new(
    "https://id.example.com",
    [logout_client()],
    features=@oidc.Features::all_enabled(),
    formats=@oidc.Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  let open = match route_cors_profile(provider, "/jwks") {
    Some(profile) => profile
    None => fail("jwks has no CORS profile")
  }
  assert_eq(open.allow_methods, "GET")
  assert_false(open.expose_dpop)
  assert_false(open.expose_www)
  assert_false(open.client_based)
  let discovery = match
    route_cors_profile(provider, "/.well-known/openid-configuration") {
    Some(profile) => profile
    None => fail("discovery has no CORS profile")
  }
  assert_eq(discovery.allow_methods, "GET")
  let token = match route_cors_profile(provider, "/token") {
    Some(profile) => profile
    None => fail("token has no CORS profile")
  }
  assert_eq(token.allow_methods, "POST")
  assert_true(token.expose_dpop && token.expose_www && token.client_based)
  // CORS.client on the token-adjacent endpoints: POST, WWW-Authenticate only.
  for path in ["/token/revocation", "/token/introspection", "/device/auth"] {
    let profile = match route_cors_profile(provider, path) {
      Some(profile) => profile
      None => fail("missing CORS profile for " + path)
    }
    assert_eq(profile.allow_methods, "POST")
    assert_false(profile.expose_dpop)
    assert_true(profile.expose_www)
    assert_true(profile.client_based)
  }
  let par = match route_cors_profile(provider, "/request") {
    Some(profile) => profile
    None => fail("PAR has no CORS profile")
  }
  assert_true(par.expose_dpop && par.expose_www && par.client_based)
  let credential = match route_cors_profile(provider, "/credential") {
    Some(profile) => profile
    None => fail("credential has no CORS profile")
  }
  assert_true(credential.expose_dpop && credential.expose_www)
  // Routes upstream mounts without the shared CORS middleware.
  assert_true(route_cors_profile(provider, "/me") is None)
  assert_true(route_cors_profile(provider, "/auth") is None)
  assert_true(route_cors_profile(provider, "/backchannel") is None)
  // A disabled feature does not mount its endpoint, so it has no profile either.
  let features = @oidc.Features::new(
    base=@oidc.Features::all_enabled(),
    revocation=Some(false),
    introspection=Some(false),
    device_flow=Some(false),
    pushed_authorization_requests=Some(false),
  ).unwrap()
  let limited = @oidc.Provider::new(
    "https://id.example.com",
    [logout_client()],
    features~,
    formats=@oidc.Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  assert_true(route_cors_profile(limited, "/token/revocation") is None)
  assert_true(route_cors_profile(limited, "/token/introspection") is None)
  assert_true(route_cors_profile(limited, "/device/auth") is None)
  assert_true(route_cors_profile(limited, "/request") is None)
}

///|
test "CORS response and preflight headers follow upstream profiles" {
  let open : CorsProfile = {
    allow_methods: "GET",
    expose_dpop: false,
    expose_www: false,
    client_based: false,
  }
  let token : CorsProfile = {
    allow_methods: "POST",
    expose_dpop: true,
    expose_www: true,
    client_based: true,
  }
  let client : CorsProfile = {
    allow_methods: "POST",
    expose_dpop: false,
    expose_www: true,
    client_based: true,
  }
  let open_headers = cors_response_headers(open, "https://rp.example.com", true)
  assert_eq(
    open_headers.get("Access-Control-Allow-Origin"),
    Some("https://rp.example.com"),
  )
  assert_eq(open_headers.get("Vary"), Some("Origin"))
  assert_eq(open_headers.get("Access-Control-Expose-Headers"), None)
  // No Origin header echoes `*`, like upstream cors.js.
  let wildcard = cors_response_headers(open, "", true)
  assert_eq(wildcard.get("Access-Control-Allow-Origin"), Some("*"))
  let token_headers = cors_response_headers(
    token, "https://rp.example.com", false,
  )
  assert_eq(
    token_headers.get("Access-Control-Expose-Headers"),
    Some("WWW-Authenticate"),
  )
  let nonce_headers = cors_response_headers(
    token, "https://rp.example.com", true,
  )
  assert_eq(
    nonce_headers.get("Access-Control-Expose-Headers"),
    Some("DPoP-Nonce,WWW-Authenticate"),
  )
  // The client profile does not expose DPoP-Nonce even when nonce enforcement is on.
  let client_headers = cors_response_headers(
    client, "https://rp.example.com", true,
  )
  assert_eq(
    client_headers.get("Access-Control-Expose-Headers"),
    Some("WWW-Authenticate"),
  )
  let preflight = cors_preflight_headers(
    token,
    "https://rp.example.com",
    Some("POST"),
    Some("authorization,dpop"),
  )
  assert_eq(
    preflight.get("Access-Control-Allow-Origin"),
    Some("https://rp.example.com"),
  )
  assert_eq(preflight.get("Access-Control-Max-Age"), Some("3600"))
  assert_eq(preflight.get("Access-Control-Allow-Methods"), Some("POST"))
  assert_eq(
    preflight.get("Access-Control-Allow-Headers"),
    Some("authorization,dpop"),
  )
  assert_eq(preflight.get("Vary"), Some("Origin"))
  // Without Access-Control-Request-Method it is not a preflight.
  let bare = cors_preflight_headers(open, "https://rp.example.com", None, None)
  assert_eq(bare.get("Access-Control-Allow-Origin"), None)
  assert_eq(bare.get("Vary"), Some("Origin"))
}

///|
test "token CORS check is read-only and follows the client's redirect origins" {
  let provider = @oidc.Provider::new(
    "https://id.example.com",
    [logout_client()],
    features=@oidc.Features::all_enabled(),
    formats=@oidc.Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  let fields = form_of({
    "client_id": "demo-web",
    "grant_type": "client_credentials",
  })
  let headers : Map[@http.CaseInsensitiveString, String] = Map([])
  headers["Origin"] = "http://127.0.0.1:8080"
  assert_eq(
    token_cors_denied_client(
      provider, headers, fields, true, "http://127.0.0.1:8080", 1000L,
    ),
    None,
  )
  assert_eq(
    token_cors_denied_client(
      provider, headers, fields, true, "https://evil.example", 1000L,
    ),
    Some("demo-web"),
  )
  // The opaque null origin is never one of the client's redirect origins.
  assert_eq(
    token_cors_denied_client(provider, headers, fields, true, "null", 1000L),
    Some("demo-web"),
  )
  // Non-client-based routes and requests without Origin are never refused here.
  assert_eq(
    token_cors_denied_client(
      provider, headers, fields, false, "https://evil.example", 1000L,
    ),
    None,
  )
  assert_eq(
    token_cors_denied_client(provider, headers, fields, true, "", 1000L),
    None,
  )
}

///|
/// Upstream `test/form_post/form_post.test.js`: response_mode=form_post renders a
/// self-submitting form with the response parameters and the client's redirect_uri
/// as the action.
test "migrated upstream: form_post renders a self-submitting form with the response" {
  let response : @oidc.AuthorizationResponse = {
    redirect_uri: "http://127.0.0.1:8080/callback",
    parameters: [
      ("code", "the-code"),
      ("id_token", "the-id-token"),
      ("state", "caller-state"),
    ],
    mode: @oidc.response_mode_form_post,
    status: 200,
  }
  let page = form_post_page(response)
  assert_true(
    page.contains("input type=\"hidden\" name=\"code\" value=\"the-code\""),
  )
  assert_true(
    page.contains("input type=\"hidden\" name=\"state\" value=\"caller-state\""),
  )
  assert_true(
    page.contains(
      "form method=\"post\" action=\"http://127.0.0.1:8080/callback\"",
    ),
  )
}

///|
/// Upstream `test/form_post/form_post.test.js`: an error answered with form_post
/// renders a self-submitting form carrying the error and state.
test "migrated upstream: form_post error renders the error and state in the form" {
  let response : @oidc.AuthorizationResponse = {
    redirect_uri: "http://127.0.0.1:8080/callback",
    parameters: [("error", "login_required"), ("state", "caller-state")],
    mode: @oidc.response_mode_form_post,
    status: 400,
  }
  let page = form_post_page(response)
  assert_true(
    page.contains(
      "input type=\"hidden\" name=\"error\" value=\"login_required\"",
    ),
  )
  assert_true(
    page.contains("input type=\"hidden\" name=\"state\" value=\"caller-state\""),
  )
  assert_true(
    page.contains(
      "form method=\"post\" action=\"http://127.0.0.1:8080/callback\"",
    ),
  )
}

///|
/// Upstream `test/form_post/form_post.test.js`: the action attribute is sanitized
/// (HTML-escaped) so a hostile redirect_uri cannot break out of the form.
test "migrated upstream: form_post sanitizes the action attribute" {
  let hostile = "https://client.example.com/cb\"><script>alert(0)</script><x=\""
  let response : @oidc.AuthorizationResponse = {
    redirect_uri: hostile,
    parameters: [("code", "the-code")],
    mode: @oidc.response_mode_form_post,
    status: 200,
  }
  let page = form_post_page(response)
  assert_true(page.contains(html_escape(hostile)))
  assert_false(page.contains("<script>alert(0)</script>"))
}

///|
/// Upstream `test/web_message/web_message.test.js`: response_mode=web_message renders
/// an HTML page that posts the authorization response to the opener/parent window.
test "migrated upstream: web_message renders a postMessage page with the response data" {
  let response : @oidc.AuthorizationResponse = {
    redirect_uri: "https://client.example.com/cb",
    parameters: [("code", "the-code"), ("state", "caller-state")],
    mode: @oidc.response_mode_web_message,
    status: 200,
  }
  let page = web_message_page(response)
  assert_true(page.contains("postMessage"))
  assert_true(page.contains("authorization_response"))
  assert_true(page.contains("https://client.example.com/cb"))
  assert_true(page.contains("the-code"))
  assert_true(page.contains("caller-state"))
}

///|
/// Upstream `test/web_message/web_message.test.js`: the payload is escaped so markup
/// in a response parameter cannot break out of the inline script.
test "migrated upstream: web_message escapes markup in the payload" {
  let response : @oidc.AuthorizationResponse = {
    redirect_uri: "https://client.example.com/cb",
    parameters: [("state", "</script><script>alert(0)</script>")],
    mode: @oidc.response_mode_web_message,
    status: 200,
  }
  let page = web_message_page(response)
  assert_false(page.contains("</script><script>alert(0)</script>"))
  assert_true(page.contains("\\u003C/script"))
}

///|
/// Upstream `lib/models/initial_access_token.js`: the registration endpoint is
/// guarded by a deployment initial access token (bearer) when one is configured.
test "migrated upstream: model InitialAccessToken guards the registration endpoint" {
  assert_true(initial_access_ok(Some("secret"), "Bearer secret"))
  assert_false(initial_access_ok(Some("secret"), "Bearer wrong"))
  assert_false(initial_access_ok(Some("secret"), ""))
  assert_true(initial_access_ok(None, ""))
} ///|
/// Upstream `lib/shared/error_handler.js` emits `<endpoint>.error` events named
/// after the endpoint the request reached; the host derives that name from the
/// request path before calling `Provider::emit_endpoint_error`.

///|
test "migrated upstream: event endpoint error events name the failed endpoint" {
  let provider = @oidc.Provider::new(
    "https://id.example.com",
    [logout_client()],
    features=@oidc.Features::all_enabled(),
    formats=@oidc.Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  assert_eq(endpoint_name_for_path(provider, "/token"), "grant")
  assert_eq(endpoint_name_for_path(provider, "/auth"), "authorization")
  assert_eq(endpoint_name_for_path(provider, "/auth/uid-1"), "authorization")
  assert_eq(endpoint_name_for_path(provider, "/me"), "userinfo")
  assert_eq(endpoint_name_for_path(provider, "/jwks"), "jwks")
  assert_eq(
    endpoint_name_for_path(provider, "/.well-known/openid-configuration"),
    "discovery",
  )
  assert_eq(
    endpoint_name_for_path(provider, "/.well-known/oauth-authorization-server"),
    "discovery",
  )
  assert_eq(
    endpoint_name_for_path(provider, "/.well-known/openid-credential-issuer"),
    "openid_credential_issuer",
  )
  assert_eq(endpoint_name_for_path(provider, "/reg"), "registration_create")
  assert_eq(endpoint_name_for_path(provider, "/reg/abc"), "registration_manage")
  assert_eq(endpoint_name_for_path(provider, "/token/revocation"), "revocation")
  assert_eq(
    endpoint_name_for_path(provider, "/token/introspection"),
    "introspection",
  )
  assert_eq(
    endpoint_name_for_path(provider, "/device/auth"),
    "device_authorization",
  )
  assert_eq(endpoint_name_for_path(provider, "/device"), "device_verification")
  assert_eq(
    endpoint_name_for_path(provider, "/backchannel"),
    "backchannel_authentication",
  )
  assert_eq(
    endpoint_name_for_path(provider, "/request"),
    "pushed_authorization_request",
  )
  assert_eq(endpoint_name_for_path(provider, "/session/end"), "end_session")
  assert_eq(endpoint_name_for_path(provider, "/credential"), "credential")
  assert_eq(endpoint_name_for_path(provider, "/challenge"), "challenge")
  assert_eq(endpoint_name_for_path(provider, "/unknown"), "endpoint")
}

///|
/// Upstream `lib/actions/challenge.js` and
/// `test/openid4vci/openid4vci.test.js` ("issues c_nonce from challenge
/// endpoint"): the challenge route is mounted for openid4vci, attestation
/// client auth or a DPoP nonce requirement, and its answer carries the
/// corresponding body members and headers.
test "migrated upstream: challenge route issues c_nonce, attestation challenge and DPoP nonce" {
  let counter = Ref(0)
  let engine_for = provider => {
    @oidc.AuthorizationServer::new(
      provider,
      accounts=@oidc.AccountStore::new([]).unwrap(),
      clock=() => 1000L,
      random=() => {
        counter.val += 1
        "host-nonce-" + counter.val.to_string()
      },
      sign=claims => claims.stringify(),
    )
  }
  // openid4vci (on by default) alone mounts the endpoint and issues c_nonce.
  let openid_provider = @oidc.Provider::new(
    "https://id.example.com",
    [logout_client()],
    features=@oidc.Features::all_enabled(),
    formats=@oidc.Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  assert_true(challenge_enabled(openid_provider))
  let state : @oidc.DpopNonce = { value: "", expires: 0L, }
  let (body, headers) = challenge_response(
    openid_provider,
    engine_for(openid_provider),
    1000L,
    state,
    () => "dpop-nonce-1",
  )
  guard body.get("c_nonce") is Some(String(c_nonce)) else {
    fail("expected a c_nonce in the challenge body")
  }
  assert_true(!c_nonce.is_empty())
  assert_eq(body.get("c_nonce_expires_in"), Some(Json::number(300.0)))
  assert_false(body.contains("attestation_challenge"))
  assert_eq(headers["Cache-Control"], "no-store")
  assert_true(headers.get("OAuth-Client-Attestation-Challenge") is None)
  assert_true(headers.get("DPoP-Nonce") is None)
  // attestClientAuth adds the challenge body member and header.
  let attest_features = @oidc.Features::new(
    base=@oidc.Features::all_enabled(),
    openid4vci=Some(false),
    attest_client_auth=Some(true),
  ).unwrap()
  let attest_provider = @oidc.Provider::new(
    "https://id.example.com",
    [logout_client()],
    features=attest_features,
    formats=@oidc.Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  assert_true(challenge_enabled(attest_provider))
  let (attest_body, attest_headers) = challenge_response(
    attest_provider,
    engine_for(attest_provider),
    1000L,
    state,
    () => "dpop-nonce-2",
  )
  assert_false(attest_body.contains("c_nonce"))
  guard attest_body.get("attestation_challenge") is Some(String(challenge)) else {
    fail("expected an attestation challenge")
  }
  assert_eq(attest_headers["OAuth-Client-Attestation-Challenge"], challenge)
  // A DPoP nonce requirement mounts the endpoint even with no body members.
  let dpop_features = @oidc.Features::new(
    base=@oidc.Features::all_enabled(),
    openid4vci=Some(false),
  ).unwrap()
  let dpop_provider = @oidc.Provider::new(
    "https://id.example.com",
    [logout_client()],
    features=dpop_features,
    require_dpop_nonce=true,
    formats=@oidc.Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  assert_true(challenge_enabled(dpop_provider))
  let (dpop_body, dpop_headers) = challenge_response(
    dpop_provider,
    engine_for(dpop_provider),
    1000L,
    state,
    () => "dpop-nonce-3",
  )
  assert_true(dpop_body.is_empty())
  assert_eq(dpop_headers["DPoP-Nonce"], "dpop-nonce-3")
  // With every feature off the route is not mounted.
  let off_features = @oidc.Features::new(
    base=@oidc.Features::all_enabled(),
    openid4vci=Some(false),
  ).unwrap()
  let off_provider = @oidc.Provider::new(
    "https://id.example.com",
    [logout_client()],
    features=off_features,
    formats=@oidc.Formats::new(access_token=Some("jwt")).unwrap(),
  ).unwrap()
  assert_false(challenge_enabled(off_provider))
}

///|
/// Upstream `lib/shared/re_render_errors.js`: an authorization request with no
/// trusted redirect recipient (an unparseable POST body, an unknown client, or a
/// bad redirect) is rendered as an HTML page carrying the error, not as JSON.
/// D-041/D-048 share this renderer.
test "the authorization error page renders HTML for untrusted requests" {
  let html = authorization_error_page(
    @oidc.OAuthError::{
      error: "invalid_request",
      error_description: "only application/x-www-form-urlencoded content-type bodies are supported on POST /auth",
    },
    "https://id.example.com",
  )
  assert_true(html.has_prefix("<!DOCTYPE html>"))
  assert_true(html.contains("invalid_request"))
  assert_true(html.contains("application/x-www-form-urlencoded"))
  assert_true(html.contains("https://id.example.com"))
  // It is HTML, never a JSON error document.
  assert_false(html.has_prefix("{\"error\""))
}

///|
/// Verify an `id_token_hint` against the active signing key and return its
/// claims. A hint is only an optimisation; a bad signature is a request error.
fn verify_id_token_hint(
  token : String,
  key : @rsa.PublicKey,
  issuer : String,
  now : Int64,
) -> Json raise BadInput {
  let parts = token.split(".").collect()
  guard parts.length() == 3 else { raise BadInput("Malformed id_token_hint") }
  let header = hint_json(parts[0])
  guard header is { "alg": String("RS256"), .. } else {
    raise BadInput("Unsupported id_token_hint algorithm")
  }
  let signature = decode_hint_part(parts[2])
  let input = parts[0].to_owned() + "." + parts[1].to_owned()
  guard key.verify(@utf8.encode(input), signature) else {
    raise BadInput("Invalid id_token_hint signature")
  }
  let payload = hint_json(parts[1])
  guard payload is Object(fields) else {
    raise BadInput("Malformed id_token_hint")
  }
  guard fields.get("iss") == Some(Json::string(issuer)) else {
    raise BadInput("id_token_hint issuer mismatch")
  }
  let expires = match fields.get("exp") {
    Some(Number(value, ..)) => value.to_int64()
    _ => raise BadInput("id_token_hint has no expiry")
  }
  guard expires > now else { raise BadInput("Expired id_token_hint") }
  payload
}
