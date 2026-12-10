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
  let fields : Map[String, String] = {
    "client_assertion": assertion,
    "client_assertion_type": @oidc.client_assertion_type_jwt,
  }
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
  let fields : Map[String, String] = {
    "client_id": "jwt-app",
    "client_secret": "secret",
    "client_assertion": assertion,
  }
  let rejected = Ref(false)
  (resolve_client("", fields, None) |> ignore) catch {
    BadInput(_) => rejected.val = true
  }
  assert_true(rejected.val)
}

///|
test "form_post rendering escapes parameters" {
  let response : @oidc.AuthorizationResponse = {
    redirect_uri: "http://127.0.0.1:8080/cb?a=1&b=2",
    parameters: [("code", "a&b"), ("state", "<x>")],
    mode: @oidc.response_mode_form_post,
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
  }
  assert_eq(
    authorization_location(query_response),
    "http://127.0.0.1:8080/cb?x=1&code=a%26b&state=s",
  )
  let fragment_response : @oidc.AuthorizationResponse = {
    redirect_uri: "http://127.0.0.1:8080/cb?x=1",
    parameters: [("code", "c"), ("id_token", "i")],
    mode: @oidc.response_mode_fragment,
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
test "request_uri parameters cannot be tampered with at authorize" {
  let client : @oidc.Client = {
    client_id: "demo-web",
    redirect_uris: ["http://127.0.0.1:8080/callback"],
    scopes: ["openid", "profile"],
    auth_method: @oidc.client_auth_none,
    secret_hash: None,
    jwt_secret: None,
    jwks: [],
    tls_client_subject: None,
    backchannel_logout_uri: None,
    post_logout_redirect_uris: [],
  }
  let provider = @oidc.Provider::new("https://id.example.com", [client]).unwrap()
  let engine = @oidc.AuthorizationServer::new(
    provider,
    accounts=@oidc.AccountStore::new([]).unwrap(),
    clock=() => 1000L,
    random=() => "par-id",
    sign=_ => "test-only-signature",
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
  }
  let pushed = engine.push_authorization(original, "demo-web").unwrap()
  guard pushed is { "request_uri": String(request_uri), .. } else {
    fail("expected a request_uri")
  }
  let fields : Map[String, String] = {
    "request_uri": request_uri,
    "client_id": "demo-web",
    "scope": "openid profile email",
    "redirect_uri": "https://evil.example/callback",
  }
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
  }
  assert_true(rejected.val)
  let expired = Ref(false)
  (verify_id_token_hint(token, key.public(), issuer, 2001L) |> ignore) catch {
    BadInput(_) => expired.val = true
  }
  assert_true(expired.val)
}
