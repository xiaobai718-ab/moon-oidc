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
