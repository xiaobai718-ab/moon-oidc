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
