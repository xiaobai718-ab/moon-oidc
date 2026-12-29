///|
/// S48: upstream `configuration.cookies` (names, long/short options) and the
/// `Provider::cookieName` helper.

///|
fn s48_config(cookies : String) -> String {
  "{\"issuer\":\"https://id.example.com\",\"clients\":[{\"client_id\":\"web\",\"token_endpoint_auth_method\":\"none\",\"redirect_uris\":[\"http://127.0.0.1:8080/callback\"],\"scopes\":[\"openid\"]}],\"users\":[],\"cookies\":" +
  cookies +
  "}"
}

///|
test "cookies configuration names the session cookie and its attributes" {
  let defaults = provider()
  assert_eq(defaults.cookie_name("session"), Some("_session"))
  assert_eq(defaults.cookie_name("interaction"), Some("_interaction"))
  assert_eq(defaults.cookie_name("resume"), Some("_interaction_resume"))
  assert_eq(defaults.cookie_name("unknown"), None)
  assert_true(defaults.cookies().long().http_only())
  assert_eq(defaults.cookies().long().same_site(), "lax")
  assert_true(defaults.cookies().short().http_only())
  assert_eq(defaults.cookies().short().same_site(), "lax")
  let cookies_json =
    #|{"names": {"session": "sid_cookie"},
    #| "long": {"httpOnly": false, "sameSite": "None"},
    #| "short": {"sameSite": "Strict"}}
  let config = load_config(s48_config(cookies_json), None).unwrap()
  let configured = config.provider()
  assert_eq(configured.cookie_name("session"), Some("sid_cookie"))
  assert_eq(configured.cookie_name("interaction"), Some("_interaction"))
  assert_false(configured.cookies().long().http_only())
  assert_eq(configured.cookies().long().same_site(), "none")
  assert_eq(configured.cookies().short().same_site(), "strict")
}

///|
test "invalid cookie configuration is refused" {
  // A cookie name must be a token.
  assert_true(
    load_config(s48_config("{\"names\":{\"session\":\"bad name\"}}"), None)
    is Err(InvalidConfig(_)),
  )
  // SameSite only accepts the three browser values.
  assert_true(
    load_config(s48_config("{\"long\":{\"sameSite\":\"weird\"}}"), None)
    is Err(InvalidConfig(_)),
  )
  // Signing keys must be strings.
  assert_true(
    load_config(s48_config("{\"keys\":[42]}"), None) is Err(InvalidConfig(_)),
  )
  assert_true(load_config(s48_config("[]"), None) is Err(InvalidConfig(_)))
}
