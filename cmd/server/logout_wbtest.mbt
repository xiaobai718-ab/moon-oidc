///|
/// S49: RP-initiated logout confirmation flow (upstream
/// `lib/actions/end_session.js`): confirmation page, self-submitting form when
/// no browser session exists, and the redirect after POST confirm.

///|
test "logout confirm page posts the xsrf secret and offers both choices" {
  let page = logout_confirm_page(
    "/session/end/confirm", "xsrf-token-1", "<host>",
  )
  assert_true(page.contains("action='/session/end/confirm'"))
  assert_true(page.contains("name='xsrf' value='xsrf-token-1'"))
  assert_true(page.contains("name='logout' value='yes'"))
  assert_true(page.contains("否，保持登录"))
  // User-controlled display text is HTML escaped.
  assert_false(page.contains("<host>"))
  assert_true(page.contains("&lt;host&gt;"))
}

///|
test "logged-out logout request auto-submits the confirm form" {
  let page = logout_autosubmit_page("/session/end/confirm", "xsrf-2")
  assert_true(page.contains("action='/session/end/confirm'"))
  assert_true(page.contains("name='xsrf' value='xsrf-2'"))
  assert_true(page.contains("name='logout' value='yes'"))
  assert_true(page.contains("document.forms[0].submit()"))
}

///|
test "logout success page names a client and escapes it" {
  let with_client = logout_success_page(Some("demo-web"))
  assert_true(with_client.contains("Sign-out Success"))
  assert_true(with_client.contains("with demo-web"))
  let escaped = logout_success_page(Some("<script>"))
  assert_false(escaped.contains("<script>"))
  assert_true(escaped.contains("&lt;script&gt;"))
  let plain = logout_success_page(None)
  assert_true(plain.contains("Your sign-out was successful."))
}

///|
test "logout completion keeps state and forwards client_id only for single logout" {
  assert_eq(
    logout_completion_location(
      "/session/end/success",
      Some("http://127.0.0.1:8080/after-logout"),
      Some("logout-state"),
      Some("demo-web"),
      true,
    ),
    "http://127.0.0.1:8080/after-logout?state=logout-state",
  )
  assert_eq(
    logout_completion_location(
      "/session/end/success",
      Some("http://127.0.0.1:8080/after-logout?x=1"),
      Some("logout-state"),
      Some("demo-web"),
      false,
    ),
    "http://127.0.0.1:8080/after-logout?x=1&state=logout-state",
  )
  assert_eq(
    logout_completion_location(
      "/session/end/success",
      None,
      None,
      Some("demo-web"),
      false,
    ),
    "/session/end/success?client_id=demo-web",
  )
  assert_eq(
    logout_completion_location(
      "/session/end/success",
      None,
      None,
      Some("demo-web"),
      true,
    ),
    "/session/end/success",
  )
  assert_eq(
    logout_completion_location("/session/end/success", None, None, None, false),
    "/session/end/success",
  )
}

///|
test "logout parameter follows upstream truthiness" {
  assert_true(logout_requested(form_of({ "logout": "yes" })))
  assert_false(logout_requested(form_of({ "logout": "" })))
  assert_false(logout_requested(form_of({ "xsrf": "one" })))
}
