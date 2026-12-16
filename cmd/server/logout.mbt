///|
/// One pending RP-initiated logout request: created by GET /session/end and
/// completed by POST /session/end/confirm. Upstream keeps this state on the
/// session record and guards it with the session secret (`xsrf`); the host keeps
/// the same short-lived state keyed by a generated secret.
struct PendingLogout {
  sid : String?
  hint_sid : String?
  hint_subject : String?
  client_id : String?
  state : String?
  post_logout_redirect_uri : String?
  expires : Int64
}

///|
/// Parse the query string of one request path into form parameters.
fn query_parameters(path : String) -> Form raise {
  let query = path.split("?").collect()
  if query.length() == 2 {
    parse_form(query[1].to_owned())
  } else {
    empty_form()
  }
}

///|
/// The confirmation page upstream renders for a logged-in browser session
/// (`features.rpInitiatedLogout.logoutSource`): a form posting to the confirm
/// route with the XSRF secret, and a yes/no pair of buttons. Submitting without
/// `logout=yes` keeps the browser session alive.
fn logout_confirm_page(action : String, xsrf : String, host : String) -> String {
  "<!doctype html><html lang='zh'><meta charset='utf-8'><title>退出登录</title>" +
  "<h1>要从 " +
  html_escape(host) +
  " 退出登录吗？</h1>" +
  "<form id='op.logoutForm' method='post' action='" +
  html_escape(action) +
  "'>" +
  "<input type='hidden' name='xsrf' value='" +
  html_escape(xsrf) +
  "'>" +
  "<button type='submit' name='logout' value='yes'>是，退出登录</button>" +
  "<button type='submit'>否，保持登录</button></form></html>"
}

///|
/// The self-submitting confirmation form upstream posts when there is no
/// logged-in browser session: the logout proceeds without user interaction.
fn logout_autosubmit_page(action : String, xsrf : String) -> String {
  "<!doctype html><html lang='zh'><meta charset='utf-8'><title>MoonOIDC</title>" +
  "<body onload=\"document.forms[0].submit()\">" +
  "<form method='post' action='" +
  html_escape(action) +
  "'>" +
  "<input type='hidden' name='xsrf' value='" +
  html_escape(xsrf) +
  "'>" +
  "<input type='hidden' name='logout' value='yes'>" +
  "<noscript><button type='submit'>继续</button></noscript></form></body></html>"
}

///|
/// The post-logout success page (`GET end_session_success`). It names the
/// client when the request carried one, matching upstream's default view.
fn logout_success_page(client_id : String?) -> String {
  let display = match client_id {
    Some(id) if !id.is_empty() => " with " + html_escape(id)
    _ => ""
  }
  "<!doctype html><html lang='zh'><meta charset='utf-8'><title>Sign-out Success</title>" +
  "<h1>Sign-out Success</h1><p>Your sign-out" +
  display +
  " was successful.</p></html>"
}

///|
fn append_query_parameter(
  uri : String,
  name : String,
  value : String,
) -> String {
  let separator = if uri.contains("?") { "&" } else { "?" }
  uri + separator + @oidc.form_encode(name) + "=" + @oidc.form_encode(value)
}

///|
/// Where POST end_session/confirm sends the browser: the stored
/// `post_logout_redirect_uri` (forwarding `state`), or the success route
/// (forwarding `client_id` only when one client was logged out).
fn logout_completion_location(
  success_path : String,
  post_logout_redirect_uri : String?,
  state : String?,
  client_id : String?,
  logout : Bool,
) -> String {
  match post_logout_redirect_uri {
    Some(uri) =>
      match state {
        Some(value) => append_query_parameter(uri, "state", value)
        None => uri
      }
    None =>
      if !logout {
        match client_id {
          Some(value) =>
            append_query_parameter(success_path, "client_id", value)
          None => success_path
        }
      } else {
        success_path
      }
  }
}

///|
/// Whether the confirm form asked for the complete logout. Upstream tests the
/// JavaScript truthiness of the `logout` parameter, so any non-empty value
/// means yes and an absent or empty value means the single-client logout.
fn logout_requested(fields : Form) -> Bool {
  match fields.get("logout") {
    Some(value) => !value.is_empty()
    None => false
  }
}
