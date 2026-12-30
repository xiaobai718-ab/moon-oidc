///|
/// A self-submitting form for `response_mode=form_post`. Parameters are escaped
/// as HTML attribute values; the CSP allows only this inline submit.
fn form_post_page(response : @oidc.AuthorizationResponse) -> String {
  let inputs = StringBuilder()
  for (key, value) in response.parameters {
    inputs.write_string(
      "<input type=\"hidden\" name=\"" +
      html_escape(key) +
      "\" value=\"" +
      html_escape(value) +
      "\">",
    )
  }
  "<!doctype html><html lang='zh'><meta charset='utf-8'><title>MoonOIDC</title>" +
  "<body onload=\"document.forms[0].submit()\"><form method=\"post\" action=\"" +
  html_escape(response.redirect_uri) +
  "\">" +
  inputs.to_string() +
  "<noscript><button type=\"submit\">Continue</button></noscript></form></body></html>"
}

///|
/// Escape a JSON document so it can sit inside an inline `<script>` block:
/// HTML-significant characters and JavaScript line separators become `\uXXXX`.
fn script_safe_json(text : String) -> String {
  let out = StringBuilder()
  for c in text.iter() {
    let code = c.to_int()
    if code == 60 {
      out.write_string("\\u003C")
    } else if code == 62 {
      out.write_string("\\u003E")
    } else if code == 38 {
      out.write_string("\\u0026")
    } else if code == 0x2028 {
      out.write_string("\\u2028")
    } else if code == 0x2029 {
      out.write_string("\\u2029")
    } else {
      out.write_char(c)
    }
  }
  out.to_string()
}

///|
/// A page for `response_mode=web_message` (OAuth 2.0 Web Message Response Mode):
/// the response parameters are posted to the opener (or parent) window, and the
/// popup closes itself. The page must be embeddable, so no `frame-ancestors`
/// restriction is sent for it.
fn web_message_page(response : @oidc.AuthorizationResponse) -> String {
  let fields : Map[String, Json] = Map([])
  for (name, value) in response.parameters {
    if name == "expires_in" {
      fields[name] = @json.parse(value) catch { _ => Json::string(value) }
    } else {
      fields[name] = Json::string(value)
    }
  }
  let data : Json = {
    "response": Json::object(fields),
    "redirect_uri": Json::string(response.redirect_uri),
  }
  let safe = script_safe_json(data.stringify())
  "<!DOCTYPE html>\n<html>\n<head>\n  <meta charset=\"utf-8\">\n  <title>Web Message Response</title>\n</head>\n<body>\n  <script>(function(win, doc) {\n    var data = " +
  safe +
  ";\n    var authorization_response = { type: 'authorization_response', response: data.response };\n    var respond = function(target, origin) {\n      doc.scripts[0].parentElement.removeChild(doc.scripts[0]);\n      target.postMessage(authorization_response, origin);\n      win.close();\n    };\n    var mainWin = win.opener || win.parent;\n    respond(mainWin, data.redirect_uri);\n  })(this, this.document);</script>\n</body>\n</html>"
}

///|
/// Encode an authorization response into a redirect location. A fragment keeps
/// the parameters out of the query string and follows any existing query.
fn authorization_location(response : @oidc.AuthorizationResponse) -> String {
  let encoded = encode_authorization_parameters(response.parameters)
  if response.mode == @oidc.response_mode_fragment {
    response.redirect_uri + "#" + encoded
  } else {
    response.redirect_uri +
    (if response.redirect_uri.contains("?") { "&" } else { "?" }) +
    encoded
  }
}

///|
/// Deliver one authorization response in query, fragment or form_post mode.
async fn send_authorization_response(
  conn : @http.ServerConnection,
  response : @oidc.AuthorizationResponse,
  provider~ : @oidc.Provider? = None,
  cookie~ : String? = None,
  cookie_headers~ : Array[String] = [],
) -> Unit {
  let headers : Map[@http.CaseInsensitiveString, String] = {
    "Cache-Control": "no-store",
    "Connection": "close",
    "Referrer-Policy": "no-referrer",
  }
  if cookie is Some(value) {
    headers["Set-Cookie"] = value
  }
  // A custom response mode registered through Provider::register_response_mode
  // decides how its response is delivered.
  match provider {
    Some(provider) =>
      match provider.custom_response_mode(response.mode) {
        Some(handler) => {
          match handler(response.redirect_uri, response.parameters) {
            @oidc.Redirect(uri) => {
              headers["Location"] = uri
              // Upstream response_modes/query.js and fragment.js answer 303.
              send_host_response(
                conn,
                303,
                "See Other",
                extra_headers=headers,
                cookie_headers~,
              )
            }
            @oidc.Html(body) => {
              headers["Content-Type"] = "text/html; charset=utf-8"
              send_host_response(
                conn,
                response.status,
                "OK",
                extra_headers=headers,
                cookie_headers~,
              )
              conn.write(@utf8.encode(body))
            }
            @oidc.Text(content_type, body) => {
              headers["Content-Type"] = content_type
              send_host_response(
                conn,
                response.status,
                "OK",
                extra_headers=headers,
                cookie_headers~,
              )
              conn.write(@utf8.encode(body))
            }
            @oidc.Json(value) => {
              headers["Content-Type"] = "application/json; charset=utf-8"
              send_host_response(
                conn,
                response.status,
                "OK",
                extra_headers=headers,
                cookie_headers~,
              )
              conn.write(@utf8.encode(value.stringify()))
            }
          }
          conn.end_response()
          return
        }
        None => ()
      }
    None => ()
  }
  if response.mode == @oidc.response_mode_form_post {
    headers["Content-Type"] = "text/html; charset=utf-8"
    headers["Content-Security-Policy"] = "default-src 'none'; script-src 'unsafe-inline'; form-action http: https:"
    send_host_response(conn, 200, "OK", extra_headers=headers, cookie_headers~)
    conn.write(@utf8.encode(form_post_page(response)))
  } else if response.mode == @oidc.response_mode_web_message {
    headers["Content-Type"] = "text/html; charset=utf-8"
    // Embeddable: no frame-ancestors restriction, inline script allowed.
    headers["Content-Security-Policy"] = "default-src 'none'; script-src 'unsafe-inline'"
    let (code, reason) = if response.status == 500 {
      (500, "Internal Server Error")
    } else if response.status == 400 {
      (400, "Bad Request")
    } else {
      (200, "OK")
    }
    send_host_response(
      conn,
      code,
      reason,
      extra_headers=headers,
      cookie_headers~,
    )
    conn.write(@utf8.encode(web_message_page(response)))
  } else {
    headers["Location"] = authorization_location(response)
    // Upstream response_modes/query.js and fragment.js answer 303, not 302.
    send_host_response(
      conn,
      303,
      "See Other",
      extra_headers=headers,
      cookie_headers~,
    )
  }
  conn.end_response()
}

///|
fn request_session(
  req : @http.RequestHeader,
  engine : @oidc.AuthorizationServer,
  name~ : String,
) -> @oidc.Session? {
  let cookies = parse_cookies(req.headers.get("Cookie").unwrap_or("")) catch {
    _ => return None
  }
  match cookies.get(name) {
    Some(value) =>
      match value.split(":").collect() {
        [_, sid, ..] => engine.session(sid.to_owned())
        _ => None
      }
    None => None
  }
}

///|
async fn send_html_page(
  conn : @http.ServerConnection,
  html : String,
  cookie~ : String? = None,
  csp~ : String = "default-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
) -> Unit {
  let headers : Map[@http.CaseInsensitiveString, String] = {
    "Content-Type": "text/html; charset=utf-8",
    "Cache-Control": "no-store",
    "Connection": "close",
    "Content-Security-Policy": csp,
    "Referrer-Policy": "no-referrer",
  }
  if cookie is Some(value) {
    headers["Set-Cookie"] = value
  }
  send_host_response(conn, 200, "OK", extra_headers=headers)
  conn.write(@utf8.encode(html))
  conn.end_response()
}

///|
fn device_code_page(message : String, action~ : String = "/device") -> String {
  let notice = if message.is_empty() {
    ""
  } else {
    "<p>" + html_escape(message) + "</p>"
  }
  "<!doctype html><html lang='zh'><meta charset='utf-8'><title>设备授权</title>" +
  "<h1>设备授权</h1>" +
  notice +
  "<form method='get' action='" +
  action +
  "'>" +
  "<label>用户代码 <input name='user_code' autocomplete='off' required></label>" +
  "<button type='submit'>继续</button></form></body></html>"
}

///|
fn device_consent_page(
  info : @oidc.DeviceAuthorization,
  signed_in : Bool,
  message : String,
  action~ : String = "/device",
) -> String {
  let notice = if message.is_empty() {
    ""
  } else {
    "<p>" + html_escape(message) + "</p>"
  }
  let credentials = if signed_in {
    ""
  } else {
    "<label>用户名 <input name='username' autocomplete='username' required></label>" +
    "<label>密码 <input name='password' type='password' autocomplete='current-password' required></label>"
  }
  "<!doctype html><html lang='zh'><meta charset='utf-8'><title>设备授权</title>" +
  "<h1>设备授权</h1>" +
  notice +
  "<p>应用 <strong>" +
  html_escape(info.client_id) +
  "</strong> 请求：" +
  html_escape(info.scopes.join(" ")) +
  "</p><p>用户代码：<strong>" +
  html_escape(info.user_code) +
  "</strong></p>" +
  "<form method='post' action='" +
  action +
  "'>" +
  "<input type=\"hidden\" name=\"user_code\" value=\"" +
  html_escape(info.user_code) +
  "\">" +
  credentials +
  "<button name='consent' value='yes'>允许</button>" +
  "<button name='consent' value='no'>拒绝</button></form></body></html>"
}

///|
fn device_result_page(title : String, message : String) -> String {
  "<!doctype html><html lang='zh'><meta charset='utf-8'><title>" +
  html_escape(title) +
  "</title><h1>" +
  html_escape(title) +
  "</h1><p>" +
  html_escape(message) +
  "</p></body></html>"
}

///|
fn session_cookie(sid : String, name~ : String, flags~ : String) -> String {
  name + "=" + random_id() + ":" + sid + flags
}

///|
/// The SameSite attribute spelling the browser expects from the configured
/// lowercase value.
fn same_site_label(value : String) -> String {
  match value {
    "strict" => "Strict"
    "none" => "None"
    _ => "Lax"
  }
}

///|
async fn complete_device_approval(
  conn : @http.ServerConnection,
  engine : @oidc.AuthorizationServer,
  accounts : @oidc.AccountStore,
  info : @oidc.DeviceAuthorization,
  fields : Form,
  session : @oidc.Session?,
  device_path~ : String = "/device",
  cookie_name~ : String = "_session",
  cookie_flags~ : String = "; Path=/; Max-Age=28800; HttpOnly; SameSite=Lax",
) -> Unit {
  let decision = fields.get("consent") == Some("yes")
  let (subject, auth_time, opened_sid) = match session {
    Some(session) => (session.subject, session.auth_time, None)
    None => {
      let username = fields.get("username").unwrap_or("")
      let password = fields.get("password").unwrap_or("")
      match accounts.authenticate_async(username, password) {
        Ok(Some(account)) => {
          let opened = engine.open_session(account.subject)
          (opened.subject, opened.auth_time, Some(opened.sid))
        }
        Err(reason) => {
          send_html_page(
            conn,
            device_code_page(
              "账户服务不可用: " + reason,
              action=device_path,
            ),
          )
          return
        }
        Ok(None) => {
          send_html_page(
            conn,
            device_consent_page(
              info,
              false,
              "用户名或密码错误",
              action=device_path,
            ),
          )
          return
        }
      }
    }
  }
  match
    engine.device_approve_adapter(
      info.user_code,
      subject,
      auth_time,
      consent=decision,
    ) {
    Ok(_) => {
      let cookie = match opened_sid {
        Some(sid) =>
          Some(session_cookie(sid, name=cookie_name, flags=cookie_flags))
        None => None
      }
      if decision {
        send_html_page(
          conn,
          device_result_page("设备已授权", "请返回设备继续。"),
          cookie~,
        )
      } else {
        send_html_page(
          conn,
          device_result_page("已拒绝授权", "设备请求已被拒绝。"),
          cookie~,
        )
      }
    }
    Err(error) =>
      send_html_page(
        conn,
        device_code_page(error.error_description, action=device_path),
      )
  }
}

///|
/// RP-Initiated Logout §2: a `post_logout_redirect_uri` is honoured only when the
/// client it belongs to registered exactly that value. A redirect without a
/// client, or a client with a redirect it never registered, is refused — and so
/// is naming only one of the two.
fn post_logout_target_allowed(
  provider : @oidc.Provider,
  client_id : String?,
  target : String?,
) -> Bool {
  match (client_id, target) {
    (Some(cid), Some(uri)) =>
      match provider.client(cid) {
        Some(client) => client.post_logout_redirect_uris.contains(uri)
        None => false
      }
    (None, None) => true
    _ => false
  }
}

///|
fn authorization_request_from_fields(
  client_id : String,
  fields : Form,
  extra_params~ : Array[String] = [],
) -> @oidc.AuthorizationRequest raise BadInput {
  let extra : Map[String, Json] = Map([])
  for name in extra_params {
    match fields.get(name) {
      Some(value) => extra[name] = Json::string(value)
      None => ()
    }
  }
  {
    client_id,
    redirect_uri: fields.get("redirect_uri").unwrap_or(""),
    response_type: fields.get("response_type").unwrap_or(""),
    response_mode: fields.get("response_mode"),
    scope: fields.get("scope").unwrap_or(""),
    code_challenge: fields.get("code_challenge").unwrap_or(""),
    code_challenge_method: fields.get("code_challenge_method").unwrap_or(""),
    state: fields.get("state"),
    nonce: fields.get("nonce"),
    prompt: fields.get("prompt"),
    max_age: parse_max_age(fields.get("max_age")),
    acr_values: fields.get("acr_values"),
    claims: fields.get("claims"),
    resources: fields.resources,
    // RFC 9396: the parameter is a JSON array carried in the query string.
    authorization_details: match fields.get("authorization_details") {
      Some(text) => {
        let parsed = @json.parse(text) catch {
          _ => raise BadInput("authorization_details must be a JSON array")
        }
        match parsed {
          Array(items) => items
          _ => raise BadInput("authorization_details must be a JSON array")
        }
      }
      None => []
    },
    extra,
  }
}

///|
fn request_from_par_fields(
  engine : @oidc.AuthorizationServer,
  client : @oidc.Client,
  provider : @oidc.Provider,
  fields : Form,
  now : Int64,
) -> @oidc.AuthorizationRequest raise {
  match fields.get("request") {
    Some(value) => {
      let jwt = match
        engine.open_request_object(value, client_id=Some(client.client_id)) {
        Ok(jwt) => jwt
        Err(_) => raise BadInput("Invalid request object")
      }
      match
        @oidc.authorization_request_from_request_object(
          client,
          jwt,
          provider.issuer(),
          now,
          allowed_algs=provider
            .enabled_jwa()
            .request_object_signing_alg_values(),
          extra_params=provider.extra_params(),
          clock_tolerance=provider.clock_tolerance(),
          fapi_profile=provider.fapi_profile(),
        ) {
        Ok(request) => request
        Err(error) => raise BadInput(error.error_description)
      }
    }
    None => {
      if fields.get("client_id") is Some(body_id) && body_id != client.client_id {
        raise BadInput("client_id mismatch")
      }
      authorization_request_from_fields(
        client.client_id,
        fields,
        extra_params=provider.extra_params(),
      )
    }
  }
}

///|
async fn resolve_authorization_request(
  engine : @oidc.AuthorizationServer,
  provider : @oidc.Provider,
  fields : Form,
  now : Int64,
) -> @oidc.AuthorizationRequest raise BadInput {
  match fields.get("request_uri") {
    Some(request_uri) => {
      guard fields.get("request") is None else {
        raise BadInput("request and request_uri cannot be combined")
      }
      let consumed = engine.consume_pushed_authorization_adapter(
        request_uri,
        fields.get("client_id"),
      ) catch {
        _ => raise BadInput("Pushed authorization request failed")
      }
      match consumed {
        Ok(request) => request
        Err(error) => raise BadInput(error.error_description)
      }
    }
    None =>
      match fields.get("request") {
        Some(value) => {
          let jwt = match
            engine.open_request_object(value, client_id=fields.get("client_id")) {
            Ok(jwt) => jwt
            Err(_) => {
              // Upstream reports a malformed request object as
              // `invalid_request_object` through the client's redirect_uri, not as a
              // local error page. Only a trusted client can receive it; otherwise the
              // request stays local, exactly as upstream's error handler decides.
              let fields_client_id = fields.get("client_id").unwrap_or("")
              let probe : @oidc.AuthorizationRequest = {
                ..authorization_request_from_fields(
                  fields_client_id,
                  fields,
                  extra_params=provider.extra_params(),
                ),
              }
              match
                provider.trusted_error_response(probe, "invalid_request_object") {
                Some(response) => raise Deliver(response)
                None => raise BadInput("Invalid request object")
              }
            }
          }
          let client_id = match fields.get("client_id") {
            Some(client_id) => client_id
            None =>
              match @oidc.request_object_client_id(jwt) {
                Some(client_id) => client_id
                None => raise BadInput("Missing client_id")
              }
          }
          let client = match provider.client(client_id) {
            Some(client) => client
            None => raise BadInput("Unknown client_id")
          }
          match
            @oidc.authorization_request_from_request_object(
              client,
              jwt,
              provider.issuer(),
              now,
              allowed_algs=provider
                .enabled_jwa()
                .request_object_signing_alg_values(),
              extra_params=provider.extra_params(),
              clock_tolerance=provider.clock_tolerance(),
              fapi_profile=provider.fapi_profile(),
            ) {
            Ok(request) => request
            Err(error) => raise BadInput(error.error_description)
          }
        }
        None =>
          // A missing client_id reaches the engine as an empty value, so the
          // error names the parameter instead of a generic parse failure.
          authorization_request_from_fields(
            fields.get("client_id").unwrap_or(""),
            fields,
            extra_params=provider.extra_params(),
          )
      }
  }
}

///|
/// Resolve the client identity and the presented credential from HTTP Basic, a
/// form field, a JWT assertion, or a trusted-proxy certificate subject. Two
/// credential kinds at once are a request error, and a missing client_id is
/// taken from the assertion subject (which the Provider verifies afterwards).
fn resolve_client(
  authorization : String,
  fields : Form,
  tls_subject : String?,
  attestation~ : String? = None,
) -> (String, String?, String?, String?, String?) raise BadInput {
  let basic = if authorization.has_prefix("Basic ") {
    parse_basic_credentials(authorization[6:].to_owned())
  } else {
    None
  }
  let body_secret = fields.get("client_secret")
  let assertion = fields.get("client_assertion")
  let assertion_type = fields.get("client_assertion_type")
  guard !(basic is Some(_) && (body_secret is Some(_) || assertion is Some(_))) else {
    raise BadInput("Multiple client authentication methods")
  }
  guard !(body_secret is Some(_) && assertion is Some(_)) else {
    raise BadInput("Multiple client authentication methods")
  }
  let client_id = match basic {
    Some((id, _)) => {
      if fields.get("client_id") is Some(body_id) && body_id != id {
        raise BadInput("client_id mismatch")
      }
      id
    }
    None =>
      match fields.get("client_id") {
        Some(id) => id
        None =>
          match assertion {
            Some(assertion) =>
              match @oidc.client_assertion_subject(assertion) {
                Some(subject) => subject
                None =>
                  raise BadInput(
                    "Cannot determine client_id from client_assertion",
                  )
              }
            None =>
              match attestation {
                Some(token) =>
                  match @oidc.attestation_subject(token) {
                    Some(subject) => subject
                    None =>
                      raise BadInput(
                        "Cannot determine client_id from OAuth-Client-Attestation",
                      )
                  }
                None => raise BadInput("Missing client_id")
              }
          }
      }
  }
  let client_secret = match basic {
    Some((_, secret)) => Some(secret)
    None => body_secret
  }
  (client_id, client_secret, assertion, assertion_type, tls_subject)
}

///|
/// Answer an OAuth library error: client authentication failures are 401 with a
/// challenge, everything else is a 400 with the error document. A Basic challenge
/// is only sent when the request carried an Authorization header, matching the
/// upstream client-auth middleware; form and JWT credentials get a plain 401.
async fn respond_error(
  conn : @http.ServerConnection,
  error : @oidc.OAuthError,
  headers : Map[@http.CaseInsensitiveString, String],
  basic~ : Bool = false,
) -> Unit {
  metrics.record("oauth.error." + error.error)
  if error.error == "invalid_client" {
    headers["Content-Type"] = "application/json; charset=utf-8"
    headers["Cache-Control"] = "no-store"
    headers["Connection"] = "close"
    if basic {
      headers["WWW-Authenticate"] = "Basic realm=\"token\""
    }
    send_host_response(conn, 401, "Unauthorized", extra_headers=headers)
    conn.write(@utf8.encode(@json.ToJson::to_json(error).stringify()))
    conn.end_response()
  } else {
    send_json_with_headers(conn, 400, @json.ToJson::to_json(error), headers)
  }
}

///|
/// Map a request path onto the upstream endpoint error-event prefix.
fn endpoint_name_for_path(
  provider : @oidc.Provider,
  path : StringView,
) -> String {
  let routes = provider.routes()
  if path == "/.well-known/openid-configuration" ||
    path == "/.well-known/oauth-authorization-server" {
    "discovery"
  } else if path == "/.well-known/openid-credential-issuer" {
    "openid_credential_issuer"
  } else if path == routes.jwks() {
    "jwks"
  } else if path == routes.token() {
    "grant"
  } else if path == routes.authorization() ||
    path.has_prefix(routes.authorization() + "/") {
    "authorization"
  } else if path == routes.registration() {
    "registration_create"
  } else if path.has_prefix(routes.registration() + "/") {
    "registration_manage"
  } else if path == routes.revocation() {
    "revocation"
  } else if path == routes.introspection() {
    "introspection"
  } else if path == routes.device_authorization() {
    "device_authorization"
  } else if path == routes.code_verification() ||
    path.has_prefix(routes.code_verification() + "/") {
    "device_verification"
  } else if path == routes.backchannel_authentication() {
    "backchannel_authentication"
  } else if path == routes.pushed_authorization_request() {
    "pushed_authorization_request"
  } else if path == routes.end_session() ||
    path.has_prefix(routes.end_session() + "/") {
    "end_session"
  } else if path == routes.credential() {
    "credential"
  } else if path == routes.userinfo() {
    "userinfo"
  } else if path == routes.challenge() {
    "challenge"
  } else {
    "endpoint"
  }
}

///|
/// Respond with an OAuth error and emit the endpoint's `<endpoint>.error` event.
async fn respond_error_with_event(
  provider : @oidc.Provider,
  path : StringView,
  conn : @http.ServerConnection,
  error : @oidc.OAuthError,
  headers : Map[@http.CaseInsensitiveString, String],
  basic~ : Bool = false,
) -> Unit {
  provider.emit_endpoint_error(endpoint_name_for_path(provider, path), error)
  if error.error == "use_attestation_challenge" {
    match
      provider.attest_challenge_next((@env.now() / 1000).reinterpret_as_int64()) {
      Some(challenge) =>
        headers["OAuth-Client-Attestation-Challenge"] = challenge
      None => ()
    }
  }
  respond_error(conn, error, headers, basic~)
}

///|
/// Decode `Authorization: Basic base64(client_id:client_secret)` per RFC 6749
/// §2.3.1: both halves are form-urlencoded before base64. A malformed header is
/// a request error rather than an anonymous client.
fn parse_basic_credentials(
  encoded : String,
) -> (String, String)? raise BadInput {
  let raw = @base64.decode(encoded.trim()) catch {
    _ => raise BadInput("Malformed Basic credentials")
  }
  let text = @utf8.decode(raw) catch {
    _ => raise BadInput("Malformed Basic credentials")
  }
  match text.split(":").collect() {
    [id, secret, ..] =>
      Some((form_decode(id.to_owned()), form_decode(secret.to_owned())))
    _ => raise BadInput("Malformed Basic credentials")
  }
}

///|
/// Parse a form-encoded POST body the way upstream's selective_body does: a
/// present Content-Type must be application/x-www-form-urlencoded, and without
/// one the parameter set is empty.
async fn post_form_parameters(
  conn : @http.ServerConnection,
  content_type : String?,
  path : String,
) -> Form {
  match content_type {
    Some(value) =>
      if value.to_lower().has_prefix("application/x-www-form-urlencoded") {
        parse_form(read_body(conn))
      } else {
        raise BadInput(
          "only application/x-www-form-urlencoded content-type bodies are supported on POST " +
          path,
        )
      }
    None => empty_form()
  }
}

///|
async fn read_body(conn : @http.ServerConnection) -> String {
  @async.with_timeout(5000, () => {
    let bytes : Array[Byte] = []
    while conn.read() is Some(chunk) {
      guard bytes.length() + chunk.length() <= 56 * 1024 else {
        raise BadInput("Body exceeds 56 KiB")
      }
      for byte in chunk {
        bytes.push(byte)
      }
    }
    @utf8.decode(Bytes::from_array(bytes))
  })
}

///|
fn required_value(value : String?, name : String) -> String raise BadInput {
  guard value is Some(value) && !value.is_empty() else {
    raise BadInput("Missing " + name)
  }
  value
}

///|
fn required(fields : Form, name : String) -> String raise BadInput {
  required_value(fields.get(name), name)
}

///|
fn parse_cookies_raw(raw : String) -> Map[String, String] raise BadInput {
  let fields : Map[String, String] = Map([])
  for part in raw.split(";") {
    let pair = part.trim().split("=").collect()
    if pair.length() == 2 {
      let key = pair[0].to_owned()
      guard !fields.contains(key) else { raise BadInput("Duplicate cookie") }
      fields[key] = pair[1].to_owned()
    }
  }
  fields
}

///|
/// Parsed request parameters, from a form body or a query string. Every name is
/// single-valued (RFC 6749 §3.1) except `resource`, which RFC 8707 §2 lets a
/// client repeat to name several resource servers.
struct Form {
  values : Map[String, String]
  resources : Array[String]
}

///|
fn Form::get(self : Form, name : String) -> String? {
  self.values.get(name)
}

///|
fn empty_form() -> Form {
  { values: Map([]), resources: [], }
}

///|
fn parse_form(raw : String) -> Form raise {
  guard raw.length() <= 56 * 1024 else {
    raise BadInput("Parameters exceed 56 KiB")
  }
  // An empty POST body is an empty parameter set (upstream querystring.parse).
  if raw.is_empty() {
    return empty_form()
  }
  let values : Map[String, String] = Map([])
  let resources : Array[String] = []
  for part in raw.split("&") {
    let pair = part.split("=").collect()
    guard pair.length() == 2 else { raise BadInput("Malformed parameters") }
    let key = form_decode(pair[0].to_owned())
    let value = form_decode(pair[1].to_owned())
    if key == "resource" {
      resources.push(value)
      continue
    }
    guard !values.contains(key) else { raise BadInput("Duplicate parameter") }
    values[key] = value
  }
  { values, resources, }
}

///|
fn form_decode(s : String) -> String raise BadInput {
  let bytes : Array[Byte] = []
  let raw = @utf8.encode(s)
  let mut i = 0
  while i < raw.length() {
    if raw[i] == b'%' {
      guard i + 2 < raw.length() else {
        raise BadInput("Invalid percent encoding")
      }
      let a = hex_digit(raw[i + 1].to_int())
      let b = hex_digit(raw[i + 2].to_int())
      guard a >= 0 && b >= 0 else { raise BadInput("Invalid percent encoding") }
      bytes.push((a * 16 + b).to_byte())
      i += 3
    } else {
      bytes.push(if raw[i] == b'+' { b' ' } else { raw[i] })
      i += 1
    }
  }
  @utf8.decode(Bytes::from_array(bytes)) catch {
    _ => raise BadInput("Parameters are not valid UTF-8")
  }
}

///|
fn hex_digit(n : Int32) -> Int32 {
  if n >= 48 && n <= 57 {
    n - 48
  } else if n >= 65 && n <= 70 {
    n - 55
  } else if n >= 97 && n <= 102 {
    n - 87
  } else {
    -1
  }
}

///|
/// A compact JWT answer (signed/encrypted introspection).
async fn respond_jwt(
  conn : @http.ServerConnection,
  body : String,
  headers : Map[@http.CaseInsensitiveString, String],
  content_type~ : String = "application/jwt",
) -> Unit {
  headers["Content-Type"] = content_type
  headers["Cache-Control"] = "no-store"
  headers["Connection"] = "close"
  headers["X-Content-Type-Options"] = "nosniff"
  send_host_response(conn, 200, "OK", extra_headers=headers)
  conn.write(@utf8.encode(body))
  conn.end_response()
}

///|
/// Whether an Accept header negotiates the RFC 9701 JWT introspection shape.
/// JSON stays the default unless the client explicitly names the JWT media type.
fn accepts_introspection_jwt(accept : String) -> Bool {
  accept.to_lower().contains("application/token-introspection+jwt")
}

///|
/// A JWT response with caller-supplied extra headers (UserInfo CORS). The caller
/// owns the map and must not reuse it after the response.
async fn send_jwt_with_headers(
  conn : @http.ServerConnection,
  code : Int32,
  body : String,
  headers : Map[@http.CaseInsensitiveString, String],
) -> Unit {
  headers["Content-Type"] = "application/jwt; charset=utf-8"
  headers["Cache-Control"] = "no-store"
  headers["Connection"] = "close"
  headers["X-Content-Type-Options"] = "nosniff"
  send_host_response(
    conn,
    code,
    if code == 200 {
      "OK"
    } else {
      "Error"
    },
    extra_headers=headers,
  )
  conn.write(@utf8.encode(body))
  conn.end_response()
}

///|
/// A text answer, for the metrics scrape: the content type and the body are both
/// plainly not JSON.
async fn respond_text(conn : @http.ServerConnection, body : String) -> Unit {
  send_host_response(conn, 200, "OK", extra_headers={
    "Content-Type": "text/plain; version=0.0.4; charset=utf-8",
    "Cache-Control": "no-store",
    "Connection": "close",
    "X-Content-Type-Options": "nosniff",
  })
  conn.write(@utf8.encode(body))
  conn.end_response()
}

///|
async fn respond(
  conn : @http.ServerConnection,
  code : Int32,
  body : Json,
) -> Unit {
  send_json_with_headers(conn, code, body, Map([]))
}

///|
/// A JSON answer with caller-supplied extra headers (CORS on UserInfo). The
/// caller owns the map and must not reuse it after the response.
async fn send_json_with_headers(
  conn : @http.ServerConnection,
  code : Int32,
  body : Json,
  headers : Map[@http.CaseInsensitiveString, String],
) -> Unit {
  headers["Content-Type"] = "application/json; charset=utf-8"
  headers["Cache-Control"] = "no-store"
  headers["Connection"] = "close"
  headers["X-Content-Type-Options"] = "nosniff"
  send_host_response(
    conn,
    code,
    if code == 200 {
      "OK"
    } else {
      "Error"
    },
    extra_headers=headers,
  )
  conn.write(@utf8.encode(body.stringify()))
  conn.end_response()
}

///|
/// UserInfo parameters for one request: GET reads the query string, POST reads the
/// form body (OIDC Core 5.3.1). `access_token` is only accepted from the body;
/// upstream ignores query-string tokens unless query tokens are enabled.
struct UserInfoParameters {
  scope : String?
  claims : String?
  access_token : String?
}

///|
fn parse_userinfo_parameters(
  raw : String,
  allow_access_token~ : Bool,
) -> UserInfoParameters raise BadInput {
  let mut scope : String? = None
  let mut claims : String? = None
  let mut access_token : String? = None
  if raw.is_empty() {
    return { scope, claims, access_token, }
  }
  for part in raw.split("&") {
    if part.is_empty() {
      continue
    }
    let segment = part.to_owned()
    let (key_part, value_part) = match segment.split_once("=") {
      Some((key, value)) => (key, value)
      None => (segment[:].to_owned(), "")
    }
    let key = form_decode(key_part.to_owned())
    let value = form_decode(value_part.to_owned())
    if key == "scope" {
      guard scope is None else {
        raise BadInput("'scope' parameter must not be provided twice")
      }
      scope = Some(value)
    } else if key == "claims" {
      guard claims is None else {
        raise BadInput("'claims' parameter must not be provided twice")
      }
      claims = Some(value)
    } else if key == "access_token" && allow_access_token {
      guard access_token is None else {
        raise BadInput("'access_token' parameter must not be provided twice")
      }
      access_token = Some(value)
    }
  }
  { scope, claims, access_token, }
}

///|
/// RFC 6750 §2.1: the Authorization header is `Bearer <token>` (or `DPoP <token>`
/// when a DPoP proof accompanies it), with an ASCII case-insensitive scheme and any
/// number of separating spaces, as upstream's bearer parser accepts.
fn userinfo_header_token(
  header : String?,
  has_dpop_proof : Bool,
) -> Result[String?, String] {
  match header {
    None => Ok(None)
    Some(raw) => {
      let trimmed = raw.trim().to_owned()
      if trimmed.is_empty() {
        return Ok(None)
      }
      let parts = trimmed.split(" ").filter(part => !part.is_empty()).collect()
      guard parts.length() == 2 else {
        return Err("invalid authorization header value format")
      }
      let scheme = parts[0].to_owned().to_lower()
      let token = parts[1].to_owned()
      if scheme == "dpop" {
        guard has_dpop_proof else { return Err("`DPoP` header not provided") }
        Ok(Some(token))
      } else if scheme == "bearer" {
        guard !has_dpop_proof else {
          return Err(
            "authorization header scheme must be `DPoP` when DPoP is used",
          )
        }
        Ok(Some(token))
      } else {
        Err("authorization header scheme must be `Bearer`")
      }
    }
  }
}

///|
/// Non-preflight CORS headers for the userinfo route (upstream's `CORS.userinfo`).
/// The caller removes `Access-Control-Allow-Origin` when the token's client does
/// not allow the browser origin.
fn userinfo_cors_headers(
  provider : @oidc.Provider,
  origin : String,
) -> Map[@http.CaseInsensitiveString, String] {
  let headers : Map[@http.CaseInsensitiveString, String] = Map([])
  headers["Vary"] = "Origin"
  headers["Access-Control-Allow-Origin"] = if origin.is_empty() {
    "*"
  } else {
    origin
  }
  headers["Access-Control-Expose-Headers"] = if provider.require_dpop_nonce() {
    "DPoP-Nonce,WWW-Authenticate"
  } else {
    "WWW-Authenticate"
  }
  headers
}

///|
/// The OPTIONS preflight answer: upstream's shared CORS middleware sets
/// `Access-Control-Max-Age: 3600`, `Access-Control-Allow-Methods: GET,POST`, and
/// echoes a requested header list. Without `Access-Control-Request-Method` it is
/// not a preflight and carries only `Vary: Origin`.
fn userinfo_preflight_headers(
  origin : String,
  request_method : String?,
  request_headers : String?,
) -> Map[@http.CaseInsensitiveString, String] {
  let headers : Map[@http.CaseInsensitiveString, String] = Map([])
  headers["Vary"] = "Origin"
  match request_method {
    Some(_) => {
      headers["Access-Control-Allow-Origin"] = if origin.is_empty() {
        "*"
      } else {
        origin
      }
      headers["Access-Control-Max-Age"] = "3600"
      headers["Access-Control-Allow-Methods"] = "GET,POST"
      match request_headers {
        Some(value) => headers["Access-Control-Allow-Headers"] = value
        None => ()
      }
    }
    None => ()
  }
  headers
}

///|
/// A UserInfo failure: JSON error document plus the RFC 6750 challenge and the
/// CORS headers already computed for this request.
async fn respond_userinfo_json_error(
  conn : @http.ServerConnection,
  status : Int32,
  status_text : String,
  challenge : String,
  error : String,
  description : String,
  headers : Map[@http.CaseInsensitiveString, String],
) -> Unit {
  // Koa (upstream's host framework) answers JSON errors with an explicit charset.
  headers["Content-Type"] = "application/json; charset=utf-8"
  headers["Cache-Control"] = "no-store"
  headers["Connection"] = "close"
  headers["X-Content-Type-Options"] = "nosniff"
  headers["WWW-Authenticate"] = challenge
  send_host_response(conn, status, status_text, extra_headers=headers)
  conn.write(
    @utf8.encode(
      Json::object({
        "error": Json::string(error),
        "error_description": Json::string(description),
      }).stringify(),
    ),
  )
  conn.end_response()
}

///|
/// RFC 6750 §3.1: a token that authenticated but lacks the requested scope
/// answers 403, a malformed request 400, and any other UserInfo failure is an
/// invalid token and answers 401.
fn userinfo_error_response(error : String) -> (Int32, String, String) {
  if error == "insufficient_scope" {
    (403, "Forbidden", "Bearer error=\"insufficient_scope\"")
  } else if error == "invalid_request" {
    (400, "Bad Request", "Bearer error=\"invalid_request\"")
  } else {
    (401, "Unauthorized", "Bearer error=\"invalid_token\"")
  }
}

///|
/// `max_age` arrives as decimal text; a value that is not an integer is a
/// request error rather than a silently ignored parameter.
fn parse_max_age(raw : String?) -> Int64? raise BadInput {
  match raw {
    Some(text) => {
      let value : Int64 = @string.from_str(text) catch {
        _ => raise BadInput("max_age must be an integer")
      }
      Some(value)
    }
    None => None
  }
}

///|
/// CIBA `requested_expiry`: an optional lifetime in seconds for the backchannel
/// request. A value that is not an integer is a request error, not a silent
/// default.
fn parse_seconds(raw : String?) -> Int64? raise BadInput {
  match raw {
    Some(text) => {
      let value : Int64 = @string.from_str(text) catch {
        _ => raise BadInput("requested_expiry must be an integer")
      }
      Some(value)
    }
    None => None
  }
}

///|
/// RFC 8705 §3.1: the certificate thumbprint is the base64url SHA-256 of the
/// DER certificate. A terminating proxy forwards the DER (base64) and this
/// server hashes it, so the binding never depends on the proxy's arithmetic.
/// Only consulted when the deployment enabled certificate-bound tokens.
fn client_cert_thumbprint(
  enabled : Bool,
  header : String?,
) -> String? raise BadInput {
  guard enabled else { return None }
  if header is Some(value) &&
    (value.has_prefix("-----BEGIN") || value.to_upper().has_prefix("%2D%2D")) {
    let pem = if value.contains("%") { form_decode(value) } else { value }
    return match @oidc.certificate_thumbprint(pem) {
      Ok(thumbprint) => Some(thumbprint)
      Err(reason) => raise BadInput(reason)
    }
  }
  let der = match header {
    Some(value) => {
      guard !value.trim().is_empty() else {
        raise BadInput("Empty client certificate header")
      }
      @base64.decode(value.trim()) catch {
        _ => raise BadInput("Malformed client certificate header")
      }
    }
    None => return None
  }
  Some(
    @base64.encode(@sha2.hash(der, kind=Sha256), padding=false, url_safe=true),
  )
}

///|
/// RFC 9449 §8: a proof without the current nonce is answered with
/// `use_dpop_nonce` and the value to use next. The token endpoint answers 400;
/// a protected resource answers 401 with the DPoP challenge.
async fn respond_dpop_nonce(
  conn : @http.ServerConnection,
  status : Int32,
  nonce : String,
  message : String,
  extra_headers~ : Map[@http.CaseInsensitiveString, String]? = None,
) -> Unit {
  let headers : Map[@http.CaseInsensitiveString, String] = match extra_headers {
    Some(existing) => existing
    None => Map([])
  }
  headers["Content-Type"] = "application/json; charset=utf-8"
  headers["Cache-Control"] = "no-store"
  headers["Connection"] = "close"
  headers["DPoP-Nonce"] = nonce
  if status == 401 {
    headers["WWW-Authenticate"] = @oidc.dpop_nonce_challenge(status)
    send_host_response(conn, status, "Unauthorized", extra_headers=headers)
  } else {
    send_host_response(conn, status, "Bad Request", extra_headers=headers)
  }
  conn.write(
    @utf8.encode(
      Json::object({
        "error": Json::string("use_dpop_nonce"),
        "error_description": Json::string(message),
      }).stringify(),
    ),
  )
  conn.end_response()
}

///|
/// RS256-sign `claims` with an explicit JOSE type, so ID Tokens, access tokens
/// and JARM responses each announce what they are.
fn sign_jwt(
  key : @rsa.PrivateKey,
  kid : String,
  typ : String,
  claims : Json,
) -> String {
  // Upstream omits `typ` for an ID Token and sets it for the other JOSE types;
  // an empty `typ` means the header carries only alg and kid.
  let header_fields = if typ.is_empty() {
    "{\"alg\":\"RS256\",\"kid\":\"" + kid + "\"}"
  } else {
    "{\"alg\":\"RS256\",\"typ\":\"" + typ + "\",\"kid\":\"" + kid + "\"}"
  }
  let header = @base64.encode(
    @utf8.encode(header_fields),
    padding=false,
    url_safe=true,
  )
  let input = header +
    "." +
    @base64.encode(
      @utf8.encode(claims.stringify()),
      padding=false,
      url_safe=true,
    )
  input +
  "." +
  @base64.encode(key.sign(@utf8.encode(input)), padding=false, url_safe=true)
}

///|
/// A route's CORS profile, from upstream `lib/helpers/initialize_app.js`'s `CORS`
/// table: the methods a preflight may ask for, whether the route is client-based
/// (a browser Origin must match one of the client's redirect origins), and which
/// response headers are exposed to browser script.
struct CorsProfile {
  allow_methods : String
  expose_dpop : Bool
  expose_www : Bool
  client_based : Bool
}

///|
/// The profile of a path for the features this deployment has on. Routes upstream
/// mounts without the shared CORS middleware (the authorization and logout pages,
/// registration, CIBA, the device verification pages) have none.
fn route_cors_profile(
  provider : @oidc.Provider,
  path : StringView,
) -> CorsProfile? {
  let routes = provider.routes()
  let features = provider.features()
  if path == "/.well-known/openid-configuration" ||
    path == "/.well-known/oauth-authorization-server" ||
    (path == "/.well-known/openid-credential-issuer" && features.openid4vci()) ||
    path == routes.jwks() {
    Some({
      allow_methods: "GET",
      expose_dpop: false,
      expose_www: false,
      client_based: false,
    })
  } else if path == routes.token() {
    // CORS.clientWithDPoP: Authorization, DPoP-Nonce, WWW-Authenticate exposed.
    Some({
      allow_methods: "POST",
      expose_dpop: true,
      expose_www: true,
      client_based: true,
    })
  } else if path == routes.revocation() && features.revocation() {
    // CORS.client: the DPoP nonce is not exposed on the revocation route.
    Some({
      allow_methods: "POST",
      expose_dpop: false,
      expose_www: true,
      client_based: true,
    })
  } else if path == routes.introspection() && features.introspection() {
    Some({
      allow_methods: "POST",
      expose_dpop: false,
      expose_www: true,
      client_based: true,
    })
  } else if path == routes.device_authorization() && features.device_flow() {
    Some({
      allow_methods: "POST",
      expose_dpop: false,
      expose_www: true,
      client_based: true,
    })
  } else if path == routes.pushed_authorization_request() &&
    features.pushed_authorization_requests() {
    Some({
      allow_methods: "POST",
      expose_dpop: true,
      expose_www: true,
      client_based: true,
    })
  } else if path == routes.credential() && features.openid4vci() {
    // CORS.credential: DPoP-Nonce and WWW-Authenticate exposed.
    Some({
      allow_methods: "POST",
      expose_dpop: true,
      expose_www: true,
      client_based: true,
    })
  } else if path == routes.challenge() && features.attest_client_auth() {
    // CORS.challenge: allow POST, expose DPoP-Nonce, not WWW-Authenticate.
    Some({
      allow_methods: "POST",
      expose_dpop: true,
      expose_www: false,
      client_based: false,
    })
  } else {
    None
  }
}

///|
/// The non-preflight CORS headers of a profile: `Vary: Origin`, the echoed Origin
/// (or `*` when the request carries none), and the exposed response headers.
fn cors_response_headers(
  profile : CorsProfile,
  origin : String,
  dpop_nonce : Bool,
) -> Map[@http.CaseInsensitiveString, String] {
  let headers : Map[@http.CaseInsensitiveString, String] = Map([])
  headers["Vary"] = "Origin"
  headers["Access-Control-Allow-Origin"] = if origin.is_empty() {
    "*"
  } else {
    origin
  }
  let exposed : Array[String] = []
  if profile.expose_dpop && dpop_nonce {
    exposed.push("DPoP-Nonce")
  }
  if profile.expose_www {
    exposed.push("WWW-Authenticate")
  }
  if !exposed.is_empty() {
    headers["Access-Control-Expose-Headers"] = exposed.join(",")
  }
  headers
}

///|
/// The OPTIONS preflight answer: `Access-Control-Max-Age: 3600`, the profile's
/// allowed methods and a requested header list echoed back. Without an
/// `Access-Control-Request-Method` header this is not a preflight, so only
/// `Vary: Origin` is set.
fn cors_preflight_headers(
  profile : CorsProfile,
  origin : String,
  request_method : String?,
  request_headers : String?,
) -> Map[@http.CaseInsensitiveString, String] {
  let headers : Map[@http.CaseInsensitiveString, String] = Map([])
  headers["Vary"] = "Origin"
  match request_method {
    Some(_) => {
      headers["Access-Control-Allow-Origin"] = if origin.is_empty() {
        "*"
      } else {
        origin
      }
      headers["Access-Control-Max-Age"] = "3600"
      headers["Access-Control-Allow-Methods"] = profile.allow_methods
      match request_headers {
        Some(value) => headers["Access-Control-Allow-Headers"] = value
        None => ()
      }
    }
    None => ()
  }
  headers
}

///|
/// Upstream's clientBasedCORS refusal: `InvalidRequest` naming the refused origin
/// and the client it was checked against.
fn origin_not_allowed_error(origin : String, client_id : String) -> Json {
  {
    "error": "invalid_request",
    "error_description": "origin " +
    origin +
    " not allowed for client: " +
    client_id,
  }
}

///|
/// The client a token-endpoint request authenticates as, when its Origin is not
/// one of that client's redirect origins; None otherwise. `remember=false` keeps
/// this read-only so the endpoint's real client authentication is the one that
/// records JWT assertion ids.
fn token_cors_denied_client(
  provider : @oidc.Provider,
  headers : Map[@http.CaseInsensitiveString, String],
  fields : Form,
  enabled : Bool,
  origin : String,
  now_value : Int64,
) -> String? {
  if !enabled || origin.is_empty() {
    return None
  }
  let credentials = resolve_client(
    headers.get("Authorization").unwrap_or(""),
    fields,
    headers.get("X-Client-Cert-Subject"),
    attestation=headers.get("OAuth-Client-Attestation"),
  ) catch {
    _ => return None
  }
  let (client_id, secret, assertion, assertion_type, tls_subject) = credentials
  match
    provider.authenticate_client(
      client_id,
      secret~,
      assertion~,
      assertion_type~,
      tls_subject~,
      tls_context=mtls_request_context(provider, headers),
      attestation=headers.get("OAuth-Client-Attestation"),
      attestation_pop=headers.get("OAuth-Client-Attestation-Pop"),
      dpop_proof=headers.get("DPoP"),
      audience=provider.issuer() + "/token",
      now=now_value,
      remember=false,
    ) {
    Ok(client) =>
      if provider.allows_cors_origin(origin, client) {
        None
      } else {
        Some(client.client_id)
      }
    Err(_) => None
  }
}

///|
/// Whether the challenge endpoint is mounted: it serves the OpenID4VCI nonce
/// endpoint, DPoP nonces and attestation challenges (upstream mounts it when
/// openid4vci, a DPoP nonce requirement or attestClientAuth needs it).
fn challenge_enabled(provider : @oidc.Provider) -> Bool {
  let features = provider.features()
  features.openid4vci() ||
  features.attest_client_auth() ||
  provider.require_dpop_nonce()
}

///|
/// Build the `POST /challenge` answer (upstream `lib/actions/challenge.js`):
/// a JSON body with `c_nonce` for openid4vci and `attestation_challenge` for
/// attestation client auth, plus the `DPoP-Nonce`,
/// `OAuth-Client-Attestation-Challenge` and cache headers the answer carries.
fn challenge_response(
  provider : @oidc.Provider,
  engine : @oidc.AuthorizationServer,
  now : Int64,
  dpop_nonce : @oidc.DpopNonce,
  random : () -> String,
) -> (Map[String, Json], Map[@http.CaseInsensitiveString, String]) {
  let body : Map[String, Json] = Map([])
  let headers : Map[@http.CaseInsensitiveString, String] = Map([])
  let features = provider.features()
  if features.openid4vci() {
    body["c_nonce"] = Json::string(engine.issue_vci_nonce())
    body["c_nonce_expires_in"] = Json::number(
      @oidc.vci_nonce_lifetime.to_double(),
    )
  }
  if features.attest_client_auth() {
    match provider.attest_challenge_next(now) {
      Some(challenge) => {
        body["attestation_challenge"] = Json::string(challenge)
        headers["OAuth-Client-Attestation-Challenge"] = challenge
      }
      None => ()
    }
  }
  if provider.require_dpop_nonce() {
    headers["DPoP-Nonce"] = @oidc.dpop_nonce_for(dpop_nonce, random, now)
  }
  headers["Cache-Control"] = "no-store"
  (body, headers)
}
