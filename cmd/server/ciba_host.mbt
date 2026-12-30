///|
let ciba_forms : Map[String, (String, Int64)] = Map([])

///|
fn configure_ciba_host(
  provider : @oidc.Provider,
  engine : @oidc.AuthorizationServer,
  accounts : @oidc.AccountStore,
  state_path : String,
) -> Unit {
  engine.set_ciba_hooks(
    @oidc.CibaHooks::new(
      resolve_hint=Some((context, kind, value) => {
        if kind == "login_hint" {
          let account = match accounts.account_async(value) {
            Ok(account) => account
            Err(reason) =>
              return Err(@oidc.OAuthError::{
                error: "server_error",
                error_description: reason,
              })
          }
          let resolved = match account {
            Some(account) => Some(account)
            None => accounts.resolve_login_hint(value)
          }
          return Ok(resolved.map(account => account.subject))
        }
        if kind == "id_token_hint" {
          let payload = verify_logout_hint(
            value,
            provider,
            (@env.now() / 1000).reinterpret_as_int64(),
          ) catch {
            _ =>
              return Err(@oidc.OAuthError::{
                error: "invalid_request",
                error_description: "Invalid id_token_hint",
              })
          }
          guard id_token_audience(payload) == Some(context.client.client_id) else {
            return Err(@oidc.OAuthError::{
              error: "invalid_request",
              error_description: "id_token_hint audience mismatch",
            })
          }
          return Ok(id_token_string_claim(payload, "sub"))
        }
        Err(@oidc.OAuthError::{
          error: "invalid_request",
          error_description: "A login_hint_token resolver must be configured by the host",
        })
      }),
      trigger=Some((context, _) => {
        guard provider.features().dev_interactions() else {
          return Err(@oidc.OAuthError::{
            error: "server_error",
            error_description: "Configure an authentication-device trigger in the host",
          })
        }
        persist_state(engine, state_path)
        if context.auth_req_id is Some(id) {
          println(
            "CIBA authentication device: " +
            provider.issuer() +
            provider.routes().backchannel_authentication() +
            "/" +
            id,
          )
        }
        Ok(())
      }),
      notify=Some((endpoint, token, body) => {
        persist_state(engine, state_path)
        send_ciba_notification(provider, endpoint, token, body)
      }),
    ),
  )
}

///|
async fn send_ciba_notification(
  provider : @oidc.Provider,
  endpoint : String,
  token : String,
  body : Json,
) -> Result[Unit, @oidc.OAuthError] {
  let status = @async.with_timeout(2500, () => {
    match provider.fetch_adapter() {
      Some(fetch) =>
        match
          fetch({
            url: endpoint,
            http_method: "POST",
            headers: {
              "authorization": "Bearer " + token,
              "content-type": "application/json",
            },
            body: @utf8.encode(body.stringify()),
            purpose: "ciba_ping",
            client_id: None,
            redirect: "manual",
            timeout_ms: 2500,
            max_response_bytes: 65536,
          }) {
          Ok(response) => Ok(response.status)
          Err(error) => Err(error)
        }
      None => {
        let (header, _) = @http.post_json(endpoint, body, headers={
          "Authorization": "Bearer " + token,
        }) catch {
          _ => return Err("notification request failed")
        }
        Ok(header.code)
      }
    }
  }) catch {
    _ => Err("notification timed out")
  }
  match status {
    Ok(200 | 204) => Ok(())
    _ =>
      Err(@oidc.OAuthError::{
        error: "temporarily_unavailable",
        error_description: "Client notification endpoint did not accept the response",
      })
  }
}

///|
async fn handle_ciba_device(
  provider : @oidc.Provider,
  engine : @oidc.AuthorizationServer,
  accounts : @oidc.AccountStore,
  req : @http.RequestHeader,
  conn : @http.ServerConnection,
  id : String,
  state_path : String,
  now : Int64,
) -> Unit {
  guard !id.is_empty() && !id.contains("/") else {
    raise BadInput("Unknown authentication device request")
  }
  guard engine.ciba_info(id) is Some(info) else {
    raise BadInput("Backchannel request is expired or already handled")
  }
  for (key, (_, expires)) in ciba_forms.to_array() {
    if expires <= now {
      ciba_forms.remove(key)
    }
  }
  if req.meth == Get {
    guard ciba_forms.length() < 1024 else {
      raise BadInput("Too many pending authentication forms")
    }
    let csrf = random_id()
    ciba_forms[csrf] = (
      id,
      now + provider.ttl().backchannel_authentication_request(),
    )
    let action = provider.routes().backchannel_authentication() + "/" + id
    let title = "<!doctype html><html lang='zh'><meta charset='utf-8'><title>MoonOIDC 设备认证</title><h1>确认登录请求</h1>"
    let page = title +
      "<pre>" +
      html_escape(info.stringify()) +
      "</pre><form method='post' action='" +
      html_escape(action) +
      "'><input type='hidden' name='csrf' value='" +
      csrf +
      "'><label>用户名 <input name='username' autocomplete='username' required></label><label>密码 <input name='password' type='password' autocomplete='current-password' required></label><button name='consent' value='yes'>允许</button><button name='consent' value='no'>拒绝</button></form></html>"
    send_host_response(conn, 200, "OK", extra_headers={
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-store",
      "Content-Security-Policy": "default-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
      "Set-Cookie": "_ciba_csrf=" +
      csrf +
      "; Path=" +
      provider.routes().backchannel_authentication() +
      "; HttpOnly; SameSite=Lax" +
      (if provider.issuer().has_prefix("https://") { "; Secure" } else { "" }),
    })
    conn.write(@utf8.encode(page))
    conn.end_response()
    return
  }
  guard req.headers.get("Origin") == Some(provider.issuer()) else {
    raise BadInput("Origin mismatch")
  }
  let fields = parse_form(read_body(conn))
  let csrf = required(fields, "csrf")
  let cookies = parse_cookies(req.headers.get("Cookie").unwrap_or(""))
  guard cookies.get("_ciba_csrf") == Some(csrf) &&
    ciba_forms.get(csrf) is Some((request_id, expiry)) &&
    request_id == id &&
    expiry > now else {
    raise BadInput("Invalid authentication form binding")
  }
  let authenticated = match
    accounts.authenticate_async(
      fields.get("username").unwrap_or(""),
      fields.get("password").unwrap_or(""),
    ) {
    Ok(account) => account
    Err(reason) => {
      respond(conn, 500, {
        "error": "server_error",
        "error_description": reason,
      })
      return
    }
  }
  let account = match authenticated {
    Some(account) => account
    None => {
      respond(conn, 400, {
        "error": "access_denied",
        "error_description": "Invalid username or password",
      })
      return
    }
  }
  let result = engine.ciba_approve_async(
    id,
    account.subject,
    now,
    consent=fields.get("consent") == Some("yes"),
  )
  persist_state(engine, state_path)
  ciba_forms.remove(csrf)
  match result {
    Ok(_) =>
      send_html_page(
        conn,
        device_result_page(
          "认证完成", "客户端可以继续获取授权结果。",
        ),
      )
    Err(error) => respond(conn, 400, @json.ToJson::to_json(error))
  }
}
