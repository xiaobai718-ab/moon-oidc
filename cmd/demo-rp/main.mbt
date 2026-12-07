///|
/// A small relying party that performs a real browser redirect, receives the
/// authorization code on its own callback, exchanges it with PKCE, calls
/// UserInfo and can start an RP-initiated logout. It is a demo application, not
/// a general-purpose RP library.
///
/// Environment: MOON_OIDC_PROVIDER, MOON_RP_PORT, MOON_RP_CLIENT,
/// MOON_RP_REDIRECT, MOON_RP_SCOPES.
struct Flow {
  verifier : String
}

///|
fn b64(bytes : Bytes) -> String {
  @base64.encode(bytes, padding=false, url_safe=true)
}

///|
fn random_id() -> String {
  guard @env.rand(32) is Some(bytes) else { abort("OS entropy unavailable") }
  b64(bytes)
}

///|
fn sha256_b64(value : String) -> String {
  b64(@sha2.hash(@utf8.encode(value), kind=Sha256))
}

///|
fn html_escape(value : String) -> String {
  let out = StringBuilder()
  for c in value {
    if c == '<' {
      out.write_string("&lt;")
    } else if c == '>' {
      out.write_string("&gt;")
    } else if c == '&' {
      out.write_string("&amp;")
    } else if c == '"' {
      out.write_string("&quot;")
    } else {
      out.write_char(c)
    }
  }
  out.to_string()
}

///|
/// Callback parameters are base64url values in this application, so plain
/// splitting is enough and no percent-decoding is needed.
fn query_params(raw : String) -> Map[String, String] {
  let params : Map[String, String] = Map([])
  for part in raw.split("&") {
    let pieces = part.split("=").collect()
    if pieces.length() >= 2 {
      params[pieces[0].to_owned()] = pieces[1:].join("=")
    }
  }
  params
}

///|
struct Config {
  provider : String
  port : String
  client_id : String
  redirect_uri : String
  scopes : String
}

///|
fn config() -> Config {
  {
    provider: @env.get_env_var("MOON_OIDC_PROVIDER").unwrap_or(
      "http://127.0.0.1:3000",
    ),
    port: @env.get_env_var("MOON_RP_PORT").unwrap_or("8080"),
    client_id: @env.get_env_var("MOON_RP_CLIENT").unwrap_or("demo-web"),
    redirect_uri: @env.get_env_var("MOON_RP_REDIRECT").unwrap_or(
      "http://127.0.0.1:8080/callback",
    ),
    scopes: @env.get_env_var("MOON_RP_SCOPES").unwrap_or("openid profile email"),
  }
}

///|
async fn page(
  conn : @http.ServerConnection,
  status : Int32,
  title : String,
  body : String,
) -> Unit {
  let document = "<!doctype html><html lang='zh'><meta charset='utf-8'><title>" +
    html_escape(title) +
    "</title><h1>" +
    html_escape(title) +
    "</h1>" +
    body +
    "</html>"
  conn.send_response(status, "OK", extra_headers={
    "Content-Type": "text/html; charset=utf-8",
    "Cache-Control": "no-store",
    "Connection": "close",
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
    "Referrer-Policy": "no-referrer",
  })
  conn.write(@utf8.encode(document))
  conn.end_response()
}

///|
fn form_encode(value : String) -> String {
  @oidc.form_encode(value)
}

///|
async fn exchange_code(
  config : Config,
  code : String,
  verifier : String,
) -> Json {
  let body = "grant_type=authorization_code&client_id=" +
    form_encode(config.client_id) +
    "&redirect_uri=" +
    form_encode(config.redirect_uri) +
    "&code=" +
    form_encode(code) +
    "&code_verifier=" +
    form_encode(verifier)
  let response = @http.post_text(config.provider + "/token", body, headers={
    "Content-Type": "application/x-www-form-urlencoded",
  }) catch {
    _ => return { "error": "network_error" }
  }
  let (head, message) = response
  let text = message.text()
  if head.code != 200 {
    return { "error": "token_endpoint", "status": head.code, "body": text }
  }
  @json.parse(text) catch {
    _ => { "error": "invalid_token_response" }
  }
}

///|
async fn userinfo(config : Config, access_token : String) -> Json {
  let response = @http.get(config.provider + "/userinfo", headers={
    "Authorization": "Bearer " + access_token,
  }) catch {
    _ => return { "error": "network_error" }
  }
  let (head, message) = response
  if head.code != 200 {
    return { "error": "userinfo", "status": head.code }
  }
  @json.parse(message.text()) catch {
    _ => { "error": "invalid_userinfo" }
  }
}

///|
async fn main {
  let config = config()
  let flows : Map[String, Flow] = Map([])
  let server = @http.Server(@socket.Addr::parse("127.0.0.1:" + config.port))
  defer server.close()
  println(
    "MoonOIDC demo RP: http://127.0.0.1:" +
    config.port +
    " client=" +
    config.client_id +
    " provider=" +
    config.provider,
  )
  server.run_forever(
    (req, conn) => {
      try {
        let path = req.path.split("?").next().unwrap_or("")
        if req.meth == Get && path == "/" {
          let verifier = random_id()
          let state = random_id()
          flows[state] = { verifier, }
          let location = config.provider +
            "/authorize?client_id=" +
            form_encode(config.client_id) +
            "&redirect_uri=" +
            form_encode(config.redirect_uri) +
            "&response_type=code&scope=" +
            form_encode(config.scopes) +
            "&state=" +
            form_encode(state) +
            "&code_challenge=" +
            sha256_b64(verifier) +
            "&code_challenge_method=S256&nonce=" +
            form_encode(random_id())
          conn.send_response(302, "Found", extra_headers={
            "Location": location,
            "Cache-Control": "no-store",
            "Connection": "close",
          })
          conn.end_response()
        } else if req.meth == Get && path == "/callback" {
          let query = req.path.split("?").collect()
          let params = if query.length() == 2 {
            query_params(query[1].to_owned())
          } else {
            Map([])
          }
          let state = params.get("state").unwrap_or("")
          let code = params.get("code").unwrap_or("")
          match flows.get(state) {
            None =>
              page(
                conn, 400, "回调无效", "<p>缺少 code 或 state 不匹配。</p>",
              )
            Some(flow) => {
              flows.remove(state)
              if code.is_empty() {
                page(conn, 400, "回调无效", "<p>缺少授权码。</p>")
              } else {
                let tokens = exchange_code(config, code, flow.verifier)
                match tokens {
                  { "access_token": String(access), .. } => {
                    let info = userinfo(config, access)
                    let rows = StringBuilder()
                    match info {
                      Object(fields) =>
                        for key, value in fields {
                          rows.write_string(
                            "<li><strong>" +
                            html_escape(key) +
                            "</strong>: " +
                            html_escape(value.stringify()) +
                            "</li>",
                          )
                        }
                      _ =>
                        rows.write_string(
                          "<li>" + html_escape(info.stringify()) + "</li>",
                        )
                    }
                    page(
                      conn,
                      200,
                      "登录成功",
                      "<p>应用 " +
                      html_escape(config.client_id) +
                      " 已完成授权码 + PKCE 交换。</p><ul>" +
                      rows.to_string() +
                      "</ul><p><a href='/logout'>退出登录</a></p>",
                    )
                  }
                  _ =>
                    page(
                      conn,
                      400,
                      "换取令牌失败",
                      "<pre>" + html_escape(tokens.stringify()) + "</pre>",
                    )
                }
              }
            }
          }
        } else if req.meth == Get && path == "/logout" {
          let location = config.provider +
            "/end_session?client_id=" +
            form_encode(config.client_id) +
            "&post_logout_redirect_uri=" +
            form_encode("http://127.0.0.1:" + config.port + "/after-logout") +
            "&state=" +
            form_encode(random_id())
          conn.send_response(302, "Found", extra_headers={
            "Location": location,
            "Cache-Control": "no-store",
            "Connection": "close",
          })
          conn.end_response()
        } else if req.meth == Get && path == "/after-logout" {
          page(
            conn, 200, "已退出", "<p>浏览器会话已在 MoonOIDC 结束。</p>",
          )
        } else {
          page(conn, 404, "未找到", "<p>未知路径。</p>")
        }
      } catch {
        _ => page(conn, 500, "错误", "<p>应用内部错误。</p>")
      }
    },
    allow_failure=true,
    max_connections=16,
  )
}
