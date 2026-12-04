///|
/// Development account adapter; all protocol state is in the reusable library.
struct SystemEntropy {}

///|
impl @moonseed.Source for SystemEntropy with fn fill(_, target) {
  guard @env.rand(target.length()) is Some(bytes) else {
    raise @moonseed.Unavailable::Platform
  }
  for i = 0; i < target.length(); i = i + 1 {
    target[i] = bytes[i]
  }
}

///|
fn random_id() -> String {
  guard @env.rand(32) is Some(bytes) else { abort("OS entropy unavailable") }
  @base64.encode(bytes, padding=false, url_safe=true)
}

///|
suberror BadInput {
  BadInput(String)
}

///|
async fn main {
  let port = @env.get_env_var("MOON_OIDC_PORT").unwrap_or("3000")
  let issuer = "http://127.0.0.1:" + port
  let provider = @oidc.Provider::new(
    issuer,
    [
      {
        client_id: "demo-web",
        redirect_uris: ["http://127.0.0.1:8080/callback"],
        scopes: ["openid", "profile", "email"],
      },
    ],
    allow_loopback_http=true,
  ).unwrap()
  let password = @env.get_env_var("MOON_OIDC_DEMO_PASSWORD").unwrap_or(
    "demo-password",
  )
  guard !password.is_empty() else { abort("Empty demo password") }
  println("Generating ephemeral RSA-2048 signing key...")
  let key = @rsa.PrivateKey::generate(
    SystemEntropy::{ },
    bits=2048,
    digest=Sha256,
    scheme=Pkcs1,
  )
  let public = key.public()
  let jwks : Json = {
    "keys": [
      {
        "kty": "RSA",
        "use": "sig",
        "alg": "RS256",
        "kid": "ephemeral",
        "n": @base64.encode(public.modulus(), padding=false, url_safe=true),
        "e": @base64.encode(public.exponent(), padding=false, url_safe=true),
      },
    ],
  }
  let engine = @oidc.AuthorizationServer::new(
    provider,
    clock=() => (@env.now() / 1000).reinterpret_as_int64(),
    random=random_id,
    sign=claims => {
      let header = @base64.encode(
        b"{\"alg\":\"RS256\",\"typ\":\"JWT\",\"kid\":\"ephemeral\"}",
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
      @base64.encode(
        key.sign(@utf8.encode(input)),
        padding=false,
        url_safe=true,
      )
    },
  )
  let metadata : Json = {
    "issuer": issuer,
    "authorization_endpoint": issuer + "/authorize",
    "token_endpoint": issuer + "/token",
    "jwks_uri": issuer + "/jwks",
    "userinfo_endpoint": issuer + "/userinfo",
    "response_types_supported": ["code"],
    "grant_types_supported": ["authorization_code"],
    "subject_types_supported": ["public"],
    "id_token_signing_alg_values_supported": ["RS256"],
    "token_endpoint_auth_methods_supported": ["none"],
    "code_challenge_methods_supported": ["S256"],
    "scopes_supported": ["openid", "profile", "email"],
    "claims_supported": [
      "sub", "iss", "aud", "exp", "iat", "nonce", "auth_time", "name", "email", "email_verified",
    ],
  }
  let server = @http.Server(@socket.Addr::parse("127.0.0.1:" + port))
  defer server.close()
  println("MoonOIDC M1: " + issuer + " (loopback demo account: alice)")
  server.run_forever(
    (req, conn) => {
      try {
        let path = req.path.split("?").next().unwrap_or("")
        if req.meth == Get && path == "/health" {
          respond(conn, 200, { "milestone": "M1", "token_issuance": true })
        } else if req.meth == Get && path == "/.well-known/openid-configuration" {
          respond(conn, 200, metadata)
        } else if req.meth == Get && path == "/jwks" {
          respond(conn, 200, jwks)
        } else if req.meth == Get && path == "/authorize" {
          let query = req.path.split("?").collect()
          guard query.length() == 2 else {
            raise BadInput("Missing authorization parameters")
          }
          let fields = parse_form(query[1].to_owned())
          let request : @oidc.AuthorizationRequest = {
            client_id: required(fields, "client_id"),
            redirect_uri: required(fields, "redirect_uri"),
            response_type: required(fields, "response_type"),
            scope: required(fields, "scope"),
            code_challenge: required(fields, "code_challenge"),
            code_challenge_method: required(fields, "code_challenge_method"),
            state: fields.get("state"),
            nonce: fields.get("nonce"),
          }
          let browser = random_id()
          match engine.begin(request, browser) {
            Err(e) => respond(conn, 400, @json.ToJson::to_json(e))
            Ok(id) => {
              conn.send_response(200, "OK", extra_headers={
                "Content-Type": "text/html; charset=utf-8",
                "Cache-Control": "no-store",
                "Connection": "close",
                "Content-Security-Policy": "default-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
                "Referrer-Policy": "no-referrer",
                "Set-Cookie": "moon_oidc=" +
                browser +
                "; HttpOnly; SameSite=Lax; Path=/login; Max-Age=300",
              })
              let html = "<!doctype html><html lang='zh'><meta charset='utf-8'><title>MoonOIDC 登录与授权</title>" +
                "<h1>MoonOIDC 登录与授权</h1><p>本地演示：demo-web 请求身份信息。账号 alice，默认密码 demo-password。</p>" +
                "<form method='post' action='/login'><input type='hidden' name='interaction' value='" +
                id +
                "'>" +
                "<label>用户名 <input name='username' autocomplete='username' required></label>" +
                "<label>密码 <input name='password' type='password' autocomplete='current-password' required></label>" +
                "<button name='consent' value='yes'>登录并允许此应用</button>" +
                "<button name='consent' value='no'>登录并拒绝授权</button></form></html>"
              conn.write(@utf8.encode(html))
              conn.end_response()
            }
          }
        } else if req.meth == Post && path == "/login" {
          if req.headers.get("Origin") is Some(origin) {
            guard origin == issuer else { raise BadInput("Origin mismatch") }
          }
          let fields = parse_form(read_body(conn))
          let cookies = parse_cookies(req.headers.get("Cookie").unwrap_or(""))
          let subject = if fields.get("username") == Some("alice") &&
            fields.get("password") == Some(password) {
            Some("demo-user")
          } else {
            None
          }
          match
            engine.login(
              required(fields, "interaction"),
              required(cookies, "moon_oidc"),
              subject,
              consent=fields.get("consent") == Some("yes"),
            ) {
            Err(e) => respond(conn, 400, @json.ToJson::to_json(e))
            Ok((uri, query)) => {
              let suffix = query.unwrap_or("")
              let location = uri +
                (if uri.contains("?") { "&" } else { "?" }) +
                suffix
              conn.send_response(302, "Found", extra_headers={
                "Location": location,
                "Cache-Control": "no-store",
                "Connection": "close",
                "Referrer-Policy": "no-referrer",
                "Set-Cookie": "moon_oidc=; HttpOnly; SameSite=Lax; Path=/login; Max-Age=0",
              })
              conn.end_response()
            }
          }
        } else if req.meth == Post && path == "/token" {
          guard req.headers
            .get("Content-Type")
            .unwrap_or("")
            .has_prefix("application/x-www-form-urlencoded") else {
            raise BadInput("Expected form-encoded token request")
          }
          let fields = parse_form(read_body(conn))
          if fields.get("grant_type") != Some("authorization_code") {
            respond(conn, 400, { "error": "unsupported_grant_type" })
          } else {
            match
              engine.exchange(
                required(fields, "code"),
                required(fields, "client_id"),
                required(fields, "redirect_uri"),
                required(fields, "code_verifier"),
              ) {
              Ok(tokens) => respond(conn, 200, tokens)
              Err(e) => respond(conn, 400, @json.ToJson::to_json(e))
            }
          }
        } else if req.meth == Get && path == "/userinfo" {
          let auth = req.headers.get("Authorization").unwrap_or("")
          let token = if auth.has_prefix("Bearer ") {
            auth[7:].to_owned()
          } else {
            ""
          }
          match engine.userinfo(token) {
            Ok(info) => respond(conn, 200, info)
            Err(e) => {
              conn.send_response(401, "Unauthorized", extra_headers={
                "Content-Type": "application/json",
                "Cache-Control": "no-store",
                "Connection": "close",
                "WWW-Authenticate": "Bearer error=\"invalid_token\"",
              })
              conn.write(@utf8.encode(@json.ToJson::to_json(e).stringify()))
              conn.end_response()
            }
          }
        } else {
          respond(conn, 404, { "error": "not_found" })
        }
      } catch {
        BadInput(message) =>
          respond(conn, 400, {
            "error": "invalid_request",
            "error_description": message,
          })
        _ => respond(conn, 500, { "error": "server_error" })
      }
    },
    allow_failure=true,
    max_connections=32,
  )
}

///|
async fn read_body(conn : @http.ServerConnection) -> String {
  @async.with_timeout(5000, () => {
    let bytes : Array[Byte] = []
    while conn.read() is Some(chunk) {
      guard bytes.length() + chunk.length() <= 8192 else {
        raise BadInput("Body exceeds 8 KiB")
      }
      for byte in chunk {
        bytes.push(byte)
      }
    }
    @utf8.decode(Bytes::from_array(bytes))
  })
}

///|
fn required(
  fields : Map[String, String],
  name : String,
) -> String raise BadInput {
  guard fields.get(name) is Some(value) && !value.is_empty() else {
    raise BadInput("Missing " + name)
  }
  value
}

///|
fn parse_cookies(raw : String) -> Map[String, String] raise BadInput {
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
fn parse_form(raw : String) -> Map[String, String] raise {
  guard raw.length() <= 8192 else { raise BadInput("Parameters exceed 8 KiB") }
  let fields : Map[String, String] = Map([])
  for part in raw.split("&") {
    let pair = part.split("=").collect()
    guard pair.length() == 2 else { raise BadInput("Malformed parameters") }
    let key = form_decode(pair[0].to_owned())
    guard !fields.contains(key) else { raise BadInput("Duplicate parameter") }
    fields[key] = form_decode(pair[1].to_owned())
  }
  fields
}

///|
fn form_decode(s : String) -> String raise {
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
  @utf8.decode(Bytes::from_array(bytes))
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
async fn respond(
  conn : @http.ServerConnection,
  code : Int32,
  body : Json,
) -> Unit {
  conn.send_response(code, if code == 200 { "OK" } else { "Error" }, extra_headers={
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "Connection": "close",
    "X-Content-Type-Options": "nosniff",
  })
  conn.write(@utf8.encode(body.stringify()))
  conn.end_response()
}
