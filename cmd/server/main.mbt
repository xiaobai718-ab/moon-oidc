///|
/// Local development host. No login, authorization codes or tokens are issued.
async fn main {
  let port = @env.get_env_var("MOON_OIDC_PORT").unwrap_or("3000")
  let issuer = @env.get_env_var("MOON_OIDC_ISSUER").unwrap_or(
    "http://127.0.0.1:" + port,
  )
  let provider = match
    @oidc.Provider::new(
      issuer,
      [
        {
          client_id: "demo-web",
          redirect_uris: ["http://127.0.0.1:8080/callback"],
          scopes: ["openid", "profile", "email"],
        },
      ],
      allow_loopback_http=true,
    ) {
    Ok(provider) => provider
    Err(error) => {
      println("Invalid provider configuration: " + error.message())
      @env.exit(1)
    }
  }
  let address = @socket.Addr::parse("127.0.0.1:" + port)
  let server = @http.Server(address)
  defer server.close()
  println("MoonOIDC M0 development prototype: http://\{server.local_addr()}")
  println("Discovery preview: /dev/discovery; no credentials are issued")
  server.run_forever(
    (request, conn) => {
      // Configured issuer is authoritative; request Host is never used for metadata.
      let path = request.path.split("?").next().unwrap_or("")
      if request.meth == Get && path == "/health" {
        respond(conn, 200, "OK", {
          "project": "moon-oidc",
          "milestone": "M0",
          "status": "development",
          "token_issuance": false,
        })
      } else if request.meth == Get && path == "/dev/discovery" {
        respond(conn, 200, "OK", {
          "status": "preview_only",
          "metadata": provider.discovery_preview(),
        })
      } else if request.meth == Post && path == "/dev/validate-authorization" {
        let raw = @async.with_timeout(5000, () => {
          let bytes : Array[Byte] = []
          while conn.read() is Some(chunk) {
            guard bytes.length() + chunk.length() <= 8192 else {
              respond(conn, 413, "Content Too Large", {
                "error": "invalid_request",
                "error_description": "Request exceeds 8192 bytes",
              })
              return None
            }
            for byte in chunk {
              bytes.push(byte)
            }
          }
          Some(Bytes::from_array(bytes))
        })
        if raw is Some(raw) {
          let parsed : @oidc.AuthorizationRequest? = Some(
            @json.from_json(@json.parse(@utf8.decode(raw))),
          ) catch {
            _ => None
          }
          match parsed {
            None =>
              respond(conn, 400, "Bad Request", {
                "error": "invalid_request",
                "error_description": "Expected an AuthorizationRequest JSON object",
              })
            Some(input) =>
              match provider.validate_authorization(input) {
                Ok(_) =>
                  respond(conn, 200, "OK", {
                    "valid": true,
                    "next_step": "authentication_and_consent_not_implemented",
                    "code_issued": false,
                  })
                Err(error) =>
                  respond(
                    conn,
                    400,
                    "Bad Request",
                    @json.ToJson::to_json(error),
                  )
              }
          }
        }
      } else if [
          "/.well-known/openid-configuration", "/authorize", "/token", "/userinfo",
          "/jwks",
        ].contains(path.to_owned()) {
        respond(conn, 503, "Service Unavailable", {
          "error": "temporarily_unavailable",
          "error_description": "M0 prototype: protocol endpoint is not implemented",
        })
      } else {
        respond(conn, 404, "Not Found", { "error": "not_found" })
      }
    },
    allow_failure=true,
    max_connections=32,
  )
}

///|
async fn respond(
  conn : @http.ServerConnection,
  code : Int32,
  reason : String,
  body : Json,
) -> Unit {
  conn.send_response(code, reason, extra_headers={
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "Connection": "close",
    "X-Content-Type-Options": "nosniff",
  })
  conn.write(@utf8.encode(body.stringify()))
  conn.end_response()
}
