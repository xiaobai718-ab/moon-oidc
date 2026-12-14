///|
/// Process-level entropy for identifiers; key material is generated inside the
/// library, which records its own entropy stream.
fn random_id() -> String {
  guard @env.rand(32) is Some(bytes) else { abort("OS entropy unavailable") }
  @base64.encode(bytes, padding=false, url_safe=true)
}

///|
suberror BadInput {
  BadInput(String)
}

///|
/// Protocol events, counted for the `/metrics` scrape. The engine reports the
/// decisions it makes through the `observe` port; the host counts the answers it gave
/// inside `respond_error`.
let metrics : @oidc.EventCounter = @oidc.EventCounter::new()

///|
async fn main {
  let port = @env.get_env_var("MOON_OIDC_PORT").unwrap_or("3000")
  let path = @env.get_env_var("MOON_OIDC_CONFIG").unwrap_or("config/demo.json")
  let text = @fs.read_text(path) catch {
    _ => abort("Cannot read configuration: " + path)
  }
  // A configuration that names its issuer keeps it; the loopback demo derives
  // the issuer from the port it actually listens on. MOON_OIDC_ISSUER overrides
  // both, so a deployment can sit behind a TLS terminator.
  let configured = match @json.parse(text) {
    Object(fields) =>
      match fields.get("issuer") {
        Some(String(_)) => true
        _ => false
      }
    _ => false
  }
  let derived = "http://127.0.0.1:" + port
  let issuer_override = match @env.get_env_var("MOON_OIDC_ISSUER") {
    Some(issuer) => Some(issuer)
    None => if configured { None } else { Some(derived) }
  }
  let config = match @oidc.load_config(text, issuer_override) {
    Ok(config) => config
    Err(error) => abort(error.message())
  }
  let provider = config.provider()
  let accounts = config.accounts()
  let issuer = provider.issuer()
  guard accounts.length() > 0 else { abort("Configuration has no users") }
  // Durable state lives in a data directory that is never committed. Losing it
  // deliberately invalidates every credential instead of silently resetting a
  // consumption history.
  let data_dir = @env.get_env_var("MOON_OIDC_DATA").unwrap_or("data")
  @fs.mkdir(data_dir, recursive=true, allow_existing=true) catch {
    _ => abort("Cannot create data directory: " + data_dir)
  }
  let keys_path = data_dir + "/keys.json"
  let state_path = data_dir + "/state.json"
  let now = () => (@env.now() / 1000).reinterpret_as_int64()
  let stored_text = @fs.read_text(keys_path) catch { _ => "" }
  let stored_keys = match stored_text {
    "" => []
    text =>
      match
        @oidc.keys_from_json(@json.parse(text) catch { _ => Json::null() }) {
        Ok(keys) => keys
        Err(error) => abort("Invalid key file " + keys_path + ": " + error)
      }
  }
  let keys = match @oidc.active_key(stored_keys) {
    Some(_) => stored_keys
    None => {
      println("Generating RSA-2048 signing key...")
      let record = @oidc.generate_key("k-" + random_id()[:12].to_owned(), now()) catch {
        _ => abort("Key generation failed")
      }
      let updated = [..stored_keys, record]
      @fs.write_text(keys_path, @oidc.keys_to_json(updated).stringify()) catch {
        _ => abort("Cannot write key file " + keys_path)
      }
      updated
    }
  }
  let active_key = match @oidc.active_key(keys) {
    Some(key) => key
    None => abort("No active signing key")
  }
  let signing_key = active_key.private_key() catch {
    _ => abort("Cannot restore the signing key from " + keys_path)
  }
  // RFC 9101 §5.3: a client may encrypt its request object to this deployment, so
  // it needs a published encryption key whose private half stays here. It lives in
  // its own file so the signing-key rotation never retires it.
  let enc_path = data_dir + "/enc.json"
  let enc_text = @fs.read_text(enc_path) catch { _ => "" }
  let enc_key = match enc_text {
    "" => {
      println("Generating RSA-2048 request encryption key...")
      let record = @oidc.generate_key(
        "enc-" + random_id()[:12].to_owned(),
        now(),
      ) catch {
        _ => abort("Request encryption key generation failed")
      }
      @fs.write_text(enc_path, @oidc.keys_to_json([record]).stringify()) catch {
        _ => abort("Cannot write key file " + enc_path)
      }
      record
    }
    text =>
      match
        @oidc.keys_from_json(@json.parse(text) catch { _ => Json::null() }) {
        Ok([record, ..]) => record
        _ => abort("Invalid key file " + enc_path)
      }
  }
  let enc_private = enc_key.private_key() catch {
    _ => abort("Cannot restore the request encryption key from " + enc_path)
  }
  // RFC 7518 §4.6: the same request objects may instead be sealed to an
  // elliptic-curve key, where the client sends an ephemeral point and this side
  // completes the agreement. A separate file keeps it out of the signing rotation.
  let agreement_path = data_dir + "/enc-ec.json"
  let agreement_text = @fs.read_text(agreement_path) catch { _ => "" }
  let agreement_key = match
    @oidc.AgreementKey::from_json(
      @json.parse(agreement_text) catch {
        _ => Json::null()
      },
    ) {
    Some(key) => key
    None => {
      println("Generating P-256 request key agreement key...")
      let key = @oidc.generate_agreement_key(
        "enc-ec-" + random_id()[:12].to_owned(),
        now(),
      ) catch {
        _ => abort("Request key agreement key generation failed")
      }
      @fs.write_text(agreement_path, key.to_json().stringify()) catch {
        _ => abort("Cannot write key file " + agreement_path)
      }
      key
    }
  }
  let jwks : Json = match @oidc.jwks_for(keys, now()) {
    Object(fields) => {
      let entries : Array[Json] = match fields.get("keys") {
        Some(Array(items)) => items.copy()
        _ => []
      }
      entries.push({
        "kty": Json::string("RSA"),
        "use": Json::string("enc"),
        "alg": Json::string("RSA-OAEP-256"),
        "kid": Json::string(enc_key.kid),
        "n": Json::string(enc_key.n),
        "e": Json::string(enc_key.e),
      })
      entries.push(agreement_key.jwk())
      Json::object({ "keys": Json::array(entries) })
    }
    other => other
  }
  let engine = @oidc.AuthorizationServer::new(
    provider,
    accounts~,
    clock=now,
    random=random_id,
    sign=claims => sign_jwt(signing_key, active_key.kid, "JWT", claims),
    // OID4VCI mdoc: the same credential key signs the COSE Sig_structure, so an
    // issued document verifies against the key this deployment already publishes.
    mdoc_sign=Some(bytes => signing_key.sign(bytes)),
    request_decrypt=Some(value => {
      @oidc.open_request_object(
        value,
        rsa=Some(enc_private),
        agreement=Some(agreement_key),
      )
    }),
    // The engine reports the decisions it makes; `respond_error` counts the answers
    // the host gave, so the two together cover successes and failures.
    observe=Some(event => metrics.record(event)),
  )
  engine.set_response_signer(claims => {
    sign_jwt(signing_key, active_key.kid, "oauth-authz-resp+jwt", claims)
  })
  // Restore durable protocol state. A corrupt file stops the server rather than
  // starting with an empty (and therefore resurrecting) history.
  let state_text = @fs.read_text(state_path) catch { _ => "" }
  if !state_text.is_empty() {
    let restore = @oidc.AuthorizationServer::restore(
      engine,
      @json.parse(state_text) catch {
        _ => Json::null()
      },
    )
    match restore {
      Ok(_) => println("Restored protocol state from " + state_path)
      Err(error) => abort("Invalid state file " + state_path + ": " + error)
    }
  }
  // Discovery is generated from the same registry and capability set the
  // server uses, so it cannot drift from what is actually implemented.
  let metadata : Json = provider.metadata()
  let server = @http.Server(@socket.Addr::parse("127.0.0.1:" + port))
  defer server.close()
  println(
    "MoonOIDC M2: " +
    issuer +
    " (clients: " +
    provider.client_ids().length().to_string() +
    ", accounts: " +
    accounts.length().to_string() +
    ")",
  )
  let dpop_replays : Map[String, Int64] = Map([])
  let dpop_nonce : @oidc.DpopNonce = { value: "", expires: 0L, }
  server.run_forever(
    (req, conn) => {
      try {
        let path = req.path.split("?").next().unwrap_or("")
        // Endpoint paths come from the provider's route table, so a configured remap is
        // honoured by dispatch and by the discovery document alike.
        let routes = provider.routes()
        let features = provider.features()
        if req.meth == Get && path == "/health" {
          respond(conn, 200, {
            "milestone": "M2",
            "token_issuance": true,
            "clients": provider.client_ids().length(),
            "accounts": accounts.length(),
          })
        } else if req.meth == Get && path == "/metrics" {
          respond_text(conn, metrics.prometheus())
        } else if req.meth == Get &&
          (
            path == "/.well-known/openid-configuration" ||
            path == "/.well-known/oauth-authorization-server"
          ) {
          // RFC 8414 and OIDC Discovery serve the same metadata document, as upstream
          // does: both routes go through the one handler.
          respond(conn, 200, metadata)
        } else if req.meth == Get && path == routes.jwks() {
          respond(conn, 200, jwks)
        } else if req.meth == Get && path == routes.authorization() {
          let query = req.path.split("?").collect()
          guard query.length() == 2 else {
            raise BadInput("Missing authorization parameters")
          }
          let fields = parse_form(query[1].to_owned())
          let request = resolve_authorization_request(
            engine,
            provider,
            fields,
            now(),
          )
          let browser = random_id()
          let cookies = parse_cookies(req.headers.get("Cookie").unwrap_or(""))
          // One cookie carries both the interaction binding and the session, so a
          // response never needs two Set-Cookie headers.
          let (cookie_browser, session) = match cookies.get("moon_oidc") {
            Some(value) => {
              let parts = value.split(":").collect()
              match parts {
                [b, sid, ..] => (b.to_owned(), Some(sid.to_owned()))
                _ => (value, None)
              }
            }
            None => (browser, None)
          }
          match engine.authorize(request, cookie_browser, session) {
            // Only the client's own registered redirect_uri may receive an
            // error response; anything rejected before that stays local.
            Err(@oidc.Untrusted(e)) =>
              respond(conn, 400, @json.ToJson::to_json(e))
            Err(@oidc.Reported(response, _)) =>
              send_authorization_response(conn, response)
            Ok(@oidc.Denied(response)) =>
              send_authorization_response(conn, response)
            Ok(@oidc.CodeIssued(response)) => {
              // A code or front-channel token issued without a prompt must be
              // durable before the redirect, for the same reason as /login.
              persist_state(engine, state_path)
              send_authorization_response(conn, response)
            }
            Ok(id_or_consent) => {
              let id = match id_or_consent {
                @oidc.NeedsLogin(id) => id
                @oidc.NeedsConsent(id) => id
                _ => raise BadInput("Unexpected authorization outcome")
              }
              let needs_consent = id_or_consent is @oidc.NeedsConsent(_)
              conn.send_response(200, "OK", extra_headers={
                "Content-Type": "text/html; charset=utf-8",
                "Cache-Control": "no-store",
                "Connection": "close",
                "Content-Security-Policy": "default-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
                "Referrer-Policy": "no-referrer",
                "Set-Cookie": "moon_oidc=" +
                cookie_browser +
                "; HttpOnly; SameSite=Lax; Path=/; Max-Age=28800",
              })
              let client_id = request.client_id
              let intro = "<!doctype html><html lang='zh'><meta charset='utf-8'><title>MoonOIDC 授权</title>" +
                "<h1>MoonOIDC 授权</h1><p>应用 <strong>" +
                client_id +
                "</strong> 请求授权：" +
                request.scope +
                "</p>"
              let html = if needs_consent {
                intro +
                "<p>你已登录，确认是否授权。</p>" +
                "<form method='post' action='/login'>" +
                "<input type='hidden' name='mode' value='consent'>" +
                "<input type='hidden' name='interaction' value='" +
                id +
                "'>" +
                "<button name='consent' value='yes'>允许此应用</button>" +
                "<button name='consent' value='no'>拒绝授权</button></form></html>"
              } else {
                intro +
                "<p>请使用配置中的本地账号登录。</p>" +
                "<form method='post' action='/login'>" +
                "<input type='hidden' name='interaction' value='" +
                id +
                "'>" +
                "<label>用户名 <input name='username' autocomplete='username' required></label>" +
                "<label>密码 <input name='password' type='password' autocomplete='current-password' required></label>" +
                "<button name='consent' value='yes'>登录并允许此应用</button>" +
                "<button name='consent' value='no'>登录并拒绝授权</button></form></html>"
              }
              conn.write(@utf8.encode(html))
              conn.end_response()
            }
          }
        } else if req.meth == Post &&
          path == routes.pushed_authorization_request() &&
          features.pushed_authorization_requests() {
          guard req.headers
            .get("Content-Type")
            .unwrap_or("")
            .has_prefix("application/x-www-form-urlencoded") else {
            raise BadInput("Expected form-encoded pushed authorization request")
          }
          let fields = parse_form(read_body(conn))
          let header_subject = req.headers.get("X-Client-Cert-Subject")
          let (
            client_id,
            client_secret,
            client_assertion,
            client_assertion_type,
            tls_subject,
          ) = resolve_client(
            req.headers.get("Authorization").unwrap_or(""),
            fields,
            header_subject,
          )
          match
            provider.authenticate_client(
              client_id,
              secret=client_secret,
              assertion=client_assertion,
              assertion_type=client_assertion_type,
              tls_subject~,
              audience=provider.issuer() + routes.pushed_authorization_request(),
              now=now(),
            ) {
            Ok(client) => {
              let request = request_from_par_fields(
                engine,
                client,
                provider,
                fields,
                now(),
              )
              match engine.push_authorization(request, client.client_id) {
                Ok(document) => respond(conn, 201, document)
                Err(e) =>
                  respond_error(
                    conn,
                    e,
                    basic=req.headers.get("Authorization") is Some(_),
                  )
              }
            }
            Err(e) =>
              respond_error(
                conn,
                e,
                basic=req.headers.get("Authorization") is Some(_),
              )
          }
        } else if req.meth == Post && path == "/login" {
          if req.headers.get("Origin") is Some(origin) {
            guard origin == issuer else { raise BadInput("Origin mismatch") }
          }
          let fields = parse_form(read_body(conn))
          let cookies = parse_cookies(req.headers.get("Cookie").unwrap_or(""))
          let cookie_value = required_value(
            cookies.get("moon_oidc"),
            "moon_oidc",
          )
          let decision = fields.get("consent") == Some("yes")
          let consent_only = fields.get("mode") == Some("consent")
          let browser_part = cookie_value
            .split(":")
            .next()
            .unwrap_or(cookie_value)
            .to_owned()
          let mut opened_session : String? = None
          let result = if consent_only {
            engine.approve(
              required(fields, "interaction"),
              browser_part,
              consent=decision,
            )
          } else {
            let username = fields.get("username").unwrap_or("")
            let submitted = fields.get("password").unwrap_or("")
            let subject = match accounts.authenticate(username, submitted) {
              Some(account) => Some(account.subject)
              None => None
            }
            if subject is Some(value) {
              opened_session = Some(engine.open_session(value).sid)
            }
            engine.login(
              required(fields, "interaction"),
              browser_part,
              subject,
              consent=decision,
              session_id=opened_session,
            )
          }
          match result {
            Err(e) => respond(conn, 400, @json.ToJson::to_json(e))
            Ok(response) => {
              // A code or front-channel token that was just issued must be
              // durable before the client is redirected, or a restart could
              // lose it after the redirect.
              persist_state(engine, state_path)
              // A successful password login becomes a browser session, so the
              // next authorization request from this browser skips the form.
              let session_value = match opened_session {
                Some(sid) => browser_part + ":" + sid
                None => cookie_value
              }
              send_authorization_response(
                conn,
                response,
                cookie=Some(
                  "moon_oidc=" +
                  session_value +
                  "; HttpOnly; SameSite=Lax; Path=/; Max-Age=28800",
                ),
              )
            }
          }
        } else if req.meth == Get &&
          path == routes.end_session() &&
          features.rp_initiated_logout() {
          let query = req.path.split("?").collect()
          let params = if query.length() == 2 {
            parse_form(query[1].to_owned())
          } else {
            empty_form()
          }
          let cookies = parse_cookies(req.headers.get("Cookie").unwrap_or(""))
          let sid = match cookies.get("moon_oidc") {
            Some(value) => {
              let parts = value.split(":").collect()
              if parts.length() >= 2 {
                Some(parts[1].to_owned())
              } else {
                None
              }
            }
            None => None
          }
          let hint = match params.get("id_token_hint") {
            Some(token) =>
              Some(
                verify_id_token_hint(token, signing_key.public(), issuer, now()),
              )
            None => None
          }
          let hint_client = match hint {
            Some(payload) => id_token_audience(payload)
            None => None
          }
          let query_client = params.get("client_id")
          if query_client is Some(query) &&
            hint_client is Some(hint) &&
            query != hint {
            raise BadInput("id_token_hint client mismatch")
          }
          let client_id = match query_client {
            Some(client_id) => Some(client_id)
            None => hint_client
          }
          let target = params.get("post_logout_redirect_uri")
          guard post_logout_target_allowed(provider, client_id, target) else {
            raise BadInput("Unregistered post_logout_redirect_uri")
          }
          let hint_sid = match hint {
            Some(payload) => id_token_string_claim(payload, "sid")
            None => None
          }
          let session_ids : Array[String] = []
          if sid is Some(sid) {
            session_ids.push(sid)
          }
          if hint_sid is Some(hint_sid) && !session_ids.contains(hint_sid) {
            session_ids.push(hint_sid)
          }
          if !session_ids.is_empty() {
            for session_id in session_ids {
              // Invalidate first: a slow RP must not keep the session alive.
              let subject = match engine.session(session_id) {
                Some(session) => Some(session.subject)
                None => None
              }
              engine.close_session(session_id)
              match subject {
                Some(subject) =>
                  send_backchannel_logouts(
                    provider, engine, session_id, subject,
                  )
                None => ()
              }
            }
            persist_state(engine, state_path)
          }
          let clear = "moon_oidc=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0"
          match (client_id, target) {
            (Some(_), Some(uri)) => {
              let location = uri +
                (match params.get("state") {
                  Some(state) =>
                    (if uri.contains("?") { "&" } else { "?" }) +
                    "state=" +
                    @oidc.form_encode(state)
                  None => ""
                })
              conn.send_response(302, "Found", extra_headers={
                "Location": location,
                "Cache-Control": "no-store",
                "Connection": "close",
                "Referrer-Policy": "no-referrer",
                "Set-Cookie": clear,
              })
              conn.end_response()
            }
            _ => {
              conn.send_response(200, "OK", extra_headers={
                "Content-Type": "text/html; charset=utf-8",
                "Cache-Control": "no-store",
                "Connection": "close",
                "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
                "Referrer-Policy": "no-referrer",
                "Set-Cookie": clear,
              })
              conn.write(
                @utf8.encode(
                  "<!doctype html><html lang='zh'><meta charset='utf-8'><title>MoonOIDC 退出</title><h1>已退出</h1><p>浏览器会话已结束。已签发的 Access Token 与 ID Token 仍按各自有效期生效。</p></html>",
                ),
              )
              conn.end_response()
            }
          }
        } else if req.meth == Post && path == routes.token() {
          guard req.headers
            .get("Content-Type")
            .unwrap_or("")
            .has_prefix("application/x-www-form-urlencoded") else {
            raise BadInput("Expected form-encoded token request")
          }
          let fields = parse_form(read_body(conn))
          let grant_type = fields.get("grant_type").unwrap_or("")
          let mtls_cert = client_cert_thumbprint(
            provider.cert_bound_tokens(),
            req.headers.get("X-Client-Cert"),
          )
          let dpop_nonce_value = match
            (req.headers.get("DPoP"), provider.require_dpop_nonce()) {
            (Some(_), true) =>
              Some(@oidc.dpop_nonce_for(dpop_nonce, random_id, now()))
            _ => None
          }
          let dpop_jkt = match req.headers.get("DPoP") {
            Some(proof) =>
              Some(
                @oidc.verify_dpop_proof(
                  proof,
                  "POST",
                  issuer + routes.token(),
                  None,
                  dpop_replays,
                  now(),
                  nonce=dpop_nonce_value,
                ) catch {
                  @oidc.DpopNonceMissing(message) => {
                    respond_dpop_nonce(
                      conn,
                      400,
                      dpop_nonce_value.unwrap_or(""),
                      message,
                    )
                    return
                  }
                  error => raise error
                },
              )
            None => None
          }
          if grant_type == "authorization_code" {
            // RFC 6749 §2.3.1 and RFC 7523: exactly one credential kind is
            // accepted. The library checks it against the registered method.
            let header_subject = req.headers.get("X-Client-Cert-Subject")
            let (
              client_id,
              client_secret,
              client_assertion,
              client_assertion_type,
              tls_client_subject,
            ) = resolve_client(
              req.headers.get("Authorization").unwrap_or(""),
              fields,
              header_subject,
            )
            let ticket = engine.consume(required(fields, "code"))
            // The code must be durably gone before any token is issued, so a
            // crash between the two phases loses the code instead of
            // resurrecting it. A failed persist aborts with a 500 and issues
            // nothing.
            persist_state(engine, state_path)
            let redirect_uri = required(fields, "redirect_uri")
            // PKCE is policy-driven: a code issued without a challenge has no verifier.
            let verifier = fields.get("code_verifier").unwrap_or("")
            match ticket {
              None =>
                respond(conn, 400, {
                  "error": "invalid_grant",
                  "error_description": "Invalid, expired or already used authorization code",
                })
              Some(ticket) =>
                match
                  engine.redeem(
                    ticket,
                    client_id,
                    redirect_uri,
                    verifier,
                    client_secret~,
                    client_assertion~,
                    client_assertion_type~,
                    tls_client_subject~,
                    dpop_jkt~,
                    mtls_cert~,
                    resources=fields.resources,
                  ) {
                  Ok(tokens) => {
                    persist_state(engine, state_path)
                    respond(conn, 200, tokens)
                  }
                  Err(e) =>
                    respond_error(
                      conn,
                      e,
                      basic=req.headers.get("Authorization") is Some(_),
                    )
                }
            }
          } else if grant_type == "refresh_token" {
            let header_subject = req.headers.get("X-Client-Cert-Subject")
            let (
              client_id,
              client_secret,
              client_assertion,
              client_assertion_type,
              tls_subject,
            ) = resolve_client(
              req.headers.get("Authorization").unwrap_or(""),
              fields,
              header_subject,
            )
            let result = engine.refresh(
              required(fields, "refresh_token"),
              client_id,
              client_secret~,
              client_assertion~,
              client_assertion_type~,
              tls_client_subject=tls_subject,
              dpop_jkt~,
              mtls_cert~,
              resources=fields.resources,
              scope=fields.get("scope"),
            )
            // Rotation changed durable state whether or not it succeeded (a
            // replay revokes the family), so persist either way.
            persist_state(engine, state_path)
            match result {
              Ok(tokens) => respond(conn, 200, tokens)
              Err(e) =>
                respond_error(
                  conn,
                  e,
                  basic=req.headers.get("Authorization") is Some(_),
                )
            }
          } else if grant_type == @oidc.grant_type_device_code {
            let header_subject = req.headers.get("X-Client-Cert-Subject")
            let (
              client_id,
              client_secret,
              client_assertion,
              client_assertion_type,
              tls_subject,
            ) = resolve_client(
              req.headers.get("Authorization").unwrap_or(""),
              fields,
              header_subject,
            )
            let result = engine.device_token(
              required(fields, "device_code"),
              client_id,
              client_secret~,
              client_assertion~,
              client_assertion_type~,
              tls_client_subject=tls_subject,
              dpop_jkt~,
              mtls_cert~,
            )
            // Approval consumes the device grant and may issue durable tokens.
            persist_state(engine, state_path)
            match result {
              Ok(tokens) => respond(conn, 200, tokens)
              Err(e) =>
                respond_error(
                  conn,
                  e,
                  basic=req.headers.get("Authorization") is Some(_),
                )
            }
          } else if grant_type == @oidc.grant_type_pre_authorized_code {
            let header_subject = req.headers.get("X-Client-Cert-Subject")
            let (
              client_id,
              client_secret,
              client_assertion,
              client_assertion_type,
              tls_subject,
            ) = resolve_client(
              req.headers.get("Authorization").unwrap_or(""),
              fields,
              header_subject,
            )
            let result = engine.pre_authorized_code_token(
              required(fields, "pre-authorized_code"),
              client_id,
              client_secret~,
              client_assertion~,
              client_assertion_type~,
              tls_client_subject=tls_subject,
              dpop_jkt~,
              mtls_cert~,
            )
            persist_state(engine, state_path)
            match result {
              Ok(tokens) => respond(conn, 200, tokens)
              Err(e) =>
                respond_error(
                  conn,
                  e,
                  basic=req.headers.get("Authorization") is Some(_),
                )
            }
          } else if grant_type == @oidc.grant_type_ciba {
            let header_subject = req.headers.get("X-Client-Cert-Subject")
            let (
              client_id,
              client_secret,
              client_assertion,
              client_assertion_type,
              tls_subject,
            ) = resolve_client(
              req.headers.get("Authorization").unwrap_or(""),
              fields,
              header_subject,
            )
            let result = engine.ciba_token(
              required(fields, "auth_req_id"),
              client_id,
              client_secret~,
              client_assertion~,
              client_assertion_type~,
              tls_client_subject=tls_subject,
              dpop_jkt~,
              mtls_cert~,
            )
            // Approval consumes the backchannel request and may issue durable tokens.
            persist_state(engine, state_path)
            match result {
              Ok(tokens) => respond(conn, 200, tokens)
              Err(e) =>
                respond_error(
                  conn,
                  e,
                  basic=req.headers.get("Authorization") is Some(_),
                )
            }
          } else if grant_type == @oidc.grant_type_token_exchange {
            let header_subject = req.headers.get("X-Client-Cert-Subject")
            let (
              client_id,
              client_secret,
              client_assertion,
              client_assertion_type,
              tls_subject,
            ) = resolve_client(
              req.headers.get("Authorization").unwrap_or(""),
              fields,
              header_subject,
            )
            let result = engine.token_exchange(
              client_id,
              required(fields, "subject_token"),
              required(fields, "subject_token_type"),
              requested_token_type=fields.get("requested_token_type"),
              scope=fields.get("scope"),
              audience=fields.get("audience"),
              actor_token=fields.get("actor_token"),
              actor_token_type=fields.get("actor_token_type"),
              client_secret~,
              client_assertion~,
              client_assertion_type~,
              tls_client_subject=tls_subject,
              dpop_jkt~,
              mtls_cert~,
            )
            persist_state(engine, state_path)
            match result {
              Ok(tokens) => respond(conn, 200, tokens)
              Err(e) =>
                respond_error(
                  conn,
                  e,
                  basic=req.headers.get("Authorization") is Some(_),
                )
            }
          } else if grant_type == @oidc.grant_type_client_credentials {
            let header_subject = req.headers.get("X-Client-Cert-Subject")
            let (
              client_id,
              client_secret,
              client_assertion,
              client_assertion_type,
              tls_subject,
            ) = resolve_client(
              req.headers.get("Authorization").unwrap_or(""),
              fields,
              header_subject,
            )
            let result = engine.client_credentials(
              client_id,
              fields.get("scope"),
              client_secret~,
              client_assertion~,
              client_assertion_type~,
              tls_client_subject=tls_subject,
              dpop_jkt~,
              mtls_cert~,
              resources=fields.resources,
            )
            persist_state(engine, state_path)
            match result {
              Ok(tokens) => respond(conn, 200, tokens)
              Err(e) =>
                respond_error(
                  conn,
                  e,
                  basic=req.headers.get("Authorization") is Some(_),
                )
            }
          } else {
            respond(conn, 400, { "error": "unsupported_grant_type" })
          }
        } else if req.meth == Post &&
          path == routes.device_authorization() &&
          features.device_flow() {
          guard req.headers
            .get("Content-Type")
            .unwrap_or("")
            .has_prefix("application/x-www-form-urlencoded") else {
            raise BadInput("Expected form-encoded device authorization request")
          }
          let fields = parse_form(read_body(conn))
          let header_subject = req.headers.get("X-Client-Cert-Subject")
          let (
            client_id,
            client_secret,
            client_assertion,
            client_assertion_type,
            tls_subject,
          ) = resolve_client(
            req.headers.get("Authorization").unwrap_or(""),
            fields,
            header_subject,
          )
          match
            provider.authenticate_client(
              client_id,
              secret=client_secret,
              assertion=client_assertion,
              assertion_type=client_assertion_type,
              tls_subject~,
              audience=provider.issuer() + routes.device_authorization(),
              now=now(),
            ) {
            Ok(client) =>
              match
                engine.device_authorize(
                  client.client_id,
                  fields.get("scope"),
                  resources=fields.resources,
                ) {
                Ok(document) => respond(conn, 200, document)
                Err(e) =>
                  respond_error(
                    conn,
                    e,
                    basic=req.headers.get("Authorization") is Some(_),
                  )
              }
            Err(e) =>
              respond_error(
                conn,
                e,
                basic=req.headers.get("Authorization") is Some(_),
              )
          }
        } else if req.meth == Post &&
          path == routes.backchannel_authentication() &&
          features.ciba() {
          guard req.headers
            .get("Content-Type")
            .unwrap_or("")
            .has_prefix("application/x-www-form-urlencoded") else {
            raise BadInput(
              "Expected form-encoded backchannel authentication request",
            )
          }
          let fields = parse_form(read_body(conn))
          let header_subject = req.headers.get("X-Client-Cert-Subject")
          let (
            client_id,
            client_secret,
            client_assertion,
            client_assertion_type,
            tls_subject,
          ) = resolve_client(
            req.headers.get("Authorization").unwrap_or(""),
            fields,
            header_subject,
          )
          match
            provider.authenticate_client(
              client_id,
              secret=client_secret,
              assertion=client_assertion,
              assertion_type=client_assertion_type,
              tls_subject~,
              audience=provider.issuer() + routes.backchannel_authentication(),
              now=now(),
            ) {
            Ok(client) =>
              match
                engine.backchannel_authenticate(
                  client.client_id,
                  fields.get("scope"),
                  login_hint=fields.get("login_hint"),
                  binding_message=fields.get("binding_message"),
                  requested_expiry=parse_seconds(fields.get("requested_expiry")),
                  client_notification_token=fields.get(
                    "client_notification_token",
                  ),
                  resources=fields.resources,
                ) {
                Ok(document) => respond(conn, 200, document)
                Err(e) =>
                  respond_error(
                    conn,
                    e,
                    basic=req.headers.get("Authorization") is Some(_),
                  )
              }
            Err(e) =>
              respond_error(
                conn,
                e,
                basic=req.headers.get("Authorization") is Some(_),
              )
          }
        } else if req.meth == Get &&
          path == routes.code_verification() &&
          features.device_flow() {
          let query = req.path.split("?").collect()
          let params = if query.length() == 2 {
            parse_form(query[1].to_owned())
          } else {
            empty_form()
          }
          let raw_code = params.get("user_code").unwrap_or("")
          let session = request_session(req, engine)
          match engine.device_info(raw_code) {
            Some(info) =>
              send_html_page(
                conn,
                device_consent_page(
                  info,
                  session is Some(_),
                  "",
                  action=routes.code_verification(),
                ),
              )
            None =>
              send_html_page(
                conn,
                device_code_page(
                  if raw_code.is_empty() {
                    ""
                  } else {
                    "用户代码无效或已过期"
                  },
                  action=routes.code_verification(),
                ),
              )
          }
        } else if req.meth == Post &&
          path == routes.code_verification() &&
          features.device_flow() {
          if req.headers.get("Origin") is Some(origin) {
            guard origin == issuer else { raise BadInput("Origin mismatch") }
          }
          let fields = parse_form(read_body(conn))
          let raw_code = required(fields, "user_code")
          let session = request_session(req, engine)
          match engine.device_info(raw_code) {
            Some(info) =>
              complete_device_approval(
                conn,
                engine,
                accounts,
                info,
                fields,
                session,
                device_path=routes.code_verification(),
              )
            None =>
              send_html_page(
                conn,
                device_code_page(
                  "用户代码无效或已过期",
                  action=routes.code_verification(),
                ),
              )
          }
        } else if req.meth == Post &&
          path == routes.registration() &&
          features.registration() {
          handle_register(conn, provider, req, now())
        } else if path.has_prefix(routes.registration() + "/") &&
          features.registration_management() &&
          (req.meth == Get || req.meth == Put || req.meth == Delete) {
          let client_id = path[routes.registration().length() + 1:].to_owned()
          if client_id.is_empty() {
            respond(conn, 404, { "error": "not_found" })
          } else {
            handle_registration_manage(conn, provider, req, client_id, now())
          }
        } else if req.meth == Get &&
          path == routes.userinfo() &&
          features.userinfo() {
          let query = req.path.split("?").collect()
          let params = if query.length() == 2 {
            parse_form(query[1].to_owned())
          } else {
            empty_form()
          }
          let auth = req.headers.get("Authorization").unwrap_or("")
          let token = if auth.has_prefix("Bearer ") {
            auth[7:].to_owned()
          } else if auth.has_prefix("DPoP ") {
            auth[5:].to_owned()
          } else {
            ""
          }
          let dpop_nonce_value = match
            (req.headers.get("DPoP"), provider.require_dpop_nonce()) {
            (Some(_), true) =>
              Some(@oidc.dpop_nonce_for(dpop_nonce, random_id, now()))
            _ => None
          }
          let dpop_jkt = match req.headers.get("DPoP") {
            Some(proof) =>
              Some(
                @oidc.verify_dpop_proof(
                  proof,
                  "GET",
                  issuer + routes.userinfo(),
                  Some(@oidc.dpop_ath(token)),
                  dpop_replays,
                  now(),
                  nonce=dpop_nonce_value,
                ) catch {
                  @oidc.DpopNonceMissing(message) => {
                    respond_dpop_nonce(
                      conn,
                      401,
                      dpop_nonce_value.unwrap_or(""),
                      message,
                    )
                    return
                  }
                  error => raise error
                },
              )
            None => None
          }
          let mtls_cert = client_cert_thumbprint(
            provider.cert_bound_tokens(),
            req.headers.get("X-Client-Cert"),
          )
          match
            engine.userinfo(
              token,
              dpop_jkt~,
              mtls_cert~,
              scope=params.get("scope"),
              claims=params.get("claims"),
            ) {
            Ok(info) => respond(conn, 200, info)
            Err(e) => {
              let (status, status_text, challenge) = userinfo_error_response(
                e.error,
              )
              conn.send_response(status, status_text, extra_headers={
                "Content-Type": "application/json",
                "Cache-Control": "no-store",
                "Connection": "close",
                "WWW-Authenticate": challenge,
              })
              conn.write(@utf8.encode(@json.ToJson::to_json(e).stringify()))
              conn.end_response()
            }
          }
        } else if req.meth == Get &&
          path == "/.well-known/openid-credential-issuer" {
          // OID4VCI §11.2: what a wallet reads before it asks for anything.
          respond(conn, 200, provider.credential_issuer_metadata())
        } else if req.meth == Get && path.has_prefix("/credential_offer/") {
          // OID4VCI §4.1.2: the wallet dereferences the offer URI it was handed. The
          // record is single use, so a second read of the same URI finds nothing.
          let id = path[18:].to_owned()
          match engine.credential_offer_at(id) {
            Ok(offer) => respond(conn, 200, offer)
            Err(e) => respond_error(conn, e, basic=false)
          }
        } else if req.meth == Post && path == routes.credential() {
          guard req.headers
            .get("Content-Type")
            .unwrap_or("")
            .has_prefix("application/json") else {
            raise BadInput("Expected a JSON credential request")
          }
          let auth = req.headers.get("Authorization").unwrap_or("")
          guard auth.has_prefix("Bearer ") else {
            raise BadInput("A bearer access token is required")
          }
          let credential_token = auth[7:].to_owned()
          let credential_nonce = match
            (req.headers.get("DPoP"), provider.require_dpop_nonce()) {
            (Some(_), true) =>
              Some(@oidc.dpop_nonce_for(dpop_nonce, random_id, now()))
            _ => None
          }
          let dpop_jkt = match req.headers.get("DPoP") {
            Some(proof) =>
              Some(
                @oidc.verify_dpop_proof(
                  proof,
                  "POST",
                  issuer + routes.credential(),
                  Some(@oidc.dpop_ath(credential_token)),
                  dpop_replays,
                  now(),
                  nonce=credential_nonce,
                ) catch {
                  _ => raise BadInput("Invalid DPoP proof")
                },
              )
            None => None
          }
          let credential_cert = client_cert_thumbprint(
            provider.cert_bound_tokens(),
            req.headers.get("X-Client-Cert"),
          )
          let request = registration_body(conn) catch {
            _ => raise BadInput("Malformed credential request")
          }
          // OID4VCI §9: a deferred credential is polled by transaction id, with no
          // proof — the holder key was captured when the wallet first asked.
          let deferred = match request {
            { "transaction_id": String(transaction_id), .. } =>
              Some(transaction_id)
            _ => None
          }
          match deferred {
            Some(transaction_id) =>
              match
                engine.deferred_credential(
                  credential_token,
                  transaction_id,
                  dpop_jkt~,
                  mtls_cert=credential_cert,
                ) {
                Ok(@oidc.Pending(body)) => respond(conn, 202, body)
                Ok(@oidc.Ready(document)) => respond(conn, 200, document)
                Err(e) =>
                  respond_error(
                    conn,
                    e,
                    basic=req.headers.get("Authorization") is Some(_),
                  )
              }
            None =>
              match
                engine.issue_credential(
                  credential_token,
                  request,
                  dpop_jkt~,
                  mtls_cert=credential_cert,
                ) {
                Ok(document) => respond(conn, 200, document)
                Err(e) =>
                  respond_error(
                    conn,
                    e,
                    basic=req.headers.get("Authorization") is Some(_),
                  )
              }
          }
        } else if req.meth == Post &&
          path == routes.revocation() &&
          features.revocation() {
          guard req.headers
            .get("Content-Type")
            .unwrap_or("")
            .has_prefix("application/x-www-form-urlencoded") else {
            raise BadInput("Expected form-encoded revocation request")
          }
          let fields = parse_form(read_body(conn))
          let header_subject = req.headers.get("X-Client-Cert-Subject")
          let (client_id, secret, assertion, assertion_type, tls_subject) = resolve_client(
            req.headers.get("Authorization").unwrap_or(""),
            fields,
            header_subject,
          )
          match
            provider.authenticate_client(
              client_id,
              secret~,
              assertion~,
              assertion_type~,
              tls_subject~,
              audience=provider.issuer() + routes.revocation(),
              now=now(),
            ) {
            Ok(_) => {
              engine.revoke(fields.get("token").unwrap_or(""), client_id)
              persist_state(engine, state_path)
              // RFC 7009: an unknown token is not an error.
              conn.send_response(200, "OK", extra_headers={
                "Cache-Control": "no-store",
                "Connection": "close",
              })
              conn.end_response()
            }
            Err(e) =>
              respond_error(
                conn,
                e,
                basic=req.headers.get("Authorization") is Some(_),
              )
          }
        } else if req.meth == Post &&
          path == routes.introspection() &&
          features.introspection() {
          guard req.headers
            .get("Content-Type")
            .unwrap_or("")
            .has_prefix("application/x-www-form-urlencoded") else {
            raise BadInput("Expected form-encoded introspection request")
          }
          let fields = parse_form(read_body(conn))
          let header_subject = req.headers.get("X-Client-Cert-Subject")
          let (client_id, secret, assertion, assertion_type, tls_subject) = resolve_client(
            req.headers.get("Authorization").unwrap_or(""),
            fields,
            header_subject,
          )
          match
            provider.authenticate_client(
              client_id,
              secret~,
              assertion~,
              assertion_type~,
              tls_subject~,
              audience=provider.issuer() + routes.introspection(),
              now=now(),
            ) {
            Ok(client) =>
              // Introspection reveals token metadata, so it requires a
              // confidential client rather than a bare public client_id.
              if client.auth_method == @oidc.client_auth_none {
                respond(conn, 401, {
                  "error": "invalid_client",
                  "error_description": "Introspection requires client authentication",
                })
              } else {
                // `features.jwtIntrospection`: a client that registered an algorithm gets
                // the same object as a signed JWT, served as `application/jwt`.
                match
                  engine.introspect_for(
                    fields.get("token").unwrap_or(""),
                    client_id,
                  ) {
                  @oidc.Plain(answer) => respond(conn, 200, answer)
                  @oidc.Signed(jwt) => respond_jwt(conn, jwt)
                }
              }
            Err(e) =>
              respond_error(
                conn,
                e,
                basic=req.headers.get("Authorization") is Some(_),
              )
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
/// Persist the durable protocol state. Writing a temporary file and renaming it
/// over the previous one means a crash leaves either the old or the new document,
/// never a half-written one.
async fn persist_state(
  engine : @oidc.AuthorizationServer,
  path : String,
) -> Unit {
  let text = engine.snapshot().stringify()
  let tmp = path + ".tmp"
  @fs.write_text(tmp, text)
  @fs.rename(tmp, path, replace=true)
}

///|
fn html_escape(value : String) -> String {
  let out = StringBuilder()
  for c in value.iter() {
    match c {
      '&' => out.write_string("&amp;")
      '<' => out.write_string("&lt;")
      '>' => out.write_string("&gt;")
      '"' => out.write_string("&quot;")
      _ => out.write_char(c)
    }
  }
  out.to_string()
}

///|
fn encode_authorization_parameters(
  parameters : Array[(String, String)],
) -> String {
  let parts : Array[String] = []
  for (key, value) in parameters {
    parts.push(@oidc.form_encode(key) + "=" + @oidc.form_encode(value))
  }
  parts.join("&")
}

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
  cookie~ : String? = None,
) -> Unit {
  let headers : Map[@http.CaseInsensitiveString, String] = {
    "Cache-Control": "no-store",
    "Connection": "close",
    "Referrer-Policy": "no-referrer",
  }
  if cookie is Some(value) {
    headers["Set-Cookie"] = value
  }
  if response.mode == @oidc.response_mode_form_post {
    headers["Content-Type"] = "text/html; charset=utf-8"
    headers["Content-Security-Policy"] = "default-src 'none'; script-src 'unsafe-inline'; form-action http: https:"
    conn.send_response(200, "OK", extra_headers=headers)
    conn.write(@utf8.encode(form_post_page(response)))
  } else {
    headers["Location"] = authorization_location(response)
    conn.send_response(302, "Found", extra_headers=headers)
  }
  conn.end_response()
}

///|
fn request_session(
  req : @http.RequestHeader,
  engine : @oidc.AuthorizationServer,
) -> @oidc.Session? {
  let cookies = parse_cookies(req.headers.get("Cookie").unwrap_or("")) catch {
    _ => return None
  }
  match cookies.get("moon_oidc") {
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
) -> Unit {
  let headers : Map[@http.CaseInsensitiveString, String] = {
    "Content-Type": "text/html; charset=utf-8",
    "Cache-Control": "no-store",
    "Connection": "close",
    "Content-Security-Policy": "default-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
    "Referrer-Policy": "no-referrer",
  }
  if cookie is Some(value) {
    headers["Set-Cookie"] = value
  }
  conn.send_response(200, "OK", extra_headers=headers)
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
fn session_cookie(sid : String) -> String {
  "moon_oidc=" +
  random_id() +
  ":" +
  sid +
  "; HttpOnly; SameSite=Lax; Path=/; Max-Age=28800"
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
) -> Unit {
  let decision = fields.get("consent") == Some("yes")
  let (subject, auth_time, opened_sid) = match session {
    Some(session) => (session.subject, session.auth_time, None)
    None => {
      let username = fields.get("username").unwrap_or("")
      let password = fields.get("password").unwrap_or("")
      match accounts.authenticate(username, password) {
        Some(account) => {
          let opened = engine.open_session(account.subject)
          (opened.subject, opened.auth_time, Some(opened.sid))
        }
        None => {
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
    engine.device_approve(info.user_code, subject, auth_time, consent=decision) {
    Ok(_) => {
      let cookie = match opened_sid {
        Some(sid) => Some(session_cookie(sid))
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
) -> @oidc.AuthorizationRequest raise BadInput {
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
  }
}

///|
fn request_from_par_fields(
  engine : @oidc.AuthorizationServer,
  client : @oidc.Client,
  provider : @oidc.Provider,
  fields : Form,
  now : Int64,
) -> @oidc.AuthorizationRequest raise BadInput {
  match fields.get("request") {
    Some(value) => {
      let jwt = match engine.open_request_object(value) {
        Ok(jwt) => jwt
        Err(_) => raise BadInput("Invalid request object")
      }
      match
        @oidc.authorization_request_from_request_object(
          client,
          jwt,
          provider.issuer(),
          now,
        ) {
        Ok(request) => request
        Err(error) => raise BadInput(error.error_description)
      }
    }
    None => {
      if fields.get("client_id") is Some(body_id) && body_id != client.client_id {
        raise BadInput("client_id mismatch")
      }
      authorization_request_from_fields(client.client_id, fields)
    }
  }
}

///|
fn resolve_authorization_request(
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
      match
        engine.consume_pushed_authorization(
          request_uri,
          fields.get("client_id"),
        ) {
        Ok(request) => request
        Err(error) => raise BadInput(error.error_description)
      }
    }
    None =>
      match fields.get("request") {
        Some(value) => {
          let jwt = match engine.open_request_object(value) {
            Ok(jwt) => jwt
            Err(_) => raise BadInput("Invalid request object")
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
            None => raise BadInput("Missing client_id")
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
  basic~ : Bool = false,
) -> Unit {
  metrics.record("oauth.error." + error.error)
  if error.error == "invalid_client" {
    if basic {
      conn.send_response(401, "Unauthorized", extra_headers={
        "Content-Type": "application/json; charset=utf-8",
        "Cache-Control": "no-store",
        "Connection": "close",
        "WWW-Authenticate": "Basic realm=\"token\"",
      })
    } else {
      conn.send_response(401, "Unauthorized", extra_headers={
        "Content-Type": "application/json; charset=utf-8",
        "Cache-Control": "no-store",
        "Connection": "close",
      })
    }
    conn.write(@utf8.encode(@json.ToJson::to_json(error).stringify()))
    conn.end_response()
  } else {
    respond(conn, 400, @json.ToJson::to_json(error))
  }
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
  guard raw.length() <= 8192 else { raise BadInput("Parameters exceed 8 KiB") }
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
/// A compact JWT answer (the signed introspection response).
async fn respond_jwt(conn : @http.ServerConnection, body : String) -> Unit {
  conn.send_response(200, "OK", extra_headers={
    "Content-Type": "application/jwt",
    "Cache-Control": "no-store",
    "Connection": "close",
    "X-Content-Type-Options": "nosniff",
  })
  conn.write(@utf8.encode(body))
  conn.end_response()
}

///|
/// A text answer, for the metrics scrape: the content type and the body are both
/// plainly not JSON.
async fn respond_text(conn : @http.ServerConnection, body : String) -> Unit {
  conn.send_response(200, "OK", extra_headers={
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
  conn.send_response(code, if code == 200 { "OK" } else { "Error" }, extra_headers={
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "Connection": "close",
    "X-Content-Type-Options": "nosniff",
  })
  conn.write(@utf8.encode(body.stringify()))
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
) -> Unit {
  if status == 401 {
    conn.send_response(status, "Unauthorized", extra_headers={
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      "Connection": "close",
      "DPoP-Nonce": nonce,
      "WWW-Authenticate": @oidc.dpop_nonce_challenge(status),
    })
  } else {
    conn.send_response(status, "Bad Request", extra_headers={
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      "Connection": "close",
      "DPoP-Nonce": nonce,
    })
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
  let header = @base64.encode(
    @utf8.encode(
      "{\"alg\":\"RS256\",\"typ\":\"" + typ + "\",\"kid\":\"" + kid + "\"}",
    ),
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
