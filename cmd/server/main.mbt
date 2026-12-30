///|
/// Process-level entropy for identifiers; key material is generated inside the
/// library, which records its own entropy stream.
fn random_id() -> String {
  guard @env.rand(32) is Some(bytes) else { abort("OS entropy unavailable") }
  @base64.encode(bytes, padding=false, url_safe=true)
}

///|
/// A malformed request. `Deliver` carries an authorization error the host already knows
/// how to deliver: the client and its redirect_uri were trusted, so the response must
/// reach the client instead of a local error page (upstream
/// authorization_error_handler.js).
suberror BadInput {
  BadInput(String)
  Deliver(@oidc.AuthorizationResponse)
}

///|
/// An unknown client named by an endpoint that answers with the OAuth
/// `invalid_client` error code (for example the logout endpoints).
suberror BadClient {
  BadClient(String)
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
  host_cookie_config.val = provider.cookies()
  host_cookie_secure.val = provider.issuer().has_prefix("https://")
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
  let signing_keys = load_jose_signing_keys(data_dir)
  let request_agreement_keys = load_request_agreement_keys(data_dir)
  let jwks : Json = match provider.issuer_jwks() {
    Some(configured_jwks) => configured_jwks.public_json()
    None =>
      match @oidc.jwks_for(keys, now()) {
        Object(fields) => {
          let entries : Array[Json] = match fields.get("keys") {
            Some(Array(items)) => items.copy()
            _ => []
          }
          // Publish each RSA algorithm under the same identifier the signer uses;
          // an RS256-only JWK must never be used to advertise a PS256 signature.
          let rsa_signing = entries.copy()
          for record in rsa_signing {
            if record is Object(values) &&
              values.get("kid") is Some(String(kid)) {
              for alg in ["RS384", "RS512", "PS256", "PS384", "PS512"] {
                let copy : Map[String, Json] = Map([])
                for name, value in values {
                  copy[name] = value
                }
                copy["alg"] = Json::string(alg)
                copy["kid"] = Json::string(kid + "-" + alg)
                entries.push(Json::object(copy))
              }
            }
          }
          entries.push({
            "kty": Json::string("RSA"),
            "use": Json::string("enc"),
            "kid": Json::string(enc_key.kid),
            "n": Json::string(enc_key.n),
            "e": Json::string(enc_key.e),
          })
          if agreement_key.jwk() is Object(fields) {
            fields.remove("alg")
            entries.push(Json::object(fields))
          }
          for key in request_agreement_keys {
            entries.push(@oidc.JoseKey::new(key).unwrap().public_json())
          }
          for alg in ["ES256", "ES384", "ES512", "Ed25519"] {
            entries.push(signing_keys[alg].public_json())
          }
          Json::object({ "keys": Json::array(entries) })
        }
        other => other
      }
  }
  if jwks is { "keys": Array(public_keys), .. } {
    issuer_verification_keys.val = public_keys
  }
  let engine = @oidc.AuthorizationServer::new(
    provider,
    accounts~,
    clock=now,
    random=random_id,
    // Upstream signs ID Tokens with only `alg` and `kid` in the header
    // (lib/models/id_token.js), and JWT access tokens with `typ: at+jwt`
    // (lib/models/formats/jwt.js).
    sign=claims => sign_jwt(signing_key, active_key.kid, "", claims),
    // OID4VCI mdoc: the same credential key signs the COSE Sig_structure, so an
    // issued document verifies against the key this deployment already publishes.
    mdoc_sign=Some(bytes => signing_key.sign(bytes)),
    request_decrypt=Some(value => {
      @oidc.open_request_object(
        value,
        rsa=Some(enc_private),
        rsa_kid=Some(enc_key.kid),
        agreement=Some(agreement_key),
        keys=request_agreement_keys,
      )
    }),
    // The engine reports the decisions it makes; `respond_error` counts the answers
    // the host gave, so the two together cover successes and failures.
    observe=Some(event => metrics.record(event)),
  )
  engine.set_access_token_signer(claims => {
    sign_jwt(signing_key, active_key.kid, "at+jwt", claims)
  })
  engine.set_jose_signer((claims, alg, typ) => {
    if alg.has_prefix("RS") || alg.has_prefix("PS") {
      @oidc.sign_rsa_jwt(
        signing_key,
        if alg == "RS256" {
          active_key.kid
        } else {
          active_key.kid + "-" + alg
        },
        claims,
        alg,
        typ~,
      )
    } else {
      match signing_keys.get(alg) {
        Some(key) => key.sign(claims, alg, typ~)
        None => Err("No issuer signing key for " + alg)
      }
    }
  })
  host_session_lookup.val = sid => engine.session(sid)
  configure_ciba_host(provider, engine, accounts, state_path)
  engine.set_response_signer(claims => {
    sign_jwt(signing_key, active_key.kid, "oauth-authz-resp+jwt", claims)
  })
  engine.set_introspection_signer(claims => {
    sign_jwt(signing_key, active_key.kid, "token-introspection+jwt", claims)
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
  // Pending RP-initiated logout requests, keyed by the XSRF secret rendered in
  // the confirmation form. Like interactions, they are short-lived in-memory
  // state (upstream keeps the same state on the session record).
  let logout_requests : Map[String, PendingLogout] = Map([])
  // Cookie name and attributes come from the provider's cookie configuration
  // (upstream `cookies.names.session`, `cookies.long.httpOnly` / `sameSite`).
  let session_cookie_name = provider
    .cookie_name("session")
    .unwrap_or("_session")
  let resume_cookie_name = provider
    .cookie_name("resume")
    .unwrap_or("_interaction_resume")
  let session_cookie_options = provider.cookies().long()
  let session_cookie_flags = "; Path=/; Max-Age=" +
    provider.ttl().session().to_string() +
    (if session_cookie_options.http_only() { "; HttpOnly" } else { "" }) +
    "; SameSite=" +
    same_site_label(session_cookie_options.same_site())
  let session_cookie_expired = session_cookie_name +
    "=; Path=/; Max-Age=0" +
    (if session_cookie_options.http_only() { "; HttpOnly" } else { "" }) +
    "; SameSite=" +
    same_site_label(session_cookie_options.same_site())
  @async.with_task_group(group => {
    if provider.features().ciba() {
      group.spawn_bg(
        () => {
          while true {
            @async.sleep(1000)
            if engine.retry_ciba_notifications() > 0 {
              persist_state(engine, state_path)
            }
          }
        },
        no_wait=true,
      )
    }
    server.run_forever(
      (req, conn) => {
        prepare_cookie_context(
          conn,
          req.headers.get("Cookie").unwrap_or(""),
          request_path=req.path.split("?").next().unwrap_or("/").to_owned(),
        )
        defer cookie_renewals.remove(conn.remote_addr().to_string())
        let path = req.path.split("?").next().unwrap_or("")
        let origin_header = req.headers.get("Origin").unwrap_or("")
        let cors_profile = match route_cors_profile(provider, path) {
          Some(profile) =>
            // Upstream attaches the middleware to the endpoint's own methods plus
            // OPTIONS; another method reaches the router's 404 without CORS headers.
            if req.meth == Options ||
              (profile.allow_methods == "GET" && req.meth == Get) ||
              (profile.allow_methods == "POST" && req.meth == Post) {
              Some(profile)
            } else {
              None
            }
          None => None
        }
        let cors_client_based = match cors_profile {
          Some(profile) => profile.client_based
          None => false
        }
        let cors_headers : Map[@http.CaseInsensitiveString, String] = match
          cors_profile {
          Some(profile) =>
            cors_response_headers(
              profile,
              origin_header,
              provider.require_dpop_nonce(),
            )
          None => Map([])
        }
        // Every JSON answer from this request goes through this closure so the
        // endpoint's CORS headers travel with errors as well as successes, like
        // upstream's shared cors middleware that runs before the error handler.
        let respond = async fn(
          c : @http.ServerConnection,
          code : Int32,
          body : Json,
        ) -> Unit {
          send_json_with_headers(c, code, body, cors_headers)
        }
        try {
          // Endpoint paths come from the provider's route table, so a configured remap is
          // honoured by dispatch and by the discovery document alike.
          let routes = provider.routes()
          let features = provider.features()
          let attestation = req.headers.get("OAuth-Client-Attestation")
          let attestation_pop = req.headers.get("OAuth-Client-Attestation-Pop")
          let dpop_proof = req.headers.get("DPoP")
          if req.meth == Options && cors_profile is Some(profile) {
            // Upstream mounts an OPTIONS route beside every CORS-enabled endpoint; a
            // preflight answers 204, while OPTIONS without a request-method header is
            // not a preflight and falls through to the router's 404.
            let headers = cors_preflight_headers(
              profile,
              origin_header,
              req.headers.get("Access-Control-Request-Method"),
              req.headers.get("Access-Control-Request-Headers"),
            )
            if req.headers.get("Access-Control-Request-Method") is Some(_) {
              send_host_response(conn, 204, "No Content", extra_headers=headers)
            } else {
              send_host_response(conn, 404, "Not Found", extra_headers=headers)
            }
            conn.end_response()
          } else if req.meth == Get && path == "/health" {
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
          } else if req.meth == Post &&
            path == routes.challenge() &&
            challenge_enabled(provider) {
            let (body, challenge_headers) = challenge_response(
              provider,
              engine,
              now(),
              dpop_nonce,
              random_id,
            )
            for (name, value) in challenge_headers {
              cors_headers[name] = value
            }
            respond(conn, 200, Json::object(body))
          } else if (
              req.meth == Get ||
              (req.meth == Post && provider.enable_http_post_methods())
            ) &&
            path == routes.authorization() {
            handle_authorization_branch(
              provider, engine, accounts, issuer, now, state_path, dpop_replays,
              dpop_nonce, logout_requests, session_cookie_name, resume_cookie_name,
              session_cookie_flags, session_cookie_expired, metadata, jwks, req,
              conn, path, origin_header, cors_headers, cors_client_based, cors_profile,
              features, routes, attestation, attestation_pop, dpop_proof, signing_key,
            )
          } else if req.meth == Get &&
            path.has_prefix(routes.authorization() + "/") {
            // Upstream authorization resume route: GET /auth/:uid resumes a
            // pending interaction for the browser that started it.
            let uid = path[routes.authorization().length() + 1:].to_owned()
            guard !uid.is_empty() && !uid.contains("/") else {
              raise BadInput("Unknown authorization resume route")
            }
            let cookies = parse_cookies(req.headers.get("Cookie").unwrap_or(""))
            let browser = interaction_browser(cookies, resume_cookie_name, uid)
            match engine.interaction_details(uid, browser) {
              Err(e) => respond(conn, 400, @json.ToJson::to_json(e))
              Ok(details) => {
                guard details.result is Some(_) else {
                  raise BadInput("Interaction has no submitted result")
                }
                match
                  engine.interaction_finished_with_session(
                    uid,
                    browser,
                    @oidc.InteractionResult::oidc(),
                  ) {
                  Err(e) => respond(conn, 400, @json.ToJson::to_json(e))
                  Ok(completed) => {
                    match engine.mirror_interaction(uid) {
                      Ok(_) => ()
                      Err(reason) => {
                        respond(conn, 500, {
                          "error": "server_error",
                          "error_description": reason,
                        })
                        return
                      }
                    }
                    match
                      engine.mirror_authorization_response(completed.response) {
                      Ok(_) => ()
                      Err(reason) => {
                        respond(conn, 500, {
                          "error": "server_error",
                          "error_description": reason,
                        })
                        return
                      }
                    }
                    persist_state(engine, state_path)
                    let cookie = match completed.session {
                      Some(session) => {
                        match engine.save_session_adapter(session.sid) {
                          Ok(_) => ()
                          Err(reason) => {
                            respond(conn, 500, {
                              "error": "server_error",
                              "error_description": reason,
                            })
                            return
                          }
                        }
                        Some(
                          session_cookie_name +
                          "=" +
                          browser +
                          ":" +
                          session.sid +
                          session_cookie_flags,
                        )
                      }
                      None => None
                    }
                    send_authorization_response(
                      conn,
                      completed.response,
                      provider=Some(provider),
                      cookie~,
                      cookie_headers=interaction_cookie_headers(
                        provider,
                        uid,
                        browser,
                        clear=true,
                      ),
                    )
                  }
                }
              }
            }
          } else if (req.meth == Get || req.meth == Post) &&
            path.has_prefix("/interaction/") &&
            features.dev_interactions() {
            handle_interaction_branch(
              provider, engine, accounts, issuer, now, state_path, dpop_replays,
              dpop_nonce, logout_requests, session_cookie_name, resume_cookie_name,
              session_cookie_flags, session_cookie_expired, metadata, jwks, req,
              conn, path, origin_header, cors_headers, cors_client_based, cors_profile,
              features, routes, attestation, attestation_pop, dpop_proof, signing_key,
            )
          } else if req.meth == Post &&
            path == routes.pushed_authorization_request() &&
            features.pushed_authorization_requests() {
            guard req.headers
              .get("Content-Type")
              .unwrap_or("")
              .has_prefix("application/x-www-form-urlencoded") else {
              raise BadInput(
                "Expected form-encoded pushed authorization request",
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
              attestation~,
            )
            ensure_client_id_metadata_client(provider, client_id)
            match
              provider.authenticate_client(
                client_id,
                secret=client_secret,
                assertion=client_assertion,
                assertion_type=client_assertion_type,
                tls_subject~,
                tls_context=mtls_request_context(provider, req.headers),
                attestation~,
                attestation_pop~,
                dpop_proof~,
                audience=provider.issuer() +
                  routes.pushed_authorization_request(),
                now=now(),
              ) {
              Ok(client) => {
                if cors_client_based &&
                  !origin_header.is_empty() &&
                  !provider.allows_cors_origin(origin_header, client) {
                  cors_headers.remove("Access-Control-Allow-Origin")
                  respond(
                    conn,
                    400,
                    origin_not_allowed_error(origin_header, client.client_id),
                  )
                  return
                }
                let request = request_from_par_fields(
                  engine,
                  client,
                  provider,
                  fields,
                  now(),
                )
                let request_object = fields.get("request") is Some(_)
                match
                  engine.push_authorization_adapter(
                    request,
                    client.client_id,
                    request_object~,
                  ) {
                  Ok(document) => respond(conn, 201, document)
                  Err(e) =>
                    respond_error_with_event(
                      provider,
                      path,
                      conn,
                      e,
                      cors_headers,
                      basic=req.headers.get("Authorization") is Some(_),
                    )
                }
              }
              Err(e) =>
                respond_error_with_event(
                  provider,
                  path,
                  conn,
                  e,
                  cors_headers,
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
              cookies.get(session_cookie_name),
              session_cookie_name,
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
              let subject = match
                accounts.authenticate_async(username, submitted) {
                Ok(Some(account)) => Some(account.subject)
                Ok(None) => None
                Err(reason) => {
                  respond(conn, 500, {
                    "error": "server_error",
                    "error_description": reason,
                  })
                  return
                }
              }
              if subject is Some(value) {
                if decision {
                  let session = engine.open_session(
                    value,
                    remember=fields.get("remember") != Some("false"),
                  )
                  match engine.save_session_adapter(session.sid) {
                    Ok(_) => opened_session = Some(session.sid)
                    Err(reason) => {
                      respond(conn, 500, {
                        "error": "server_error",
                        "error_description": reason,
                      })
                      return
                    }
                  }
                }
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
                match engine.mirror_authorization_response(response) {
                  Ok(_) => ()
                  Err(reason) => {
                    respond(conn, 500, {
                      "error": "server_error",
                      "error_description": reason,
                    })
                    return
                  }
                }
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
                  provider=Some(provider),
                  cookie=Some(
                    session_cookie_name +
                    "=" +
                    session_value +
                    session_cookie_flags,
                  ),
                )
              }
            }
          } else if (
              req.meth == Get ||
              (req.meth == Post && provider.enable_http_post_methods())
            ) &&
            path == routes.end_session() &&
            features.rp_initiated_logout() {
            handle_logout_branch(
              provider, engine, accounts, issuer, now, state_path, dpop_replays,
              dpop_nonce, logout_requests, session_cookie_name, resume_cookie_name,
              session_cookie_flags, session_cookie_expired, metadata, jwks, req,
              conn, path, origin_header, cors_headers, cors_client_based, cors_profile,
              features, routes, attestation, attestation_pop, dpop_proof, signing_key,
            )
          } else if req.meth == Post &&
            path == routes.end_session() + "/confirm" &&
            features.rp_initiated_logout() {
            handle_login_branch(
              provider, engine, accounts, issuer, now, state_path, dpop_replays,
              dpop_nonce, logout_requests, session_cookie_name, resume_cookie_name,
              session_cookie_flags, session_cookie_expired, metadata, jwks, req,
              conn, path, origin_header, cors_headers, cors_client_based, cors_profile,
              features, routes, attestation, attestation_pop, dpop_proof, signing_key,
            )
          } else if req.meth == Get &&
            path == routes.end_session() + "/success" &&
            features.rp_initiated_logout() {
            let params = query_parameters(req.path)
            if params.get("client_id") is Some(client_id) &&
              provider.client(client_id) is None {
              raise BadClient("client is invalid")
            }
            send_html_page(conn, logout_success_page(params.get("client_id")))
          } else if req.meth == Post && path == routes.token() {
            handle_token_branch(
              provider, engine, accounts, issuer, now, state_path, dpop_replays,
              dpop_nonce, logout_requests, session_cookie_name, resume_cookie_name,
              session_cookie_flags, session_cookie_expired, metadata, jwks, req,
              conn, path, origin_header, cors_headers, cors_client_based, cors_profile,
              features, routes, attestation, attestation_pop, dpop_proof, signing_key,
            )
          } else if req.meth == Post &&
            path == routes.device_authorization() &&
            features.device_flow() {
            guard req.headers
              .get("Content-Type")
              .unwrap_or("")
              .has_prefix("application/x-www-form-urlencoded") else {
              raise BadInput(
                "Expected form-encoded device authorization request",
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
              attestation~,
            )
            match
              provider.authenticate_client(
                client_id,
                secret=client_secret,
                assertion=client_assertion,
                assertion_type=client_assertion_type,
                tls_subject~,
                tls_context=mtls_request_context(provider, req.headers),
                attestation~,
                attestation_pop~,
                dpop_proof~,
                audience=provider.issuer() + routes.device_authorization(),
                now=now(),
              ) {
              Ok(client) => {
                if cors_client_based &&
                  !origin_header.is_empty() &&
                  !provider.allows_cors_origin(origin_header, client) {
                  cors_headers.remove("Access-Control-Allow-Origin")
                  respond(
                    conn,
                    400,
                    origin_not_allowed_error(origin_header, client.client_id),
                  )
                  return
                }
                match
                  engine.device_authorize_adapter(
                    client.client_id,
                    fields.get("scope"),
                    resources=fields.resources,
                  ) {
                  Ok(document) => respond(conn, 200, document)
                  Err(e) =>
                    respond_error_with_event(
                      provider,
                      path,
                      conn,
                      e,
                      cors_headers,
                      basic=req.headers.get("Authorization") is Some(_),
                    )
                }
              }
              Err(e) =>
                respond_error_with_event(
                  provider,
                  path,
                  conn,
                  e,
                  cors_headers,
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
              attestation~,
            )
            match
              provider.authenticate_client(
                client_id,
                secret=client_secret,
                assertion=client_assertion,
                assertion_type=client_assertion_type,
                tls_subject~,
                tls_context=mtls_request_context(provider, req.headers),
                attestation~,
                attestation_pop~,
                dpop_proof~,
                audience=provider.issuer() + routes.backchannel_authentication(),
                now=now(),
              ) {
              Ok(client) =>
                match ciba_request_form(provider, client, fields, now()) {
                  Err(e) =>
                    respond_error_with_event(
                      provider,
                      path,
                      conn,
                      e,
                      cors_headers,
                      basic=req.headers.get("Authorization") is Some(_),
                    )
                  Ok(fields) =>
                    match
                      engine.backchannel_authenticate_async(
                        client.client_id,
                        fields.get("scope"),
                        login_hint=fields.get("login_hint"),
                        login_hint_token=fields.get("login_hint_token"),
                        id_token_hint=fields.get("id_token_hint"),
                        request_context=fields.get("request_context"),
                        user_code=fields.get("user_code"),
                        binding_message=fields.get("binding_message"),
                        requested_expiry=parse_seconds(
                          fields.get("requested_expiry"),
                        ),
                        client_notification_token=fields.get(
                          "client_notification_token",
                        ),
                        nonce=fields.get("nonce"),
                        claims=fields.get("claims"),
                        authorization_details=ciba_authorization_details(fields),
                        resources=fields.resources,
                      ) {
                      Ok(document) => {
                        persist_state(engine, state_path)
                        respond(conn, 200, document)
                      }
                      Err(e) =>
                        respond_error_with_event(
                          provider,
                          path,
                          conn,
                          e,
                          cors_headers,
                          basic=req.headers.get("Authorization") is Some(_),
                        )
                    }
                }
              Err(e) =>
                respond_error_with_event(
                  provider,
                  path,
                  conn,
                  e,
                  cors_headers,
                  basic=req.headers.get("Authorization") is Some(_),
                )
            }
          } else if (req.meth == Get || req.meth == Post) &&
            features.ciba() &&
            features.dev_interactions() &&
            path.has_prefix(routes.backchannel_authentication() + "/") {
            handle_ciba_device(
              provider,
              engine,
              accounts,
              req,
              conn,
              path[routes.backchannel_authentication().length() + 1:].to_owned(),
              state_path,
              now(),
            )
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
            let session = request_session(req, engine, name=session_cookie_name)
            match engine.device_info_adapter(raw_code) {
              Ok(Some(info)) =>
                send_html_page(
                  conn,
                  device_consent_page(
                    info,
                    session is Some(_),
                    "",
                    action=routes.code_verification(),
                  ),
                )
              Ok(None) =>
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
              Err(reason) =>
                respond(conn, 500, {
                  "error": "server_error",
                  "error_description": reason,
                })
            }
          } else if req.meth == Post &&
            path == routes.code_verification() &&
            features.device_flow() {
            if req.headers.get("Origin") is Some(origin) {
              guard origin == issuer else { raise BadInput("Origin mismatch") }
            }
            let fields = parse_form(read_body(conn))
            let raw_code = required(fields, "user_code")
            let session = request_session(req, engine, name=session_cookie_name)
            match engine.device_info_adapter(raw_code) {
              Ok(Some(info)) =>
                complete_device_approval(
                  conn,
                  engine,
                  accounts,
                  info,
                  fields,
                  session,
                  device_path=routes.code_verification(),
                  cookie_name=session_cookie_name,
                  cookie_flags=session_cookie_flags,
                )
              Ok(None) =>
                send_html_page(
                  conn,
                  device_code_page(
                    "用户代码无效或已过期",
                    action=routes.code_verification(),
                  ),
                )
              Err(reason) =>
                respond(conn, 500, {
                  "error": "server_error",
                  "error_description": reason,
                })
            }
          } else if req.meth == Post &&
            path == routes.registration() &&
            features.registration() {
            handle_register(conn, provider, req, now(), engine, state_path)
          } else if path.has_prefix(routes.registration() + "/") &&
            features.registration_management() &&
            (req.meth == Get || req.meth == Put || req.meth == Delete) {
            let client_id = path[routes.registration().length() + 1:].to_owned()
            if client_id.is_empty() {
              respond(conn, 404, { "error": "not_found" })
            } else {
              handle_registration_manage(
                conn,
                provider,
                req,
                client_id,
                now(),
                engine,
                state_path,
              )
            }
          } else if (req.meth == Get || req.meth == Post || req.meth == Options) &&
            path == routes.userinfo() &&
            features.userinfo() {
            handle_registration_branch(
              provider, engine, accounts, issuer, now, state_path, dpop_replays,
              dpop_nonce, logout_requests, session_cookie_name, resume_cookie_name,
              session_cookie_flags, session_cookie_expired, metadata, jwks, req,
              conn, path, origin_header, cors_headers, cors_client_based, cors_profile,
              features, routes, attestation, attestation_pop, dpop_proof, signing_key,
            )
          } else if req.meth == Get &&
            path == "/.well-known/openid-credential-issuer" &&
            features.openid4vci() {
            // OID4VCI §11.2: what a wallet reads before it asks for anything.
            respond(conn, 200, provider.credential_issuer_metadata())
          } else if req.meth == Get &&
            path.has_prefix("/credential_offer/") &&
            features.openid4vci() {
            // OID4VCI §4.1.2: the wallet dereferences the offer URI it was handed. The
            // record is single use, so a second read of the same URI finds nothing.
            let id = path[18:].to_owned()
            match engine.credential_offer_at(id) {
              Ok(offer) => respond(conn, 200, offer)
              Err(e) =>
                respond_error_with_event(
                  provider,
                  path,
                  conn,
                  e,
                  cors_headers,
                  basic=false,
                )
            }
          } else if req.meth == Post &&
            path == routes.credential() &&
            features.openid4vci() {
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
            if cors_client_based && !origin_header.is_empty() {
              match engine.access_token_client_id(credential_token) {
                Some(client_id) =>
                  match provider.client(client_id) {
                    Some(client) =>
                      if !provider.allows_cors_origin(origin_header, client) {
                        cors_headers.remove("Access-Control-Allow-Origin")
                        respond(
                          conn,
                          400,
                          origin_not_allowed_error(origin_header, client_id),
                        )
                        return
                      }
                    None => ()
                  }
                None => ()
              }
            }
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
                    allowed_algs=provider
                      .enabled_jwa()
                      .dpop_signing_alg_values(),
                    on_replay=Some((jkt, jti) => {
                      metrics.record("replay_detection.saved")
                      provider.emit(
                        "replay_detection.saved",
                        Json::object({
                          "event": Json::string("replay_detection.saved"),
                          "iss": Json::string(jkt),
                          "jti": Json::string(jti),
                        }),
                      )
                    }),
                    on_expire=Some(_ => {
                      metrics.record("replay_detection.destroyed")
                    }),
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
                    respond_error_with_event(
                      provider,
                      path,
                      conn,
                      e,
                      cors_headers,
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
                    respond_error_with_event(
                      provider,
                      path,
                      conn,
                      e,
                      cors_headers,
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
              attestation~,
            )
            match
              provider.authenticate_client(
                client_id,
                secret~,
                assertion~,
                assertion_type~,
                tls_subject~,
                tls_context=mtls_request_context(provider, req.headers),
                attestation~,
                attestation_pop~,
                dpop_proof~,
                audience=provider.issuer() + routes.revocation(),
                now=now(),
              ) {
              Ok(client) => {
                if cors_client_based &&
                  !origin_header.is_empty() &&
                  !provider.allows_cors_origin(origin_header, client) {
                  cors_headers.remove("Access-Control-Allow-Origin")
                  respond(
                    conn,
                    400,
                    origin_not_allowed_error(origin_header, client.client_id),
                  )
                  return
                }
                match
                  engine.revoke_token_adapter(
                    fields.get("token").unwrap_or(""),
                    client_id,
                  ) {
                  Ok(_) => ()
                  Err(reason) => {
                    respond(conn, 500, {
                      "error": "server_error",
                      "error_description": reason,
                    })
                    return
                  }
                }
                persist_state(engine, state_path)
                // RFC 7009: an unknown token is not an error.
                cors_headers["Cache-Control"] = "no-store"
                cors_headers["Connection"] = "close"
                send_host_response(conn, 200, "OK", extra_headers=cors_headers)
                conn.end_response()
              }
              Err(e) =>
                respond_error_with_event(
                  provider,
                  path,
                  conn,
                  e,
                  cors_headers,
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
              attestation~,
            )
            match
              provider.authenticate_client(
                client_id,
                secret~,
                assertion~,
                assertion_type~,
                tls_subject~,
                tls_context=mtls_request_context(provider, req.headers),
                attestation~,
                attestation_pop~,
                dpop_proof~,
                audience=provider.issuer() + routes.introspection(),
                now=now(),
              ) {
              Ok(client) => {
                if cors_client_based &&
                  !origin_header.is_empty() &&
                  !provider.allows_cors_origin(origin_header, client) {
                  cors_headers.remove("Access-Control-Allow-Origin")
                  respond(
                    conn,
                    400,
                    origin_not_allowed_error(origin_header, client.client_id),
                  )
                  return
                }
                // Upstream's default `features.introspection.allowedPolicy`
                // (lib/helpers/defaults.js) does not refuse a public client outright: a
                // token that belongs to another client is answered `active: false`, so a
                // caller cannot learn whether it exists. The engine already scopes its
                // answer to the calling client.
                // `features.jwtIntrospection`: a client that registered an algorithm gets
                // the same object wrapped in a `token-introspection+jwt` when the request
                // negotiates it; a client requiring encryption is refused without that
                // Accept value.
                let accept_jwt = accepts_introspection_jwt(
                  req.headers.get("Accept").unwrap_or(""),
                )
                match
                  engine.introspect_response(
                    fields.get("token").unwrap_or(""),
                    client_id,
                    accept_jwt~,
                  ) {
                  Ok(@oidc.Plain(answer)) => respond(conn, 200, answer)
                  Ok(@oidc.Signed(jwt)) =>
                    respond_jwt(
                      conn,
                      jwt,
                      cors_headers,
                      content_type="application/token-introspection+jwt; charset=utf-8",
                    )
                  Err(e) =>
                    respond_error_with_event(
                      provider,
                      path,
                      conn,
                      e,
                      cors_headers,
                      basic=req.headers.get("Authorization") is Some(_),
                    )
                }
              }
              Err(e) =>
                respond_error_with_event(
                  provider,
                  path,
                  conn,
                  e,
                  cors_headers,
                  basic=req.headers.get("Authorization") is Some(_),
                )
            }
          } else {
            respond(conn, 404, { "error": "not_found" })
          }
        } catch {
          BadInput(message) => {
            provider.emit_endpoint_error(
              endpoint_name_for_path(provider, path),
              @oidc.OAuthError::{
                error: "invalid_request",
                error_description: message,
              },
            )
            respond(conn, 400, {
              "error": "invalid_request",
              "error_description": message,
            })
          }
          BadClient(message) => {
            provider.emit_endpoint_error(
              endpoint_name_for_path(provider, path),
              @oidc.OAuthError::{
                error: "invalid_client",
                error_description: message,
              },
            )
            respond(conn, 400, {
              "error": "invalid_client",
              "error_description": message,
            })
          }
          _ => {
            provider.emit_endpoint_error(
              endpoint_name_for_path(provider, path),
              @oidc.OAuthError::{
                error: "server_error",
                error_description: "",
              },
            )
            respond(conn, 500, { "error": "server_error" })
          }
        }
      },
      allow_failure=true,
      max_connections=32,
    )
  })
}

///|
/// Persist the durable protocol state. Writing a temporary file and renaming it
/// over the previous one means a crash leaves either the old or the new document,
/// never a half-written one.
let persistence_lock : @async.Mutex = @async.Mutex::Mutex()

///|
async fn persist_state(
  engine : @oidc.AuthorizationServer,
  path : String,
) -> Unit {
  persistence_lock.acquire()
  defer persistence_lock.release()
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
/// Render one pending interaction (upstream devInteractions `/interaction/:uid`).
/// The login step asks for the local account password; the consent step asks
/// for an explicit approve/deny decision. Both submit back to the same URL and
/// offer an abort link that answers `access_denied`.
fn interaction_page(details : @oidc.InteractionDetails) -> String {
  let action = "/interaction/" + html_escape(details.id)
  let intro = "<!doctype html><html lang='zh'><meta charset='utf-8'><title>MoonOIDC 授权</title>" +
    "<h1>MoonOIDC 授权</h1><p>应用 <strong>" +
    html_escape(details.client_id) +
    "</strong> 请求授权：" +
    html_escape(details.scopes.join(" ")) +
    "</p>"
  let abort = "<p><a href='/interaction/" +
    html_escape(details.id) +
    "/abort'>中止授权</a></p></html>"
  if details.prompt == "consent" {
    intro +
    "<p>你已登录，确认是否授权。</p>" +
    "<form method='post' action='" +
    action +
    "'><input type='hidden' name='prompt' value='consent'>" +
    "<button name='consent' value='yes'>允许此应用</button>" +
    "<button name='consent' value='no'>拒绝授权</button></form>" +
    abort
  } else {
    intro +
    "<p>请使用配置中的本地账号登录。</p>" +
    "<form method='post' action='" +
    action +
    "'><input type='hidden' name='prompt' value='login'>" +
    "<label>用户名 <input name='username' autocomplete='username' required></label>" +
    "<label>密码 <input name='password' type='password' autocomplete='current-password' required></label>" +
    "<label>登录时长 <select name='remember'><option value='true'>记住登录</option><option value='false'>仅本次浏览器会话</option></select></label>" +
    "<button name='consent' value='yes'>登录并允许此应用</button>" +
    "<button name='consent' value='no'>登录并拒绝授权</button></form>" +
    abort
  }
}
