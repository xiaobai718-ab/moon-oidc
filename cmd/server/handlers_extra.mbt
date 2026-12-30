///|
async fn handle_authorization_branch(
  provider : @oidc.Provider,
  engine : @oidc.AuthorizationServer,
  accounts : @oidc.AccountStore,
  issuer : String,
  now : () -> Int64,
  state_path : String,
  dpop_replays : Map[String, Int64],
  dpop_nonce : @oidc.DpopNonce,
  logout_requests : Map[String, PendingLogout],
  session_cookie_name : String,
  resume_cookie_name : String,
  session_cookie_flags : String,
  session_cookie_expired : String,
  metadata : Json,
  jwks : Json,
  req : @http.RequestHeader,
  conn : @http.ServerConnection,
  path : StringView,
  origin_header : String,
  cors_headers : Map[@http.CaseInsensitiveString, String],
  cors_client_based : Bool,
  cors_profile : CorsProfile?,
  features : @oidc.Features,
  routes : @oidc.Routes,
  attestation : String?,
  attestation_pop : String?,
  dpop_proof : String?,
  signing_key : @rsa.PrivateKey,
) -> Unit {
  let _ = (
    provider, signing_key, engine, accounts, issuer, now, state_path, dpop_replays,
    dpop_nonce, logout_requests, session_cookie_name, resume_cookie_name, session_cookie_flags,
    session_cookie_expired, metadata, jwks, req, conn, path, origin_header, cors_headers,
    cors_client_based, cors_profile, features, routes, attestation, attestation_pop,
    dpop_proof,
  )
  let respond = async fn(
    c : @http.ServerConnection,
    code : Int32,
    body : Json,
  ) -> Unit {
    send_json_with_headers(c, code, body, cors_headers)
  }
  let _ = respond
  let _ = respond
  // Upstream enableHttpPostMethods mounts POST on /auth; parameters then
  // come from the form body (the query string is not merged). A request whose
  // parameters cannot even be read has no trusted redirect recipient, so any
  // failure here is answered with the same HTML error page as an untrusted
  // client (D-041/D-048), never a JSON error.
  let fields = try {
    if req.meth == Post {
      post_form_parameters(
        conn,
        req.headers.get("Content-Type"),
        routes.authorization(),
      )
    } else {
      let query = req.path.split("?").collect()
      guard query.length() == 2 else {
        raise BadInput("Missing authorization parameters")
      }
      parse_form(query[1].to_owned())
    }
  } catch {
    BadInput(message) => {
      send_authorization_error_page(
        conn,
        @oidc.OAuthError::{
          error: "invalid_request",
          error_description: message,
        },
        issuer,
      )
      return
    }
    _ => {
      send_authorization_error_page(
        conn,
        @oidc.OAuthError::{
          error: "invalid_request",
          error_description: "Malformed authorization parameters",
        },
        issuer,
      )
      return
    }
  }
  // OAuth Client ID Metadata Document: materialize a dynamic client for
  // an https client_id before the request is validated.
  let mut metadata_client_id = fields.get("client_id")
  if metadata_client_id is None {
    match fields.get("request") {
      Some(value) =>
        match engine.open_request_object(value) {
          Ok(jwt) =>
            match @oidc.request_object_client_id(jwt) {
              Some(client_id) => metadata_client_id = Some(client_id)
              None => ()
            }
          Err(_) => ()
        }
      None => ()
    }
  }
  match metadata_client_id {
    Some(client_id) => ensure_client_id_metadata_client(provider, client_id)
    None => ()
  }
  // Web Message Response Mode relay mode is not supported (the upstream
  // feature rejects `web_message_uri` with an invalid_request).
  if fields.get("web_message_uri") is Some(_) &&
    (
      fields.get("response_mode") is Some("web_message") ||
      fields.get("response_mode") is Some("web_message.jwt")
    ) {
    raise BadInput("Web Message Response Mode Relay Mode is not supported")
  }
  let request = resolve_authorization_request(engine, provider, fields, now()) catch {
    Deliver(response) => {
      // The client and its redirect_uri are trusted, so this error goes back through
      // the registered redirect_uri (upstream authorization_error_handler.js).
      send_authorization_response(conn, response, provider=Some(provider))
      return
    }
    BadInput(message) => {
      send_authorization_error_page(
        conn,
        @oidc.OAuthError::{
          error: "invalid_request",
          error_description: message,
        },
        issuer,
      )
      return
    }
  }
  let browser = random_id()
  let cookies = parse_cookies(req.headers.get("Cookie").unwrap_or(""))
  // One cookie carries both the interaction binding and the session, so a
  // response never needs two Set-Cookie headers.
  let (cookie_browser, session) = match cookies.get(session_cookie_name) {
    Some(value) => {
      let parts = value.split(":").collect()
      match parts {
        [b, sid, ..] => (b.to_owned(), Some(sid.to_owned()))
        _ => (value, None)
      }
    }
    None => (browser, None)
  }
  let session = match session {
    Some(sid) =>
      match engine.touch_session_adapter(sid) {
        Ok(Some(session)) => Some(session.sid)
        Ok(None) => Some(sid)
        Err(reason) => {
          send_json_with_headers(
            conn,
            500,
            { "error": "server_error", "error_description": reason },
            cors_headers,
          )
          return
        }
      }
    None => None
  }
  let pushed = fields.get("request_uri") is Some(_)
  let request_object = fields.get("request") is Some(_)
  match
    engine.authorize(request, cookie_browser, session, pushed~, request_object~) {
    // Only the client's own registered redirect_uri may receive an
    // error response; anything rejected before that stays local.
    Err(@oidc.Untrusted(e)) => send_authorization_error_page(conn, e, issuer)
    Err(@oidc.Reported(response, _)) =>
      send_authorization_response(conn, response, provider=Some(provider))
    Ok(@oidc.Denied(response)) =>
      send_authorization_response(conn, response, provider=Some(provider))
    Ok(@oidc.CodeIssued(response)) => {
      match engine.mirror_authorization_response(response) {
        Ok(_) => ()
        Err(reason) => {
          send_json_with_headers(
            conn,
            500,
            { "error": "server_error", "error_description": reason },
            cors_headers,
          )
          return
        }
      }
      // A code or front-channel token issued without a prompt must be
      // durable before the redirect, for the same reason as /login.
      persist_state(engine, state_path)
      send_authorization_response(conn, response, provider=Some(provider))
    }
    Ok(id_or_consent) => {
      let id = match id_or_consent {
        @oidc.NeedsLogin(id) => id
        @oidc.NeedsConsent(id) => id
        _ => raise BadInput("Unexpected authorization outcome")
      }
      match engine.mirror_interaction(id) {
        Ok(_) => ()
        Err(reason) => {
          send_json_with_headers(
            conn,
            500,
            { "error": "server_error", "error_description": reason },
            cors_headers,
          )
          return
        }
      }
      let _needs_consent = id_or_consent is @oidc.NeedsConsent(_)
      persist_state(engine, state_path)
      // Upstream lib/actions/authorization/interactions.js: when an interaction is
      // needed the authorization endpoint answers 303 and redirects to the
      // interaction URL, storing the uid behind the short-lived interaction cookie.
      // The page itself is served by /interaction/:uid.
      send_host_response(
        conn,
        303,
        "See Other",
        cookie_headers=interaction_cookie_headers(provider, id, cookie_browser),
        extra_headers={
          "Location": "/interaction/" + id,
          "Cache-Control": "no-store",
          "Connection": "close",
          "Referrer-Policy": "no-referrer",
        },
      )
      conn.end_response()
    }
  }
}

///|
async fn handle_interaction_branch(
  provider : @oidc.Provider,
  engine : @oidc.AuthorizationServer,
  accounts : @oidc.AccountStore,
  issuer : String,
  now : () -> Int64,
  state_path : String,
  dpop_replays : Map[String, Int64],
  dpop_nonce : @oidc.DpopNonce,
  logout_requests : Map[String, PendingLogout],
  session_cookie_name : String,
  resume_cookie_name : String,
  session_cookie_flags : String,
  session_cookie_expired : String,
  metadata : Json,
  jwks : Json,
  req : @http.RequestHeader,
  conn : @http.ServerConnection,
  path : StringView,
  origin_header : String,
  cors_headers : Map[@http.CaseInsensitiveString, String],
  cors_client_based : Bool,
  cors_profile : CorsProfile?,
  features : @oidc.Features,
  routes : @oidc.Routes,
  attestation : String?,
  attestation_pop : String?,
  dpop_proof : String?,
  signing_key : @rsa.PrivateKey,
) -> Unit {
  let _ = (
    provider, signing_key, engine, accounts, issuer, now, state_path, dpop_replays,
    dpop_nonce, logout_requests, session_cookie_name, resume_cookie_name, session_cookie_flags,
    session_cookie_expired, metadata, jwks, req, conn, path, origin_header, cors_headers,
    cors_client_based, cors_profile, features, routes, attestation, attestation_pop,
    dpop_proof,
  )
  let respond = async fn(
    c : @http.ServerConnection,
    code : Int32,
    body : Json,
  ) -> Unit {
    send_json_with_headers(c, code, body, cors_headers)
  }
  let _ = respond
  // Upstream devInteractions route surface: GET renders the pending
  // login/consent interaction, POST submits it, GET .../abort denies it.
  let rest = path[13:].to_owned()
  let is_abort = req.meth == Get && rest.has_suffix("/abort")
  let uid = if is_abort { rest[:rest.length() - 6].to_owned() } else { rest }
  let cookies = parse_cookies(req.headers.get("Cookie").unwrap_or(""))
  let browser = interaction_browser(
    cookies,
    provider.cookie_name("interaction").unwrap(),
    uid,
  )
  if is_abort {
    match engine.abort_interaction(uid, browser) {
      Ok(response) => {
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
        persist_state(engine, state_path)
        send_authorization_response(
          conn,
          response,
          provider=Some(provider),
          cookie_headers=interaction_cookie_headers(
            provider,
            uid,
            browser,
            clear=true,
          ),
        )
      }
      Err(e) => respond(conn, 400, @json.ToJson::to_json(e))
    }
  } else {
    match engine.interaction_details(uid, browser) {
      Err(e) => respond(conn, 400, @json.ToJson::to_json(e))
      Ok(details) =>
        if req.meth == Get {
          send_host_response(conn, 200, "OK", extra_headers={
            "Content-Type": "text/html; charset=utf-8",
            "Cache-Control": "no-store",
            "Connection": "close",
            "Content-Security-Policy": "default-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
            "Referrer-Policy": "no-referrer",
          })
          conn.write(@utf8.encode(interaction_page(details)))
          conn.end_response()
        } else {
          if req.headers.get("Origin") is Some(origin) {
            guard origin == issuer else { raise BadInput("Origin mismatch") }
          }
          let fields = parse_form(read_body(conn))
          let decision = fields.get("consent") == Some("yes")
          let result = if !decision {
            @oidc.InteractionResult::oidc(
              error=Some("access_denied"),
              error_description=Some("End-User denied authorization"),
            )
          } else if details.prompt == "consent" {
            @oidc.InteractionResult::oidc(
              consent=Some(@oidc.InteractionConsent::new()),
            )
          } else {
            let username = fields.get("username").unwrap_or("")
            let password = fields.get("password").unwrap_or("")
            let account = match
              accounts.authenticate_async(username, password) {
              Ok(Some(account)) => account
              Err(reason) => {
                respond(conn, 500, {
                  "error": "server_error",
                  "error_description": reason,
                })
                return
              }
              Ok(None) => {
                // Reuse the engine's browser binding, expiry and attempt counter.
                match engine.login(uid, browser, None, consent=true) {
                  Err(error) => respond(conn, 400, @json.ToJson::to_json(error))
                  Ok(_) => ()
                }
                return
              }
            }
            @oidc.InteractionResult::oidc(
              login=Some(
                @oidc.InteractionLogin::new(
                  account.subject,
                  remember=fields.get("remember") != Some("false"),
                ),
              ),
            )
          }
          match engine.interaction_result(uid, browser, result) {
            Err(error) => respond(conn, 400, @json.ToJson::to_json(error))
            Ok(return_to) => {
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
              persist_state(engine, state_path)
              send_host_response(conn, 303, "See Other", extra_headers={
                "Location": return_to,
                "Cache-Control": "no-store",
                "Connection": "close",
              })
              conn.end_response()
            }
          }
        }
    }
  }
}

///|
async fn handle_logout_branch(
  provider : @oidc.Provider,
  engine : @oidc.AuthorizationServer,
  accounts : @oidc.AccountStore,
  issuer : String,
  now : () -> Int64,
  state_path : String,
  dpop_replays : Map[String, Int64],
  dpop_nonce : @oidc.DpopNonce,
  logout_requests : Map[String, PendingLogout],
  session_cookie_name : String,
  resume_cookie_name : String,
  session_cookie_flags : String,
  session_cookie_expired : String,
  metadata : Json,
  jwks : Json,
  req : @http.RequestHeader,
  conn : @http.ServerConnection,
  path : StringView,
  origin_header : String,
  cors_headers : Map[@http.CaseInsensitiveString, String],
  cors_client_based : Bool,
  cors_profile : CorsProfile?,
  features : @oidc.Features,
  routes : @oidc.Routes,
  attestation : String?,
  attestation_pop : String?,
  dpop_proof : String?,
  signing_key : @rsa.PrivateKey,
) -> Unit {
  let _ = (
    provider, signing_key, engine, accounts, issuer, now, state_path, dpop_replays,
    dpop_nonce, logout_requests, session_cookie_name, resume_cookie_name, session_cookie_flags,
    session_cookie_expired, metadata, jwks, req, conn, path, origin_header, cors_headers,
    cors_client_based, cors_profile, features, routes, attestation, attestation_pop,
    dpop_proof,
  )
  let respond = async fn(
    c : @http.ServerConnection,
    code : Int32,
    body : Json,
  ) -> Unit {
    send_json_with_headers(c, code, body, cors_headers)
  }
  let _ = respond
  // Upstream endpoint: validate the request, store the logout details
  // behind an XSRF secret and render a confirmation page. The session is
  // not ended until POST end_session/confirm succeeds. With
  // enableHttpPostMethods POST carries the parameters in the form body.
  let params = if req.meth == Post {
    post_form_parameters(
      conn,
      req.headers.get("Content-Type"),
      routes.end_session(),
    )
  } else {
    query_parameters(req.path)
  }
  let session = request_session(req, engine, name=session_cookie_name)
  let hint = match params.get("id_token_hint") {
    Some(token) => Some(verify_logout_hint(token, provider, now()))
    None => None
  }
  let hint_client = match hint {
    Some(payload) => id_token_audience(payload)
    None => None
  }
  let query_client = params.get("client_id")
  if query_client is Some(query) &&
    hint_client is Some(from_hint) &&
    query != from_hint {
    raise BadInput("client_id does not match the provided id_token_hint")
  }
  let client_id = match query_client {
    Some(client_id) => Some(client_id)
    None => hint_client
  }
  match query_client {
    Some(cid) =>
      if provider.client(cid) is None {
        raise BadClient("client is invalid")
      }
    None =>
      match hint_client {
        Some(cid) =>
          if provider.client(cid) is None {
            raise BadClient("unrecognized id_token_hint audience")
          }
        None => ()
      }
  }
  let raw_target = params.get("post_logout_redirect_uri")
  let target = match (client_id, raw_target) {
    (Some(_), Some(uri)) => {
      guard post_logout_target_allowed(provider, client_id, Some(uri)) else {
        raise BadInput("post_logout_redirect_uri not registered")
      }
      Some(uri)
    }
    // Upstream ignores an unverified post_logout_redirect_uri when no
    // client was named or derived from id_token_hint.
    _ => None
  }
  let hint_sid = match hint {
    Some(payload) => id_token_string_claim(payload, "sid")
    None => None
  }
  let hint_subject = match hint {
    Some(payload) => id_token_string_claim(payload, "sub")
    None => None
  }
  let current = now()
  let expired : Array[String] = []
  for (key, pending) in logout_requests {
    if pending.expires <= current {
      expired.push(key)
    }
  }
  for key in expired {
    logout_requests.remove(key)
  }
  let xsrf = random_id()
  logout_requests[xsrf] = {
    sid: match session {
      Some(session) => Some(session.sid)
      None => None
    },
    hint_sid,
    hint_subject,
    client_id,
    state: params.get("state"),
    post_logout_redirect_uri: target,
    expires: now() + provider.ttl().interaction(),
  }
  let confirm_action = provider
    .path_for("end_session_confirm")
    .unwrap_or(routes.end_session() + "/confirm")
  match session {
    Some(_) =>
      send_html_page(conn, logout_confirm_page(confirm_action, xsrf, issuer))
    None =>
      send_html_page(
        conn,
        logout_autosubmit_page(confirm_action, xsrf),
        csp="default-src 'none'; script-src 'unsafe-inline'; form-action 'self'",
      )
  }
}

///|
async fn handle_login_branch(
  provider : @oidc.Provider,
  engine : @oidc.AuthorizationServer,
  accounts : @oidc.AccountStore,
  issuer : String,
  now : () -> Int64,
  state_path : String,
  dpop_replays : Map[String, Int64],
  dpop_nonce : @oidc.DpopNonce,
  logout_requests : Map[String, PendingLogout],
  session_cookie_name : String,
  resume_cookie_name : String,
  session_cookie_flags : String,
  session_cookie_expired : String,
  metadata : Json,
  jwks : Json,
  req : @http.RequestHeader,
  conn : @http.ServerConnection,
  path : StringView,
  origin_header : String,
  cors_headers : Map[@http.CaseInsensitiveString, String],
  cors_client_based : Bool,
  cors_profile : CorsProfile?,
  features : @oidc.Features,
  routes : @oidc.Routes,
  attestation : String?,
  attestation_pop : String?,
  dpop_proof : String?,
  signing_key : @rsa.PrivateKey,
) -> Unit {
  let _ = (
    provider, signing_key, engine, accounts, issuer, now, state_path, dpop_replays,
    dpop_nonce, logout_requests, session_cookie_name, resume_cookie_name, session_cookie_flags,
    session_cookie_expired, metadata, jwks, req, conn, path, origin_header, cors_headers,
    cors_client_based, cors_profile, features, routes, attestation, attestation_pop,
    dpop_proof,
  )
  let respond = async fn(
    c : @http.ServerConnection,
    code : Int32,
    body : Json,
  ) -> Unit {
    send_json_with_headers(c, code, body, cors_headers)
  }
  let _ = respond
  guard req.headers
    .get("Content-Type")
    .unwrap_or("")
    .has_prefix("application/x-www-form-urlencoded") else {
    raise BadInput("Expected form-encoded logout confirmation")
  }
  let fields = parse_form(read_body(conn))
  let xsrf = fields.get("xsrf").unwrap_or("")
  let pending = match logout_requests.get(xsrf) {
    Some(pending) if pending.expires > now() => pending
    _ => raise BadInput("could not find logout details")
  }
  logout_requests.remove(xsrf)
  if pending.sid is Some(sid) && engine.session(sid) is None {
    raise BadInput("could not find logout details")
  }
  let logout = logout_requested(fields)
  let mut clear_cookie : String? = None
  let mut refreshed_cookie : String? = None
  if logout {
    let session_ids : Array[String] = []
    match pending.sid {
      Some(sid) => session_ids.push(sid)
      None => ()
    }
    match pending.hint_sid {
      Some(sid) => if !session_ids.contains(sid) { session_ids.push(sid) }
      None => ()
    }
    if !session_ids.is_empty() {
      for session_id in session_ids {
        // Invalidate first: a slow RP must not keep the session alive.
        let subject = match engine.session(session_id) {
          Some(session) => Some(session.subject)
          None => None
        }
        match engine.close_session_adapter(session_id) {
          Ok(_) => ()
          Err(reason) => {
            send_json_with_headers(
              conn,
              500,
              { "error": "server_error", "error_description": reason },
              cors_headers,
            )
            return
          }
        }
        match subject {
          Some(subject) =>
            send_backchannel_logouts(provider, engine, session_id, subject)
          None => ()
        }
      }
      persist_state(engine, state_path)
    }
    clear_cookie = Some(session_cookie_expired)
  } else if pending.client_id is Some(client_id) {
    // Upstream revokes only this client's grant; the browser session
    // survives and the client's back channel is notified.
    let session_id = match pending.sid {
      Some(sid) => Some(sid)
      None => pending.hint_sid
    }
    let subject = match session_id {
      Some(sid) =>
        match engine.session(sid) {
          Some(session) => Some(session.subject)
          None => pending.hint_subject
        }
      None => pending.hint_subject
    }
    match subject {
      Some(subject) => {
        ignore(engine.revoke_client_grants(client_id, subject))
        match session_id {
          Some(sid) =>
            match engine.logout_session_client_adapter(sid, client_id) {
              Ok(Some(updated)) =>
                refreshed_cookie = Some(
                  session_cookie_name + "=" + updated.sid + session_cookie_flags,
                )
              Ok(None) => ()
              Err(reason) => {
                send_json_with_headers(
                  conn,
                  500,
                  { "error": "server_error", "error_description": reason },
                  cors_headers,
                )
                return
              }
            }
          None => ()
        }
        persist_state(engine, state_path)
      }
      None => ()
    }
    match (session_id, subject) {
      (Some(sid), Some(subject)) =>
        send_backchannel_logouts(
          provider,
          engine,
          sid,
          subject,
          only_client_id=Some(client_id),
        )
      _ => ()
    }
  }
  metrics.record("end_session.success")
  let success_path = provider
    .path_for("end_session_success")
    .unwrap_or(routes.end_session() + "/success")
  let location = logout_completion_location(
    success_path,
    pending.post_logout_redirect_uri,
    pending.state,
    pending.client_id,
    logout,
  )
  let headers : Map[@http.CaseInsensitiveString, String] = {
    "Location": location,
    "Cache-Control": "no-store",
    "Connection": "close",
    "Referrer-Policy": "no-referrer",
  }
  match clear_cookie {
    Some(value) => headers["Set-Cookie"] = value
    None => ()
  }
  match refreshed_cookie {
    Some(value) => headers["Set-Cookie"] = value
    None => ()
  }
  provider.emit(
    "end_session.success",
    Json::object({
      "event": Json::string("end_session.success"),
      "client_id": match pending.client_id {
        Some(client_id) => Json::string(client_id)
        None => Json::null()
      },
    }),
  )
  send_host_response(conn, 303, "See Other", extra_headers=headers)
  conn.end_response()
}

///|
async fn handle_token_branch(
  provider : @oidc.Provider,
  engine : @oidc.AuthorizationServer,
  accounts : @oidc.AccountStore,
  issuer : String,
  now : () -> Int64,
  state_path : String,
  dpop_replays : Map[String, Int64],
  dpop_nonce : @oidc.DpopNonce,
  logout_requests : Map[String, PendingLogout],
  session_cookie_name : String,
  resume_cookie_name : String,
  session_cookie_flags : String,
  session_cookie_expired : String,
  metadata : Json,
  jwks : Json,
  req : @http.RequestHeader,
  conn : @http.ServerConnection,
  path : StringView,
  origin_header : String,
  cors_headers : Map[@http.CaseInsensitiveString, String],
  cors_client_based : Bool,
  cors_profile : CorsProfile?,
  features : @oidc.Features,
  routes : @oidc.Routes,
  attestation : String?,
  attestation_pop : String?,
  dpop_proof : String?,
  signing_key : @rsa.PrivateKey,
) -> Unit {
  let _ = (
    provider, signing_key, engine, accounts, issuer, now, state_path, dpop_replays,
    dpop_nonce, logout_requests, session_cookie_name, resume_cookie_name, session_cookie_flags,
    session_cookie_expired, metadata, jwks, req, conn, path, origin_header, cors_headers,
    cors_client_based, cors_profile, features, routes, attestation, attestation_pop,
    dpop_proof,
  )
  let respond = async fn(
    c : @http.ServerConnection,
    code : Int32,
    body : Json,
  ) -> Unit {
    send_json_with_headers(c, code, body, cors_headers)
  }
  let _ = respond
  guard req.headers
    .get("Content-Type")
    .unwrap_or("")
    .has_prefix("application/x-www-form-urlencoded") else {
    raise BadInput("Expected form-encoded token request")
  }
  let fields = parse_form(read_body(conn))
  // Upstream checks clientBasedCORS as soon as the client is assigned,
  // before any grant runs: an Origin outside the client's redirect origins
  // fails the request without consuming its code or refresh token.
  match
    token_cors_denied_client(
      provider,
      req.headers,
      fields,
      cors_client_based,
      origin_header,
      now(),
    ) {
    Some(client_id) => {
      cors_headers.remove("Access-Control-Allow-Origin")
      respond(conn, 400, origin_not_allowed_error(origin_header, client_id))
      return
    }
    None => ()
  }
  let grant_type = fields.get("grant_type").unwrap_or("")
  let mtls_cert = client_cert_thumbprint(
    provider.cert_bound_tokens(),
    req.headers.get("X-Client-Cert"),
  )
  let dpop_nonce_value = match
    (req.headers.get("DPoP"), provider.require_dpop_nonce()) {
    (Some(_), true) => Some(@oidc.dpop_nonce_for(dpop_nonce, random_id, now()))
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
          allowed_algs=provider.enabled_jwa().dpop_signing_alg_values(),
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
          on_expire=Some(_ => metrics.record("replay_detection.destroyed")),
        ) catch {
          @oidc.DpopNonceMissing(message) => {
            respond_dpop_nonce(
              conn,
              400,
              dpop_nonce_value.unwrap_or(""),
              message,
              extra_headers=Some(cors_headers),
            )
            return
          }
          // RFC 9449 §7.1 / upstream errors.js#InvalidDpopProof: a proof that cannot
          // be accepted is a client error, never a server fault.
          @oidc.DpopInvalid(message) => {
            send_json_with_headers(
              conn,
              400,
              { "error": "invalid_dpop_proof", "error_description": message },
              cors_headers,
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
      attestation~,
    )
    let ticket = match engine.consume_code_adapter(required(fields, "code")) {
      Ok(ticket) => ticket
      Err(reason) => {
        send_json_with_headers(
          conn,
          500,
          { "error": "server_error", "error_description": reason },
          cors_headers,
        )
        return
      }
    }
    // The code must be durably gone before any token is issued, so a
    // crash between the two phases loses the code instead of
    // resurrecting it. A failed persist aborts with a 500 and issues
    // nothing.
    persist_state(engine, state_path)
    let redirect_uri = fields.get("redirect_uri").unwrap_or("")
    // PKCE is policy-driven: a code issued without a challenge has no verifier.
    let verifier = fields.get("code_verifier").unwrap_or("")
    match ticket {
      None =>
        respond(conn, 400, {
          "error": "invalid_grant",
          "error_description": "Invalid, expired or already used authorization code",
        })
      Some(ticket) => {
        match engine.prefetch_code_claims_async(ticket) {
          Ok(_) => ()
          Err(reason) => {
            send_json_with_headers(
              conn,
              500,
              { "error": "server_error", "error_description": reason },
              cors_headers,
            )
            return
          }
        }
        let redeem_result = engine.redeem(
          ticket,
          client_id,
          redirect_uri,
          verifier,
          client_secret~,
          client_assertion~,
          client_assertion_type~,
          tls_client_subject~,
          tls_context=mtls_request_context(provider, req.headers),
          attestation~,
          attestation_pop~,
          dpop_proof~,
          dpop_jkt~,
          mtls_cert~,
          resources=fields.resources,
        )
        engine.clear_account_claims_cache()
        match redeem_result {
          Ok(tokens) => {
            persist_state(engine, state_path)
            match engine.mirror_tokens_adapter(tokens) {
              Ok(_) => respond(conn, 200, tokens)
              Err(reason) =>
                send_json_with_headers(
                  conn,
                  500,
                  { "error": "server_error", "error_description": reason },
                  cors_headers,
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
      attestation~,
    )
    let refresh_token = required(fields, "refresh_token")
    match engine.check_refresh_adapter(refresh_token) {
      Ok(true) => ()
      Ok(false) => {
        respond(conn, 400, {
          "error": "invalid_grant",
          "error_description": "Invalid, expired or already consumed refresh token",
        })
        return
      }
      Err(reason) => {
        send_json_with_headers(
          conn,
          500,
          { "error": "server_error", "error_description": reason },
          cors_headers,
        )
        return
      }
    }
    match engine.prefetch_refresh_claims_async(refresh_token) {
      Ok(_) => ()
      Err(reason) => {
        send_json_with_headers(
          conn,
          500,
          { "error": "server_error", "error_description": reason },
          cors_headers,
        )
        return
      }
    }
    let result = engine.refresh(
      refresh_token,
      client_id,
      client_secret~,
      client_assertion~,
      client_assertion_type~,
      tls_client_subject=tls_subject,
      tls_context=mtls_request_context(provider, req.headers),
      attestation~,
      attestation_pop~,
      dpop_proof~,
      dpop_jkt~,
      mtls_cert~,
      resources=fields.resources,
      scope=fields.get("scope"),
    )
    // Rotation changed durable state whether or not it succeeded (a
    // replay revokes the family), so persist either way.
    engine.clear_account_claims_cache()
    persist_state(engine, state_path)
    match result {
      Ok(tokens) =>
        match engine.mirror_tokens_adapter(tokens) {
          Ok(_) => respond(conn, 200, tokens)
          Err(reason) =>
            send_json_with_headers(
              conn,
              500,
              { "error": "server_error", "error_description": reason },
              cors_headers,
            )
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
      attestation~,
    )
    let device_code = required(fields, "device_code")
    match engine.prefetch_device_claims_async(device_code) {
      Ok(_) => ()
      Err(reason) => {
        send_json_with_headers(
          conn,
          500,
          { "error": "server_error", "error_description": reason },
          cors_headers,
        )
        return
      }
    }
    let result = engine.device_token(
      device_code,
      client_id,
      client_secret~,
      client_assertion~,
      client_assertion_type~,
      tls_client_subject=tls_subject,
      tls_context=mtls_request_context(provider, req.headers),
      attestation~,
      attestation_pop~,
      dpop_proof~,
      dpop_jkt~,
      mtls_cert~,
      resources=fields.resources,
    )
    // Approval consumes the device grant and may issue durable tokens.
    engine.clear_account_claims_cache()
    persist_state(engine, state_path)
    match result {
      Ok(tokens) =>
        match engine.finish_device_token_adapter(device_code, tokens) {
          Ok(_) => respond(conn, 200, tokens)
          Err(reason) =>
            send_json_with_headers(
              conn,
              500,
              { "error": "server_error", "error_description": reason },
              cors_headers,
            )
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
  } else if grant_type == @oidc.grant_type_pre_authorized_code &&
    features.openid4vci() {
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
    let result = engine.pre_authorized_code_token(
      required(fields, "pre-authorized_code"),
      client_id,
      client_secret~,
      client_assertion~,
      client_assertion_type~,
      tls_client_subject=tls_subject,
      tls_context=mtls_request_context(provider, req.headers),
      attestation~,
      attestation_pop~,
      dpop_proof~,
      dpop_jkt~,
      mtls_cert~,
    )
    persist_state(engine, state_path)
    match result {
      Ok(tokens) =>
        match engine.mirror_tokens_adapter(tokens) {
          Ok(_) => respond(conn, 200, tokens)
          Err(reason) =>
            send_json_with_headers(
              conn,
              500,
              { "error": "server_error", "error_description": reason },
              cors_headers,
            )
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
      attestation~,
    )
    // Upstream `presence` rejects only an *absent* auth_req_id; an empty one
    // reaches findGrantSource and answers invalid_grant. Keep that split so the
    // poll for a request that was never created matches upstream. (D-047)
    let auth_req_id = match fields.get("auth_req_id") {
      Some(value) => value
      None => raise BadInput("Missing auth_req_id")
    }
    match engine.prefetch_ciba_claims_async(auth_req_id) {
      Ok(_) => ()
      Err(reason) => {
        send_json_with_headers(
          conn,
          500,
          { "error": "server_error", "error_description": reason },
          cors_headers,
        )
        return
      }
    }
    let result = engine.ciba_token(
      auth_req_id,
      client_id,
      client_secret~,
      client_assertion~,
      client_assertion_type~,
      tls_client_subject=tls_subject,
      tls_context=mtls_request_context(provider, req.headers),
      attestation~,
      attestation_pop~,
      dpop_proof~,
      dpop_jkt~,
      mtls_cert~,
      resources=fields.resources,
    )
    // Approval consumes the backchannel request and may issue durable tokens.
    engine.clear_account_claims_cache()
    persist_state(engine, state_path)
    match result {
      Ok(tokens) =>
        match engine.finish_ciba_token_adapter(auth_req_id, tokens) {
          Ok(_) => respond(conn, 200, tokens)
          Err(reason) =>
            send_json_with_headers(
              conn,
              500,
              { "error": "server_error", "error_description": reason },
              cors_headers,
            )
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
      attestation~,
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
      tls_context=mtls_request_context(provider, req.headers),
      attestation~,
      attestation_pop~,
      dpop_proof~,
      dpop_jkt~,
      mtls_cert~,
    )
    persist_state(engine, state_path)
    match result {
      Ok(tokens) =>
        match engine.mirror_tokens_adapter(tokens) {
          Ok(_) => respond(conn, 200, tokens)
          Err(reason) =>
            send_json_with_headers(
              conn,
              500,
              { "error": "server_error", "error_description": reason },
              cors_headers,
            )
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
      attestation~,
    )
    let result = engine.client_credentials(
      client_id,
      fields.get("scope"),
      client_secret~,
      client_assertion~,
      client_assertion_type~,
      tls_client_subject=tls_subject,
      tls_context=mtls_request_context(provider, req.headers),
      attestation~,
      attestation_pop~,
      dpop_proof~,
      dpop_jkt~,
      mtls_cert~,
      resources=fields.resources,
    )
    persist_state(engine, state_path)
    match result {
      Ok(tokens) =>
        match engine.mirror_tokens_adapter(tokens) {
          Ok(_) => respond(conn, 200, tokens)
          Err(reason) =>
            send_json_with_headers(
              conn,
              500,
              { "error": "server_error", "error_description": reason },
              cors_headers,
            )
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
    match provider.custom_grant(grant_type) {
      None => respond(conn, 400, { "error": "unsupported_grant_type" })
      Some(registration) => {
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
            dpop_jkt~,
            dpop_proof~,
            audience=provider.issuer() + routes.token(),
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
            for required in registration.parameters {
              guard fields.get(required) is Some(_) else {
                respond(conn, 400, {
                  "error": "invalid_request",
                  "error_description": "Missing parameter: " + required,
                })
                return
              }
            }
            let handler_fields : Map[String, String] = Map([])
            for name, value in fields.values {
              handler_fields[name] = value
            }
            match (registration.handler)(engine, client, handler_fields) {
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
      }
    }
  }
}

///|
async fn handle_registration_branch(
  provider : @oidc.Provider,
  engine : @oidc.AuthorizationServer,
  accounts : @oidc.AccountStore,
  issuer : String,
  now : () -> Int64,
  state_path : String,
  dpop_replays : Map[String, Int64],
  dpop_nonce : @oidc.DpopNonce,
  logout_requests : Map[String, PendingLogout],
  session_cookie_name : String,
  resume_cookie_name : String,
  session_cookie_flags : String,
  session_cookie_expired : String,
  metadata : Json,
  jwks : Json,
  req : @http.RequestHeader,
  conn : @http.ServerConnection,
  path : StringView,
  origin_header : String,
  cors_headers : Map[@http.CaseInsensitiveString, String],
  cors_client_based : Bool,
  cors_profile : CorsProfile?,
  features : @oidc.Features,
  routes : @oidc.Routes,
  attestation : String?,
  attestation_pop : String?,
  dpop_proof : String?,
  signing_key : @rsa.PrivateKey,
) -> Unit {
  let _ = (
    provider, signing_key, engine, accounts, issuer, now, state_path, dpop_replays,
    dpop_nonce, logout_requests, session_cookie_name, resume_cookie_name, session_cookie_flags,
    session_cookie_expired, metadata, jwks, req, conn, path, origin_header, cors_headers,
    cors_client_based, cors_profile, features, routes, attestation, attestation_pop,
    dpop_proof,
  )
  let respond = async fn(
    c : @http.ServerConnection,
    code : Int32,
    body : Json,
  ) -> Unit {
    send_json_with_headers(c, code, body, cors_headers)
  }
  let _ = respond
  let origin = req.headers.get("Origin").unwrap_or("")
  if req.meth == Options {
    // Upstream mounts GET, POST and an OPTIONS CORS preflight on the userinfo
    // route; a preflight needs no token and is always allowed.
    let headers = userinfo_preflight_headers(
      origin,
      req.headers.get("Access-Control-Request-Method"),
      req.headers.get("Access-Control-Request-Headers"),
    )
    if req.headers.get("Access-Control-Request-Method") is Some(_) {
      send_host_response(conn, 204, "No Content", extra_headers=headers)
    } else {
      send_host_response(conn, 404, "Not Found", extra_headers=headers)
    }
    conn.end_response()
  } else {
    let cors = userinfo_cors_headers(provider, origin)
    // OIDC Core 5.3.1: GET carries parameters in the query string and POST in
    // an application/x-www-form-urlencoded body. A query-string access_token
    // is ignored by default, as upstream does.
    let params = if req.meth == Post {
      match req.headers.get("Content-Type") {
        Some(content_type) =>
          if !content_type
            .to_lower()
            .has_prefix("application/x-www-form-urlencoded") {
            respond_userinfo_json_error(
              conn,
              400,
              "Bad Request",
              "Bearer error=\"invalid_request\"",
              "invalid_request",
              "only application/x-www-form-urlencoded content-type bodies are supported on POST " +
              routes.userinfo(),
              cors,
            )
            return
          } else {
            let raw = read_body(conn) catch {
              BadInput(message) => {
                respond_userinfo_json_error(
                  conn, 400, "Bad Request", "Bearer error=\"invalid_request\"", "invalid_request",
                  message, cors,
                )
                return
              }
              error => raise error
            }
            parse_userinfo_parameters(raw, allow_access_token=true) catch {
              BadInput(message) => {
                respond_userinfo_json_error(
                  conn, 400, "Bad Request", "Bearer error=\"invalid_request\"", "invalid_request",
                  message, cors,
                )
                return
              }
              // UserInfo parsing never carries a deliverable authorization response.
              Deliver(_response) => raise BadInput("Malformed userinfo request")
            }
          }
        None => { scope: None, claims: None, access_token: None, }
      }
    } else {
      let query = req.path.split("?").collect()
      let raw = if query.length() == 2 { query[1].to_owned() } else { "" }
      parse_userinfo_parameters(
        raw,
        allow_access_token=provider.accept_query_param_access_tokens(),
      ) catch {
        BadInput(message) => {
          respond_userinfo_json_error(
            conn, 400, "Bad Request", "Bearer error=\"invalid_request\"", "invalid_request",
            message, cors,
          )
          return
        }
        Deliver(_response) => raise BadInput("Malformed userinfo request")
      }
    }
    let header_token = match
      userinfo_header_token(
        req.headers.get("Authorization"),
        req.headers.get("DPoP") is Some(_),
      ) {
      Ok(value) => value
      Err(message) => {
        respond_userinfo_json_error(
          conn, 400, "Bad Request", "Bearer error=\"invalid_request\"", "invalid_request",
          message, cors,
        )
        return
      }
    }
    let header_token = match header_token {
      Some(value) if !value.is_empty() => Some(value)
      _ => None
    }
    let body_token = if req.meth == Post { params.access_token } else { None }
    let body_token = match body_token {
      Some(value) if !value.is_empty() => Some(value)
      _ => None
    }
    let token = match (header_token, body_token) {
      (Some(_), Some(_)) => {
        respond_userinfo_json_error(
          conn, 400, "Bad Request", "Bearer error=\"invalid_request\"", "invalid_request",
          "access token must only be provided using one mechanism", cors,
        )
        return
      }
      (Some(value), None) => value
      (None, Some(value)) => value
      (None, None) => {
        respond_userinfo_json_error(
          conn, 401, "Unauthorized", "Bearer error=\"invalid_token\"", "invalid_token",
          "no access token provided", cors,
        )
        return
      }
    }
    let method_name = if req.meth == Post { "POST" } else { "GET" }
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
            method_name,
            issuer + routes.userinfo(),
            Some(@oidc.dpop_ath(token)),
            dpop_replays,
            now(),
            nonce=dpop_nonce_value,
            allowed_algs=provider.enabled_jwa().dpop_signing_alg_values(),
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
            on_expire=Some(_ => metrics.record("replay_detection.destroyed")),
          ) catch {
            @oidc.DpopNonceMissing(message) => {
              respond_dpop_nonce(
                conn,
                401,
                dpop_nonce_value.unwrap_or(""),
                message,
                extra_headers=Some(cors),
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
      engine.userinfo_response_async(
        token,
        dpop_jkt~,
        mtls_cert~,
        scope=params.scope,
        claims=params.claims,
      ) {
      Ok(info) => {
        // Upstream's default clientBasedCORS on the userinfo route: once the
        // token names a client, a browser Origin must be one of that client's
        // redirect origins; the opaque `null` origin is never allowed.
        let client_id = engine.access_token_client_id(token)
        let allowed = if origin.is_empty() {
          true
        } else {
          match client_id {
            Some(client_id) =>
              match provider.client(client_id) {
                Some(client) => provider.allows_cors_origin(origin, client)
                None => false
              }
            None => false
          }
        }
        if allowed {
          match info {
            @oidc.Plain(data) => send_json_with_headers(conn, 200, data, cors)
            @oidc.Jwt(jwt) => send_jwt_with_headers(conn, 200, jwt, cors)
          }
        } else {
          cors.remove("Access-Control-Allow-Origin")
          respond_userinfo_json_error(
            conn,
            400,
            "Bad Request",
            "Bearer error=\"invalid_request\"",
            "invalid_request",
            "origin " +
            origin +
            " not allowed for client: " +
            client_id.unwrap_or(""),
            cors,
          )
        }
      }
      Err(e) => {
        let (status, status_text, challenge) = userinfo_error_response(e.error)
        respond_userinfo_json_error(
          conn,
          status,
          status_text,
          challenge,
          e.error,
          e.error_description,
          cors,
        )
      }
    }
  }
}

///|
/// Render the upstream `renderError` page for an authorization request that has
/// no trusted redirect recipient (unregistered client or redirect_uri, or a
/// missing client_id/redirect_uri). D-041.
fn authorization_error_page(
  error : @oidc.OAuthError,
  issuer : String,
) -> String {
  let entry = fn(key : String, value : String) -> String {
    "<pre><strong>" +
    html_escape(key) +
    "</strong>: " +
    html_escape(value) +
    "</pre>"
  }
  let style = "@import url(https://fonts.googleapis.com/css?family=Roboto:400,100);h1{font-weight:100;text-align:center;font-size:2.3em}body{font-family:Roboto,sans-serif;margin-top:25px;margin-bottom:25px}.container{padding:0 40px 10px;width:274px;background-color:#F7F7F7;margin:0 auto 10px;border-radius:2px;box-shadow:0 2px 2px rgba(0,0,0,.3);overflow:hidden}pre{white-space:pre-wrap;white-space:-moz-pre-wrap;white-space:-pre-wrap;white-space:-o-pre-wrap;word-wrap:break-word;margin:0 0 0 1em;text-indent:-1em}"
  "<!DOCTYPE html>\n<html>\n<head>\n" +
  "  <meta http-equiv=\"X-UA-Compatible\" content=\"IE=edge\">\n" +
  "  <meta charset=\"utf-8\">\n" +
  "  <title>oops! something went wrong</title>\n" +
  "  <meta name=\"viewport\" content=\"width=device-width, initial-scale=1, shrink-to-fit=no\">\n" +
  "  <style>\n    " +
  style +
  "\n  </style>\n" +
  "</head>\n<body>\n  <div class=\"container\">\n" +
  "    <h1>oops! something went wrong</h1>\n" +
  entry("error", error.error) +
  "\n" +
  entry("error_description", error.error_description) +
  "\n" +
  entry("iss", issuer) +
  "\n" +
  "  </div>\n</body>\n</html>"
}

///|
/// Answer an authorization request that has no trusted redirect recipient with
/// the upstream HTML error page instead of a JSON error. D-041.
async fn send_authorization_error_page(
  conn : @http.ServerConnection,
  error : @oidc.OAuthError,
  issuer : String,
) -> Unit {
  let headers : Map[@http.CaseInsensitiveString, String] = {
    "Content-Type": "text/html; charset=utf-8",
    "Cache-Control": "no-store",
    "Connection": "close",
  }
  send_host_response(conn, 400, "Bad Request", extra_headers=headers)
  conn.write(@utf8.encode(authorization_error_page(error, issuer)))
  conn.end_response()
}
