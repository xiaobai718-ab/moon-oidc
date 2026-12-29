///|
/// The executable has one provider. Request renewal state is keyed by the TCP
/// peer, never shared between concurrent browser requests, and cleared on exit.
let host_cookie_config : Ref[@oidc.Cookies] = Ref(@oidc.Cookies::default())

///|
let host_cookie_secure : Ref[Bool] = Ref(false)

///|
let host_session_lookup : Ref[(String) -> @oidc.Session?] = Ref(_ => None)

///|
let cookie_renewals : Map[String, Array[@http.Cookie]] = Map([])

///|
fn interaction_cookie_headers(
  provider : @oidc.Provider,
  uid : String,
  browser : String,
  clear~ : Bool = false,
) -> Array[String] {
  let value = if clear { "" } else { uid + ":" + browser }
  let age = if clear {
    0L
  } else {
    provider.ttl_for("Interaction").interaction()
  }
  [
    provider.cookie_name("interaction").unwrap() +
    "=" +
    value +
    "; Path=/interaction/" +
    uid +
    "; Max-Age=" +
    age.to_string(),
    provider.cookie_name("resume").unwrap() +
    "=" +
    value +
    "; Path=" +
    provider.routes().authorization() +
    "/" +
    uid +
    "; Max-Age=" +
    age.to_string(),
  ]
}

///|
fn interaction_browser(
  cookies : Map[String, String],
  name : String,
  uid : String,
) -> String raise BadInput {
  match cookies.get(name) {
    Some(value) =>
      match value.split(":").collect() {
        [stored_uid, browser] if stored_uid == uid && !browser.is_empty() =>
          browser.to_owned()
        _ => raise BadInput("Interaction cookie does not match this request")
      }
    None => raise BadInput("Missing interaction cookie")
  }
}

///|
fn verified_cookies(
  raw : String,
  config : @oidc.Cookies,
) -> Map[String, String] raise BadInput {
  let values = parse_cookies_raw(raw)
  for kind in ["session", "interaction", "resume"] {
    let name = config.name(kind).unwrap()
    if config.signs(name) {
      match (values.get(name), values.get(name + ".sig")) {
        (Some(value), Some(signature)) if config.verify(name, value, signature)
          is Some(_) => ()
        _ => values.remove(name)
      }
    }
  }
  values
}

///|
fn parse_cookies(raw : String) -> Map[String, String] raise BadInput {
  verified_cookies(raw, host_cookie_config.val)
}

///|
fn option_cookie(
  config : @oidc.Cookies,
  name : String,
  value : String,
  max_age~ : Int64? = None,
  path~ : String? = None,
) -> @http.Cookie {
  let base_name = if name.has_suffix(".sig") {
    name[:name.length() - 4].to_owned()
  } else {
    name
  }
  let opts = config.options(base_name).unwrap()
  let is_resume_cookie = config.name("resume") == Some(base_name)
  let domain = if is_resume_cookie { None } else { opts.domain() }
  let path = if is_resume_cookie {
    path.unwrap_or("/")
  } else {
    opts.path().unwrap_or(path.unwrap_or("/"))
  }
  @http.Cookie::Cookie(
    name,
    value,
    path~,
    domain?,
    max_age?,
    secure=opts.secure().unwrap_or(host_cookie_secure.val),
    http_only=is_resume_cookie || opts.http_only(),
    extensions=if opts.same_site().is_empty() {
      []
    } else {
      ["SameSite=" + same_site_label(opts.same_site())]
    },
  )
}

///|
fn prepare_cookie_context(
  conn : @http.ServerConnection,
  raw : String,
  request_path~ : String = "/",
) -> Unit {
  let config = host_cookie_config.val
  let values = parse_cookies_raw(raw) catch { _ => return }
  let pending : Array[@http.Cookie] = []
  for kind in ["session", "interaction", "resume"] {
    let name = config.name(kind).unwrap()
    if config.signs(name) {
      match (values.get(name), values.get(name + ".sig")) {
        (Some(value), Some(signature)) =>
          match config.verify(name, value, signature) {
            Some(index) if index > 0 =>
              pending.push(
                option_cookie(
                  config,
                  name + ".sig",
                  config.signature(name, value).unwrap(),
                  path=Some(if kind == "session" { "/" } else { request_path }),
                ),
              )
            None =>
              pending.push(
                option_cookie(
                  config,
                  name + ".sig",
                  "",
                  max_age=Some(0L),
                  path=Some(if kind == "session" { "/" } else { request_path }),
                ),
              )
            _ => ()
          }
        _ => ()
      }
    }
  }
  cookie_renewals[conn.remote_addr().to_string()] = pending
}

///|
fn signed_response_cookies(
  config : @oidc.Cookies,
  raw : String,
) -> Array[@http.Cookie] {
  let parts = raw.split(";").collect()
  let pair = parts[0].split("=").collect()
  if pair.length() < 2 {
    return []
  }
  let name = pair[0].trim().to_owned()
  if config.options(name) is None {
    return []
  }
  let value = pair[1:].join("=")
  let mut max_age : Int64? = None
  let mut path : String? = None
  for part in parts[1:] {
    let attr = part.trim().split("=").collect()
    if attr.length() == 2 {
      if attr[0].to_lower() == "path" {
        path = Some(attr[1].to_owned())
      }
      if attr[0].to_lower() == "max-age" {
        match (@json.parse(attr[1].to_owned()) catch { _ => Json::null() }) {
          Number(n, ..) if n == n.round() => max_age = Some(n.to_int64())
          _ => ()
        }
      }
    }
  }
  if config.name("session") == Some(name) {
    if max_age != Some(0L) && config.long().max_age_ms() is Some(ms) {
      max_age = Some(ms / 1000L)
    }
    let parts = value.split(":").collect()
    if parts.length() >= 2 &&
      (host_session_lookup.val)(parts[1].to_owned()) is Some(session) &&
      session.transient &&
      max_age != Some(0L) {
      max_age = None
    }
  }
  let result = [option_cookie(config, name, value, max_age~, path~)]
  if config.signs(name) {
    let signature = if max_age == Some(0L) || value.is_empty() {
      ""
    } else {
      config.signature(name, value).unwrap()
    }
    result.push(
      option_cookie(config, name + ".sig", signature, max_age~, path~),
    )
  }
  result
}

///|
async fn send_host_response(
  conn : @http.ServerConnection,
  status : Int32,
  reason : String,
  extra_headers~ : Map[@http.CaseInsensitiveString, String] = Map([]),
  cookie_headers~ : Array[String] = [],
) -> Unit {
  let pending = cookie_renewals
    .get(conn.remote_addr().to_string())
    .unwrap_or([])
  cookie_renewals.remove(conn.remote_addr().to_string())
  let cookies = match extra_headers.get("Set-Cookie") {
    Some(raw) => signed_response_cookies(host_cookie_config.val, raw)
    None => []
  }
  for raw in cookie_headers {
    for cookie in signed_response_cookies(host_cookie_config.val, raw) {
      cookies.push(cookie)
    }
  }
  if !cookies.is_empty() {
    extra_headers.remove("Set-Cookie")
  }
  let names = cookies.map(c => c.name)
  let all = pending.filter(c => !names.contains(c.name))
  for cookie in cookies {
    all.push(cookie)
  }
  conn.send_response(status, reason, extra_headers~, cookies=all)
}
