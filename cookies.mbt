///|
/// Cookie options shared by the long (session) and short (interaction) cookies
/// (upstream `configuration.cookies.long` / `.short`).
pub struct CookieOptions {
  priv http_only : Bool
  priv same_site : String
  priv domain : String?
  priv path : String?
  priv secure : Bool?
  priv signed : Bool
  priv max_age_ms : Int64?
}

///|
pub fn CookieOptions::http_only(self : CookieOptions) -> Bool {
  self.http_only
}

///|
pub fn CookieOptions::same_site(self : CookieOptions) -> String {
  self.same_site
}

///|
/// Cookie names and attributes a deployment uses (upstream
/// `configuration.cookies`). The defaults are the upstream names `_session`,
/// `_interaction` and `_interaction_resume`, HttpOnly cookies with
/// `SameSite=Lax`. Signing keys use the upstream Keygrip HMAC-SHA1 profile;
/// the host issues/rotates the companion .sig cookie.
pub struct Cookies {
  priv session : String
  priv interaction : String
  priv resume_name : String
  priv long : CookieOptions
  priv short : CookieOptions
  priv keys : Array[String]
  priv keygrip : CookieKeygrip?
}

///|
pub fn Cookies::default() -> Cookies {
  {
    session: "_session",
    interaction: "_interaction",
    resume_name: "_interaction_resume",
    long: CookieOptions::default(),
    short: CookieOptions::default(),
    keys: [],
    keygrip: None,
  }
}

///|
/// The configured name for one cookie kind (`session`, `interaction` or
/// `resume`), or None for an unknown kind.
pub fn Cookies::name(self : Cookies, kind : String) -> String? {
  match kind {
    "session" => Some(self.session)
    "interaction" => Some(self.interaction)
    "resume" => Some(self.resume_name)
    _ => None
  }
}

///|
pub fn Cookies::long(self : Cookies) -> CookieOptions {
  self.long
}

///|
pub fn Cookies::short(self : Cookies) -> CookieOptions {
  self.short
}

///|
fn valid_cookie_name(name : String) -> Bool {
  if name.length() == 0 {
    return false
  }
  for i in 0..<name.length() {
    let c = name[i]
    let ok = (c >= 'A' && c <= 'Z') ||
      (c >= 'a' && c <= 'z') ||
      (c >= '0' && c <= '9') ||
      c == '_' ||
      c == '.' ||
      c == '-'
    if !ok {
      return false
    }
  }
  true
}

///|
fn valid_same_site(value : String) -> Bool {
  value == "lax" || value == "strict" || value == "none" || value == ""
}

///|
/// Whether the configuration names usable cookie names and SameSite values.
pub fn Cookies::is_valid(self : Cookies) -> Bool {
  valid_cookie_name(self.session) &&
  valid_cookie_name(self.interaction) &&
  valid_cookie_name(self.resume_name) &&
  valid_same_site(self.long.same_site) &&
  valid_same_site(self.short.same_site) &&
  valid_cookie_attribute(self.long.domain) &&
  valid_cookie_attribute(self.long.path) &&
  valid_cookie_attribute(self.short.domain) &&
  valid_cookie_attribute(self.short.path)
}

///|
pub fn CookieOptions::default() -> CookieOptions {
  {
    http_only: true,
    same_site: "lax",
    domain: None,
    path: None,
    secure: None,
    signed: true,
    max_age_ms: None,
  }
}

///|
fn valid_cookie_attribute(value : String?) -> Bool {
  match value {
    None => true
    Some(value) => !value.iter().any(c => c < ' ' || c == ';' || c == '\u{7f}')
  }
}

///|
pub fn CookieOptions::new(
  http_only~ : Bool = true,
  same_site~ : String = "lax",
  domain~ : String? = None,
  path~ : String? = None,
  secure~ : Bool? = None,
  signed~ : Bool = true,
  max_age_ms~ : Int64? = None,
) -> Result[CookieOptions, String] {
  let same_site = same_site.to_lower()
  guard valid_same_site(same_site) &&
    valid_cookie_attribute(domain) &&
    valid_cookie_attribute(path) else {
    return Err("Invalid cookie attributes")
  }
  Ok({ http_only, same_site, domain, path, secure, signed, max_age_ms, })
}

///|
pub fn CookieOptions::max_age_ms(self : CookieOptions) -> Int64? {
  self.max_age_ms
}

///|
/// Injectable Keygrip equivalent. `index` returns the matching key position;
/// an index above zero asks the HTTP host to re-sign with the current key.
pub struct CookieKeygrip {
  sign : (String) -> String
  index : (String, String) -> Int32?
}

///|
pub fn CookieKeygrip::new(
  sign~ : (String) -> String,
  index~ : (String, String) -> Int32?,
) -> CookieKeygrip {
  { sign, index, }
}

///|
pub fn Cookies::with_keygrip(
  self : Cookies,
  keygrip : CookieKeygrip,
) -> Cookies {
  { ..self, keygrip: Some(keygrip), }
}

///|
pub fn CookieOptions::domain(self : CookieOptions) -> String? {
  self.domain
}

///|
pub fn CookieOptions::path(self : CookieOptions) -> String? {
  self.path
}

///|
pub fn CookieOptions::secure(self : CookieOptions) -> Bool? {
  self.secure
}

///|
pub fn CookieOptions::signed(self : CookieOptions) -> Bool {
  self.signed
}

///|
pub fn Cookies::with_keys(self : Cookies, keys : Array[String]) -> Cookies {
  { ..self, keys: keys.copy(), }
}

///|
pub fn Cookies::options(self : Cookies, name : String) -> CookieOptions? {
  if name == self.session {
    Some(self.long)
  } else if name == self.interaction || name == self.resume_name {
    Some(self.short)
  } else {
    None
  }
}

///|
pub fn Cookies::signs(self : Cookies, name : String) -> Bool {
  (!self.keys.is_empty() || self.keygrip is Some(_)) &&
  (match self.options(name) {
    Some(o) => o.signed
    None => false
  })
}

///|
/// Keygrip default signing profile: HMAC-SHA1 over name=value, base64url without
/// padding. Rotation prepends a key; verification reports the matching index.
pub fn Cookies::signature(
  self : Cookies,
  name : String,
  value : String,
) -> String? {
  if !self.signs(name) {
    return None
  }
  Some(
    match self.keygrip {
      Some(keygrip) => (keygrip.sign)(name + "=" + value)
      None => cookie_signature(self.keys[0], name, value)
    },
  )
}

///|
fn cookie_signature(key : String, name : String, value : String) -> String {
  let mac = @hmac.mac(@utf8.encode(key), @utf8.encode(name + "=" + value), () => {
    @sha1.Hasher::new()
  })
  @base64.encode(mac, padding=false, url_safe=true)
}

///|
pub fn Cookies::verify(
  self : Cookies,
  name : String,
  value : String,
  signature : String,
) -> Int32? {
  if !self.signs(name) {
    return None
  }
  if self.keygrip is Some(keygrip) {
    return match (keygrip.index)(name + "=" + value, signature) {
      Some(index) if index >= 0 => Some(index)
      _ => None
    }
  }
  for i in 0..<self.keys.length() {
    if constant_time_equal(
        @utf8.encode(cookie_signature(self.keys[i], name, value)),
        @utf8.encode(signature),
      ) {
      return Some(i)
    }
  }
  None
}
