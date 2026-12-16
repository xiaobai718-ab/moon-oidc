///|
/// Cookie options shared by the long (session) and short (interaction) cookies
/// (upstream `configuration.cookies.long` / `.short`).
pub struct CookieOptions {
  priv http_only : Bool
  priv same_site : String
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
/// `SameSite=Lax`. `cookies.keys` (signed cookies) is not modelled: the host
/// keeps session state server-side and the cookie only names it.
pub struct Cookies {
  priv session : String
  priv interaction : String
  priv resume_name : String
  priv long : CookieOptions
  priv short : CookieOptions
}

///|
pub fn Cookies::default() -> Cookies {
  {
    session: "_session",
    interaction: "_interaction",
    resume_name: "_interaction_resume",
    long: { http_only: true, same_site: "lax", },
    short: { http_only: true, same_site: "lax", },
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
  value == "lax" || value == "strict" || value == "none"
}

///|
/// Whether the configuration names usable cookie names and SameSite values.
pub fn Cookies::is_valid(self : Cookies) -> Bool {
  valid_cookie_name(self.session) &&
  valid_cookie_name(self.interaction) &&
  valid_cookie_name(self.resume_name) &&
  valid_same_site(self.long.same_site) &&
  valid_same_site(self.short.same_site)
}
