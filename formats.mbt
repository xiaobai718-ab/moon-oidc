///|
/// Access token serialization (upstream `configuration.formats` and the
/// per-resource-server `accessTokenFormat`). Upstream defaults access tokens to
/// opaque; MoonOIDC keeps its documented JWT default and lets a deployment opt
/// into opaque tokens with `"formats": {"accessToken": "opaque"}`.
pub struct Formats {
  priv access_token : String
  priv bits_of_opaque_randomness : Int32
}

///|
pub fn Formats::default() -> Formats {
  { access_token: "jwt", bits_of_opaque_randomness: 256, }
}

///|
pub fn Formats::new(
  access_token~ : String? = None,
  bits_of_opaque_randomness~ : Int32? = None,
) -> Result[Formats, String] {
  let base = Formats::default()
  let access_token = access_token.unwrap_or(base.access_token)
  guard access_token == "jwt" || access_token == "opaque" else {
    return Err("formats.accessToken must be jwt or opaque")
  }
  let bits = bits_of_opaque_randomness.unwrap_or(base.bits_of_opaque_randomness)
  guard bits >= 64 && bits <= 1024 else {
    return Err("formats.bitsOfOpaqueRandomness must be between 64 and 1024")
  }
  Ok({ access_token, bits_of_opaque_randomness: bits, })
}

///|
pub fn Formats::access_token(self : Formats) -> String {
  self.access_token
}

///|
pub fn Formats::bits_of_opaque_randomness(self : Formats) -> Int32 {
  self.bits_of_opaque_randomness
}
