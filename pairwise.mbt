///|
/// Upstream `configuration.pairwiseIdentifier(ctx, accountId, client)`:
/// derives the stable per-sector subject identifier a pairwise client sees.
pub type PairwiseIdentifier = (String, Client) -> String

///|
/// The `host` of an absolute URL exactly as JavaScript's `new URL(uri).host`
/// spells it (lowercased hostname, explicit non-default port when present).
/// This deployment only accepts absolute URLs with an authority and no
/// userinfo, so no more general URL parser is needed here.
fn uri_host(uri : String) -> String? {
  guard !uri.contains("@") else { return None }
  match uri.find("://") {
    None => None
    Some(scheme_end) => {
      let rest = uri[scheme_end + 3:]
      let authority = StringBuilder()
      for c in rest {
        if c == '/' || c == '?' || c == '#' {
          break
        }
        authority.write_char(c)
      }
      let host = authority.to_string().to_lower()
      if host.is_empty() {
        None
      } else {
        Some(host)
      }
    }
  }
}

///|
/// Whether a `sector_identifier_uri` is acceptable: an https URL without a
/// fragment that names a host (RFC 7591 §2, upstream `client_schema.js`).
fn valid_sector_identifier_uri(uri : String) -> Bool {
  valid_fetch_url(uri) && uri_host(uri) is Some(_)
}

///|
/// Upstream `helpers/sector_identifier.js`: derive the sector identifier host.
/// A `sector_identifier_uri` names the sector for any client that supplies one.
/// For a pairwise client without one, a client that has response types uses the
/// host of its first redirect URI; a device/CIBA client uses its `jwks_uri`
/// host; anything else has no determinable sector.
fn determine_sector_identifier(
  subject_type : String,
  sector_identifier_uri : String?,
  redirect_uris : Array[String],
  response_types : Array[String],
  grant_types : Array[String],
  jwks_uri : String?,
) -> Result[String?, String] {
  match sector_identifier_uri {
    Some(uri) =>
      match uri_host(uri) {
        Some(host) => Ok(Some(host))
        None => Err("sector_identifier_uri must be a https uri")
      }
    None =>
      if subject_type == "pairwise" {
        if !response_types.is_empty() {
          match redirect_uris {
            [first, ..] =>
              match uri_host(first) {
                Some(host) => Ok(Some(host))
                None => Err("could not determine a sector identifier")
              }
            [] => Err("could not determine a sector identifier")
          }
        } else if grant_types.contains(grant_type_ciba) ||
          grant_types.contains(grant_type_device_code) {
          match jwks_uri {
            Some(uri) =>
              match uri_host(uri) {
                Some(host) => Ok(Some(host))
                None => Err("could not determine a sector identifier")
              }
            None => Err("could not determine a sector identifier")
          }
        } else {
          Err("could not determine a sector identifier")
        }
      } else {
        Ok(None)
      }
  }
}

///|
/// The number of distinct redirect URI hosts a client has registered. A
/// pairwise client with more than one host must name a sector identifier so
/// the deployment knows which clients share an identifier space.
fn distinct_redirect_hosts(redirect_uris : Array[String]) -> Int32 {
  let hosts : Array[String] = []
  for uri in redirect_uris {
    match uri_host(uri) {
      Some(host) => if !hosts.contains(host) { hosts.push(host) }
      None => ()
    }
  }
  hosts.length()
}

///|
/// A deployment-provided pairwise identifier for the JSON configuration file
/// (which cannot hold a function): SHA-256 hex of the client's sector, the
/// account id and the deployment's secret salt, as in upstream's test
/// configuration. Library deployments supply their own `PairwiseIdentifier`.
fn salted_pairwise_identifier(salt : String) -> PairwiseIdentifier {
  fn(subject, client) {
    let sector = client.sector_identifier.unwrap_or("")
    let digest = @sha2.hash(@utf8.encode(sector + subject + salt), kind=Sha256)
    let out = StringBuilder()
    let digits = "0123456789abcdef"
    for byte in digest {
      let n = byte.to_int()
      out.write_char(digits[n >> 4].to_int().unsafe_to_char())
      out.write_char(digits[n & 15].to_int().unsafe_to_char())
    }
    out.to_string()
  }
}
