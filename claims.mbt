///|
/// The `claims` request parameter (OIDC Core 5.5), and the rule for turning "what the
/// client asked for" into "what this account can actually say".
///
/// Upstream treats claims as a framework: a scope says which claims a client may see, and
/// the `claims` parameter says which ones it wants, with `essential` marking the ones the
/// answer is worthless without. This module is that second half — parsing the request, and
/// filtering a claim set by it.

///|
/// One requested claim: the name, and whether the answer is useless without it.
pub(all) struct RequestedClaim {
  name : String
  essential : Bool
  value : Json?
  values : Array[Json]
}

///|
/// The parsed parameter. Only the two members that matter here are kept; `id_token`
/// shapes the ID Token and `userinfo` shapes `/userinfo`.
pub(all) struct RequestedClaims {
  id_token : Array[RequestedClaim]
  userinfo : Array[RequestedClaim]
}

///|
pub fn RequestedClaims::is_empty(self : RequestedClaims) -> Bool {
  self.id_token.is_empty() && self.userinfo.is_empty()
}

///|
/// Parse `claims` (OIDC Core 5.5). Each member is an object of claim names; each entry is
/// either `null` (wanted, not essential) or an object with an optional boolean
/// `essential`. A member that is not an object, or an `essential` that is not a boolean,
/// is a request error rather than something silently ignored.
pub fn parse_claims_parameter(
  raw : String,
) -> Result[RequestedClaims, OAuthError] {
  let parsed = @json.parse(raw) catch {
    _ => return Err(oauth_error("invalid_request", "claims is not valid JSON"))
  }
  let root = match parsed {
    Object(fields) => fields
    _ =>
      return Err(oauth_error("invalid_request", "claims must be a JSON object"))
  }
  let id_token = match parse_claim_member(root.get("id_token")) {
    Ok(claims) => claims
    Err(error) => return Err(error)
  }
  let userinfo = match parse_claim_member(root.get("userinfo")) {
    Ok(claims) => claims
    Err(error) => return Err(error)
  }
  Ok({ id_token, userinfo, })
}

///|
fn parse_claim_member(
  value : Json?,
) -> Result[Array[RequestedClaim], OAuthError] {
  let fields = match value {
    None | Some(Null) => return Ok([])
    Some(Object(fields)) => fields
    Some(_) =>
      return Err(
        oauth_error("invalid_request", "claims members must be JSON objects"),
      )
  }
  let claims : Array[RequestedClaim] = []
  for name, specification in fields {
    let mut essential = false
    let mut value : Json? = None
    let values : Array[Json] = []
    match specification {
      Null => ()
      Object(entry) => {
        let essential_value = match entry.get("essential") {
          Some(True) => true
          Some(False) => false
          Some(_) =>
            return Err(
              oauth_error(
                "invalid_request", "claims essential must be a boolean",
              ),
            )
          None => false
        }
        essential = essential_value
        value = entry.get("value")
        match entry.get("values") {
          None => ()
          Some(Array(items)) =>
            for item in items {
              values.push(item)
            }
          Some(_) =>
            return Err(
              oauth_error(
                "invalid_request",
                "invalid claims." + name + ".values type",
              ),
            )
        }
      }
      _ =>
        return Err(
          oauth_error(
            "invalid_request", "claims entries must be null or an object",
          ),
        )
    }
    claims.push({ name, essential, value, values, })
  }
  Ok(claims)
}

///|
/// The claims this answer may carry: `available` is what the account has, `requested` is
/// what the client asked for. Nothing requested means everything available; otherwise only
/// the named claims are returned, and an essential claim the account cannot supply is an
/// error instead of a quietly thinner answer.
pub fn select_claims(
  available : Map[String, Json],
  requested : Array[RequestedClaim],
) -> Result[Map[String, Json], OAuthError] {
  guard !requested.is_empty() else { return Ok(available) }
  let selected : Map[String, Json] = Map([])
  match available.get("sub") {
    Some(sub) => selected["sub"] = sub
    None => ()
  }
  for claim in requested {
    match available.get(claim.name) {
      Some(value) => {
        let matches = match claim.value {
          Some(expected) => value == expected
          None =>
            claim.values.is_empty() ||
            claim.values.any(expected => value == expected)
        }
        if matches {
          selected[claim.name] = value
        } else if claim.essential {
          return Err(
            oauth_error(
              "invalid_request",
              "Requested claim value is unavailable: " + claim.name,
            ),
          )
        }
      }
      None =>
        if claim.essential {
          return Err(
            oauth_error(
              "invalid_request",
              "Essential claim is unavailable: " + claim.name,
            ),
          )
        }
    }
  }
  Ok(selected)
}

///|
/// Merge the requested ID Token claims into an already-built claim set. The registered
/// claims the token must carry win: a client cannot ask for a different `sub`.
pub fn merge_id_token_claims(
  claims : Map[String, Json],
  available : Map[String, Json],
  requested : Array[RequestedClaim],
) -> Result[Unit, OAuthError] {
  let selected = match select_claims(available, requested) {
    Ok(selected) => selected
    Err(error) => return Err(error)
  }
  for name, value in selected {
    if !claims.contains(name) {
      claims[name] = value
    }
  }
  Ok(())
}
