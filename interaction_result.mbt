///|
/// Upstream interaction result `login` block. A subsequent login submission
/// replaces this entire block, including omitted acr/amr/ts values.
pub(all) struct InteractionLogin {
  account_id : String
  remember : Bool
  ts : Int64?
  acr : String?
  amr : Array[String]
}

///|
pub fn InteractionLogin::new(
  account_id : String,
  remember~ : Bool = true,
  ts~ : Int64? = None,
  acr~ : String? = None,
  amr~ : Array[String] = [],
) -> InteractionLogin {
  { account_id, remember, ts, acr, amr: amr.copy(), }
}

///|
pub(all) struct InteractionConsent {
  grant_id : String?
}

///|
pub fn InteractionConsent::new(
  grant_id~ : String? = None,
) -> InteractionConsent {
  { grant_id, }
}

///|
/// Canonical nested OIDC submission. The older flat constructor remains an
/// adapter for existing hosts; new integrations should use these blocks.
pub fn InteractionResult::oidc(
  login~ : InteractionLogin? = None,
  consent~ : InteractionConsent? = None,
  error~ : String? = None,
  error_description~ : String? = None,
) -> InteractionResult {
  {
    login,
    consent_result: consent,
    subject: None,
    consent: None,
    acr: None,
    amr: [],
    error,
    error_description,
  }
}

///|
pub(all) struct InteractionCompletion {
  response : AuthorizationResponse
  session : Session?
}
