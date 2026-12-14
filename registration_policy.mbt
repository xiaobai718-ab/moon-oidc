///|
/// Registration policy: rules a deployment applies to a dynamic registration before the
/// client is stored.
///
/// Upstream makes this a list of functions over the client metadata, so a deployment can
/// refuse a client it does not want — a redirect to an unapproved host, a `client_name`
/// it must not publish — without forking the registration endpoint. Same shape here: the
/// default is no rules, and each rule either accepts or rejects with a reason the caller
/// can read.

///|
/// What a rule decided.
pub(all) enum RegistrationVerdict {
  Accept
  Reject(String)
}

///|
/// Everything a rule may look at: the client identifier, the metadata document as the
/// client sent it, and whether this replaces an existing registration.
pub(all) struct RegistrationContext {
  client_id : String
  metadata : Json
  updating : Bool
}

///|
/// One named rule. `decide` returns `Accept` to let the registration through, or
/// `Reject(reason)` to stop it.
pub(all) struct RegistrationRule {
  name : String
  decide : (RegistrationContext) -> RegistrationVerdict
}

///|
pub fn RegistrationRule::name(self : RegistrationRule) -> String {
  self.name
}

///|
/// Run the rules in order. The first rejection wins and its reason is returned, so a
/// deployment sees which rule refused and why.
pub fn evaluate_registration(
  rules : Array[RegistrationRule],
  context : RegistrationContext,
) -> Result[Unit, String] {
  for rule in rules {
    match (rule.decide)(context) {
      Accept => ()
      Reject(reason) => return Err(rule.name + ": " + reason)
    }
  }
  Ok(())
}
