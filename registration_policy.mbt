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

///|
/// Context passed to a registration policy (upstream `(ctx, properties)`).
/// A policy may inspect the request identity, rewrite the metadata map in
/// place, and optionally replace the registration access token's policies.
pub(all) struct RegistrationPolicyContext {
  issuer : String
  client_id : String
  token : String?
  mut registration_access_token_policies : Array[String]?
}

///|
/// One registration policy implementation, referenced by name from an
/// InitialAccessToken. Returning `Err` rejects the registration as
/// `invalid_client_metadata` with that description.
pub(all) struct RegistrationPolicy {
  name : String
  apply : (RegistrationPolicyContext, Map[String, Json]) -> Result[Unit, String]
}

///|
pub fn Provider::registration_policy(
  self : Provider,
  name : String,
) -> RegistrationPolicy? {
  self.registration_policies.get(name)
}

///|
pub fn Provider::registration_policy_names(self : Provider) -> Array[String] {
  let names : Array[String] = []
  for name, _ in self.registration_policies {
    names.push(name)
  }
  names.sort()
  names
}

///|
/// Register or replace one policy implementation at runtime (the bridge for
/// configuration files, where functions cannot be expressed as JSON).
pub fn Provider::configure_registration_policy(
  self : Provider,
  policy : RegistrationPolicy,
) -> Result[Unit, String] {
  guard !policy.name.is_empty() else {
    return Err("registration policy name must not be empty")
  }
  self.registration_policies[policy.name] = policy
  Ok(())
}

///|
/// Upstream `validatePolicies`: non-empty array of strings, each naming a
/// policy configured on the provider.
pub fn Provider::validate_registration_policies(
  self : Provider,
  policies : Array[String],
) -> Result[Unit, String] {
  guard !policies.is_empty() else { return Err("policies must not be empty") }
  for name in policies {
    guard self.features.registration_policies.contains(name) &&
      self.registration_policies.contains(name) else {
      return Err("policy " + name + " not configured")
    }
  }
  Ok(())
}

///|
/// Constant-time comparison of two deployment credentials.
pub fn constant_time_string_equal(a : String, b : String) -> Bool {
  let ab = @utf8.encode(a)
  let bb = @utf8.encode(b)
  if ab.length() != bb.length() {
    return false
  }
  constant_time_equal(ab, bb)
}
