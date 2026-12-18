///|
/// The refresh token a client presented together with the facts a deployment's
/// rotation policy may decide on (upstream `rotateRefreshToken(ctx)` reading
/// `ctx.oidc.entities.RefreshToken` and `Client`).
pub(all) struct RefreshTokenFacts {
  /// `iat` of the presented refresh token.
  issued_at : Int64
  /// `iiat` of the chain: when its very first refresh token was issued.
  initial_issued_at : Int64
  /// `exp` of the presented refresh token.
  expires_at : Int64
  /// How many times this chain has rotated so far (`RefreshToken#rotations`).
  rotations : Int32
  /// The owning client.
  client_id : String
  /// The client authenticates with `none` (a public client).
  public_client : Bool
  /// The token is sender-constrained (DPoP `jkt` or mTLS `x5t#S256`).
  sender_constrained : Bool
  /// The time the policy was asked, which the helpers below measure against.
  now : Int64
}

///|
/// Upstream `RefreshToken#totalLifetime`: seconds since the chain's first token
/// was issued.
pub fn RefreshTokenFacts::total_lifetime(self : RefreshTokenFacts) -> Int64 {
  self.now - self.initial_issued_at
}

///|
/// Upstream `BaseToken#ttlPercentagePassed`: the share of this token's lifetime
/// already elapsed, as a whole percentage clamped to 0..100.
pub fn RefreshTokenFacts::ttl_percentage_passed(
  self : RefreshTokenFacts,
) -> Int64 {
  let span = self.expires_at - self.issued_at
  if span <= 0L {
    return 100L
  }
  let elapsed = (self.now - self.issued_at).to_double()
  let raw = (100.0 * elapsed / span.to_double()).floor()
  if raw < 0.0 {
    0L
  } else if raw > 100.0 {
    100L
  } else {
    raw.to_int64()
  }
}

///|
/// One year in seconds (`365.25 * 24 * 60 * 60`), the point past which upstream
/// stops extending a refresh token chain.
pub let refresh_chain_max_lifetime : Int64 = 31557600L

///|
/// Upstream's default `rotateRefreshToken` (`lib/helpers/defaults.js`):
/// public client tokens that are not sender-constrained rotate on every use,
/// every other chain stops rotating after one year, and otherwise a token
/// rotates once 70% of its lifetime has passed.
pub fn default_rotate_refresh_token(facts : RefreshTokenFacts) -> Bool {
  if facts.public_client && !facts.sender_constrained {
    true
  } else if facts.total_lifetime() >= refresh_chain_max_lifetime {
    false
  } else {
    facts.ttl_percentage_passed() >= 70L
  }
}

///|
/// What a deployment's `issueRefreshToken` policy may decide on (upstream
/// `issueRefreshToken(ctx, client, source)`). Upstream reads the grant's scopes
/// and the client's allowed grant types; both are surfaced here.
pub(all) struct IssueRefreshTokenFacts {
  /// The client the token response belongs to.
  client_id : String
  /// The scopes the grant covers, as space-separated tokens would be split.
  scopes : Array[String]
  /// Whether the client may use the `refresh_token` grant
  /// (`client.grantTypeAllowed('refresh_token')`).
  refresh_token_grant_allowed : Bool
  /// Whether the grant targets a registered resource (upstream `source.aud`).
  /// An audience-bound token is never considered offline access.
  has_resource_audience : Bool
}

///|
/// Upstream's default `issueRefreshToken` (`lib/helpers/defaults.js`): a refresh
/// token is issued only when the grant carries `offline_access`, the token has no
/// resource audience, and the client is allowed the `refresh_token` grant.
pub fn default_issue_refresh_token(facts : IssueRefreshTokenFacts) -> Bool {
  facts.refresh_token_grant_allowed &&
  !facts.has_resource_audience &&
  facts.scopes.contains("offline_access")
}
