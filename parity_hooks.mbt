///|
/// Equivalent to an upstream extraParams validator. The first argument replaces
/// ctx.oidc.params; None distinguishes an absent parameter from a JSON null.
pub type ExtraParamValidator = (AuthorizationRequest, Json?, Client) -> Result[
  Unit,
  OAuthError,
]

///|
/// Resolve an attester's verification keys independently of the client PoP keys.
/// The header and payload are untrusted until signature verification succeeds.
pub type AttestationKeyResolver = (Json, Json, Client) -> Result[
  Array[Jwk],
  String,
]

///|
/// Deployment policy for an already verified attestation and proof of possession.
pub type AttestationValidator = (Client, Json, Json) -> Result[Unit, OAuthError]
