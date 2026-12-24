# Accepted differences review

This file records the divergences that were reviewed against the fixed upstream baseline
(`oidc-provider@9.16.1`, commit `6b5d64a4028a641e0f372bea4338394dc506cddc`) and
deliberately accepted as host-boundary or deployment-configuration differences. It does not
shrink the port target: the goal remains a complete behavioural port, and these entries are
the named places where a host concern or a deployment decision lives outside the MoonBit
engine for now.

The authoritative per-entry record (upstream source, reproduction, decision, evidence) is
`docs/parity/DIVERGENCES.md`; this file is the review summary referenced by the handoff.

## Accepted entries

| id | area | summary |
| --- | --- | --- |
| D-012 | feature defaults | MoonOIDC features default on (the existing deployment surface); upstream's are opt-in. A deployment can opt into upstream's exact defaults with a `features` table. |
| D-020 | access token format | JWT access tokens are the build's default; the upstream opaque-token option is not modelled. |
| D-021 | attestation | attestation client-auth hooks and the challenge secret are host-supplied callbacks/values. |
| D-022 | client ID metadata | the metadata document cache and `allowFetch`/`allowClient` hooks are host-owned. |
| D-023 | extraParams validator | JSON configuration cannot carry validator callbacks; they are programmatic. |
| D-024 | host-owned surfaces | see the list below. |
| D-025 | interaction result | the interaction result is a flattened host-shaped value rather than upstream's nested object. |
| D-039 | OID4VCI grants | the experimental OpenID4VCI grants are advertised because the feature is on. |
| D-040 | token exchange | RFC 8693 is a built-in grant rather than a `registerGrantType` example. |
| D-042 | JWKS inventory | signing key material is per-deployment and never copied into the comparison. |
| D-043 | RAR types | `authorization_details_types_supported` reflects deployment configuration; the differential configs declare none on either side. |
| D-044 | encryption members | `*_encryption_alg_values_supported` / `id_token_encryption_*` reflect the algorithms this build implements; see the remaining matrix below. |

## D-024 host-owned surface list

- **Signing keys**: host-managed files with rotation (`generate_key`/`keys_from_json`); the
  `sign` callback emits RS256. Configured `jwks`/algorithm inventory is limited to what this
  build implements (`RS256`, `HS256`, RSA-OAEP/AES-GCM/CBC).
- **Network/fetch**: external fetch is performed by the host (`cmd/server/registration.mbt`)
  with configurable `fetchResponseBodyLimits`; a deployment-supplied fetch function is not
  injected into the library.
- **Views**: interaction views use the local account password form and the default
  `/interaction/:uid` / `/auth/:uid` URL; interaction URL/policy is injectable
  programmatically (`set_interaction_checks`), not via JSON.
- **mTLS**: `tls_client_auth` consumes a trusted proxy's certificate subject; TLS-stack
  certificate handling and `self_signed_tls_client_auth` are out of scope.
- **CIBA delivery**: the engine returns `Ping`/`Push` descriptors; the host owns the
  notification POST/retry/timeout and there is no built-in CIBA approval page.
- **Models**: `InitialAccessToken` is the host environment token/static bearer;
  resource servers are configured as resource URIs with scope validation rather than a
  per-resource metadata callback.
- **Events**: protocol events are delivered as JSON payloads through `Provider::on`; typed
  model classes are exposed as read-only entity views (`entities.mbt`).

## Remaining encryption matrix (D-044)

The engine implements RSA-OAEP and RSA-OAEP-256 key management with the A256GCM and
CBC-HMAC content-encryption families, plus ECDH-ES for encrypted request objects. The
remaining upstream encryption surface (the full JWE key-management algorithm matrix and
the per-algorithm discovery members that flow from it) is still open and is recorded in
`docs/parity/DIVERGENCES.md#D-044`, not claimed as complete.
## Registry reclassification (92 verified / 30 partial)

The parity registry is a capability count, not a completion percentage. A capability is
`verified` only when the fixed upstream baseline was actually compared (a bilateral
differential observation or a migrated upstream test) and no concrete implementation gap
remains named. A capability whose `docs/parity/capabilities-details.json` `remaining` field
names a concrete missing behaviour (not merely "differential comparison with upstream")
is `partial` — implemented for a subset of the upstream surface with the gap published.

The current split is 92 `verified` / 30 `partial` (see `docs/parity/PARITY.md`). The 30
`partial` capabilities are the ones whose `remaining` names a real gap; the rule that
produces them is: drop pure "compare X / X parity" boilerplate and keep the entries that
name a missing feature. This split supersedes the earlier 122-`verified` over-count and is
maintained by `moon run tools/parity_report.mbtx --check`.
