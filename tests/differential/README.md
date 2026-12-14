# Differential corpus

Two layers, because they need different things from the environment:

1. **Engine-boundary scenarios** — `differential_test.mbt` in this package, run by
   `moon test`. Each scenario states the upstream source its expectation comes from and is
   executed against MoonOIDC in-process. These run in CI on both platforms and are the
   first slice of the corpus: code + PKCE, missing PKCE for confidential clients, wrong
   verifier, code reuse, refresh rotation/replay/scope-narrowing, and the `claims`
   parameter.
2. **HTTP differential driver** — `run.mbtx`, which starts the reference MoonOIDC host,
   drives the same logical steps over HTTP (discovery, authorize → login → token, userinfo,
   refresh) and writes `_build/differential/report.json`. It needs permission to start the
   built host binary, so it is run manually on a machine that allows it:

   ```sh
   moon build --target native
   moon run tests/differential/run.mbtx
   ```

## Comparing with upstream

The upstream side is the fixed reference server (`oidc-provider@9.16.1`, commit
`6b5d64a4028a641e0f372bea4338394dc506cddc`). It is used only for tests:

```sh
git clone https://github.com/panva/node-oidc-provider .reference/node-oidc-provider
git -C .reference/node-oidc-provider checkout 6b5d64a4028a641e0f372bea4338394dc506cddc
cd .reference/node-oidc-provider && npm ci
```

Then run the same scenario list against it, with the same logical configuration (client
ids, redirect URIs, scopes, user, PKCE pair) and the issuer pointing at the reference
port. The report format is `moonoidc.differential-report/1`; comparing two reports is a
member-by-member comparison of `checks[].ok` and `checks[].detail`, so it never compares
random bytes, signature bytes or HTML.

**Current environment**: this sandbox has no Node.js on the process allowlist and the
upstream clone has no `node_modules`, so the upstream side is not executed here. Each
check is therefore marked `source-derived`: the expected value was read from upstream
source, and the MoonOIDC observation is what a later real run will be compared against.
That is weaker than a recorded run and is reported as such — never as "verified".

## Adding a scenario

1. Add a `test` in `differential_test.mbt` (engine boundary) **and**, when it is about the
   HTTP surface (routes, status codes, content types, CORS), the matching steps in
   `run.mbtx`.
2. Cite the upstream file the expectation comes from in a comment.
3. If MoonOIDC disagrees, add an entry to `docs/parity/DIVERGENCES.md` first, then fix it.
4. Registry status only moves to `verified` when a comparison has actually been recorded.
