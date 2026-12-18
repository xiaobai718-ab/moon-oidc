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

**Bilateral run (the current state)**: a machine with Node.js runs both sides. `upstream/`
holds the reference host and a driver that knows nothing about which implementation it is
talking to:

```sh
# once, in the repository root (gitignored)
git clone https://github.com/panva/node-oidc-provider .reference/node-oidc-provider
git -C .reference/node-oidc-provider checkout 6b5d64a4028a641e0f372bea4338394dc506cddc
(cd .reference/node-oidc-provider && npm ci)

node tests/differential/upstream/server.mjs &                    # reference server, :43202
MOON_OIDC_PORT=43181 MOON_OIDC_CONFIG=<same logical config>   MOON_OIDC_ISSUER=http://127.0.0.1:43181   ./_build/native/debug/build/cmd/server/server.exe &

node tests/differential/upstream/drive.mjs --base http://127.0.0.1:43202 --out _build/differential/upstream.json
node tests/differential/upstream/drive.mjs --base http://127.0.0.1:43181 --out _build/differential/moonoidc.json
node tests/differential/upstream/drive.mjs --compare   _build/differential/upstream.json _build/differential/moonoidc.json
```

`--compare` normalizes the issuer (the two servers run on different ports) and reports every
observation whose value differs — which is exactly a divergence. The first bilateral run
agreed on 42/58 observations and found seven real divergences, recorded as D-026 through
D-032; after fixing them the run agrees on 47/58, and the rest are deployment-configuration
differences (key inventory, RAR types, encryption members) rather than behaviour. Those
remaining differences are recorded as D-041 (untrusted-client error page, to fix) and
D-042/D-043/D-044 (deployment key inventory, RAR types, encryption members — accepted).

`run.mbtx` remains the MoonOIDC-only HTTP harness: it records the MoonOIDC side against
expectations read from upstream source and is what CI runs where no Node is available.
Those checks are marked `source-derived` and are never counted as `verified`; only the
bilateral comparison is.

## Adding a scenario

1. Add a `test` in `differential_test.mbt` (engine boundary) **and**, when it is about the
   HTTP surface (routes, status codes, content types, CORS), the matching steps in
   `run.mbtx`.
2. Cite the upstream file the expectation comes from in a comment.
3. If MoonOIDC disagrees, add an entry to `docs/parity/DIVERGENCES.md` first, then fix it.
4. Registry status only moves to `verified` when a comparison has actually been recorded.
