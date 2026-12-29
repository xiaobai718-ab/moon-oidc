# JWE compatibility copy

Source: [moonbitstack/mooncred](https://github.com/moonbitstack/mooncred), version **0.9.0**, `src/jwe`. Runtime source files copied from the resolved Mooncakes dependency. Copyright 2026 Leo Cheng; **Apache-2.0**. Original copyright notices and the full license are retained in this directory. The rest of MoonOIDC retains its own license.

Local change: `ecdh.mbt` zero-pads non-empty, shorter EC coordinates before passing them to the existing point-validation API. It rejects oversized coordinates. This matches the fixed node-oidc-provider v9.16.1 JOSE backend for minimally encoded ephemeral JWKs, including Authlib P-521 JWE requests. It preserves the original protected-header bytes for authenticated decryption. No primitive, key derivation or authentication-tag implementation is changed.

`moon.pkg` removes upstream test-only imports because this copy uses the application-level cross-library HTTP matrix and regression tests instead of copying the upstream test suite. Other runtime files are unchanged apart from formatter output. Remove this copy when a released dependency provides the required compatibility.
