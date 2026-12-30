# Third-party sources and licenses

MoonOIDC is distributed under [MIT](LICENSE).

## node-oidc-provider

The protocol and behavior reference is [node-oidc-provider](https://github.com/panva/node-oidc-provider), version **9.16.1**, commit `6b5d64a4028a641e0f372bea4338394dc506cddc`.

Copyright (c) 2015 Filip Skokan. Its MIT permission and copyright notice are reproduced in [licenses/node-oidc-provider-MIT.txt](licenses/node-oidc-provider-MIT.txt). The MoonBit implementation targets a documented subset and ongoing behavior alignment; it is not the upstream JavaScript implementation or an OpenID certification.

## Vendored JWE

[vendor/jwe](vendor/jwe/README.md) contains the JWE runtime from moonbitstack/mooncred 0.9.0, copyright 2026 Leo Cheng, under [Apache-2.0](vendor/jwe/LICENSE). Original file headers and the full license are retained. Its README describes the local EC-coordinate representation patch. This directory remains Apache-2.0.

## Dependencies

The dependencies in [moon.mod](moon.mod) are installed through Mooncakes and retain their own licenses, including the moonbitstack cryptography, credentials, entropy, JSON and base modules. They are not relicensed by the MoonOIDC MIT license. Check the resolved packages' license files for the exact dependency release being used.

Python Authlib/requests/cryptography and Node.js are external interoperability test tools; they are not used to implement the running authorization server. The fixed upstream checkout used for optional bilateral tests is not included in the published module.
