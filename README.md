# zig-jwks-oidc

Standalone Zig 0.17.1 library (`jwks_oidc`) providing:

1. **`jwks` (`JwksVerifier`)** — Remote, lazy, and static JWKS RS256 signature verification with bounded key-set caching (`max_keys = 16`), TTL refresh, stale-while-revalidate, cooldown-gated key-rotation refresh on unknown `kid`, bounded HTTP response reads, `std.Io.Select` request timeouts, and RFC 7519 / OIDC registered claim validation helpers (`iss`, `aud` string or array + `azp`, `exp`, `nbf`, `iat` with configurable clock skew).
2. **`oidc` (`OidcClient`)** — Generic OAuth2 Authorization Code + PKCE (`S256`) + OIDC ID-token verification client (including a Google preset `googleEndpoints()` / `google_issuers`), HMAC-derived `nonce`, bounded token exchange with `std.Io.Select` timeout, and strict identity claim validation (`iss`, `aud`/`azp`, `nonce`, `iat`/`exp`/`nbf`, `sub`, normalized `email` + `email_verified`).
3. **`return_path`** — Pure `std`-only, allocation-free safe relative post-login redirect validator parameterized by caller-supplied exact routes, path prefixes, fallback path, and max length (safe for freestanding/WASM targets as well as servers).

## Installation

Add `zig-jwks-oidc` to your `build.zig.zon` and import the `jwks_oidc` module in `build.zig`:

```zig
const jwks_oidc_dep = b.dependency("zig_jwks_oidc", .{
    .target = target,
    .optimize = optimize,
});
exe.root_module.addImport("jwks_oidc", jwks_oidc_dep.module("jwks_oidc"));
```

## Quick Overview

### JWKS RS256 Verification (`jwks`)

```zig
const jwks_oidc = @import("jwks_oidc");
const jwks = jwks_oidc.jwks;

var verifier = try jwks.JwksVerifier.initRemote(allocator, io, .{
    .jwks_url = "https://issuer.example/.well-known/jwks.json",
});
defer verifier.deinit();

const raw_token = try jwks.extractBearerToken(authorization_header);
var verified = try verifier.verifySignature(raw_token, .{ .require_type = true });
defer verified.deinit();

const claims_doc = try verified.parseClaimsObject(allocator);
defer claims_doc.deinit();

const registered = try jwks.validateRegisteredClaims(claims_doc.value.object, jwks.nowSeconds(io), .{
    .allowed_issuers = &.{"https://issuer.example"},
    .expected_audience = "my-api",
});
_ = registered;
```

For downstream integration tests and fixtures, `jwks.testing` exports an embedded RSA-2048 JWKS fixture (`jwks.testing.jwks`, `jwks.testing.jwksWithKid`) and RS256 signing helpers (`jwks.testing.makeSignedToken`, `jwks.testing.makeSignedTokenWithHeader`).

### OAuth2 PKCE + OIDC (`oidc`)

```zig
const oidc = jwks_oidc.oidc;

var client = try oidc.OidcClient.initLazy(allocator, io, .{
    .client_id = client_id,
    .client_secret = client_secret,
    .redirect_uri = "https://app.example/auth/google/callback",
    .endpoints = oidc.googleEndpoints(),
    .issuers = oidc.google_issuers,
    .nonce_purpose = oidc.google_nonce_purpose,
});
defer client.deinit();

const state = try oidc.randomToken(io);
const verifier = try oidc.randomToken(io);
const url = try client.authorizationUrl(allocator, &state, &verifier);
defer allocator.free(url);

// On callback:
var identity = try client.exchangeCode(allocator, code, &verifier);
defer identity.deinit(allocator);
```

### Safe Relative Redirects (`return_path`)

```zig
const return_path = jwks_oidc.return_path;

const policy: return_path.Policy = .{
    .fallback = "/dashboard",
    .exact_paths = &.{ "/dashboard", "/settings" },
    .prefixes = &.{"/dashboard/"},
};

const safe_dest = policy.resolve(user_return_to);
```

## Security Invariants

- **RS256-only enforcement**: Rejects `alg: "none"`, HMAC algorithms, mismatched `typ`, missing/invalid `kid`, weak RSA exponents (`e != 65537`), moduli `< 2048` bits, duplicate `kid` entries, and JWKS sets exceeding `max_keys` (`16`).
- **Bounded network I/O**: Disables HTTP redirects (`redirect_behavior = .unhandled`), disables transparent decompression (`accept_encoding = .omit`, requires `.identity`), enforces `Content-Length` and streaming body limits, and cancels timed-out requests via `std.Io.Select`.
- **HTTPS-only endpoints**: `oidc.validateUrl` rejects non-HTTPS URLs except loopback (`127.0.0.1`, `localhost`) and rejects embedded credentials, query parameters, and fragments.
- **Open-redirect defense**: `return_path.Policy` rejects protocol-relative `//`, traversal segments (`..`, `.`), trailing/double slashes, fragments (`#`), raw or percent-encoded control bytes (`%00`–`%1f`, `%7f`), backslashes (`\`, `%5c`), and non-ASCII bytes.

## Development & Verification

```bash
zig fmt --check build.zig build.zig.zon src
zig build test -j2
zig build test -Doptimize=ReleaseSafe -j2
```

## License

MIT — see [LICENSE](LICENSE).
