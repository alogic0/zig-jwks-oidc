# zig-jwks-oidc

Standalone zero-libc Zig 0.17.1 library (`jwks_oidc`) providing:

1. **`jwks` (`JwksVerifier`)** — Remote, lazy, and static JWKS RS256 signature verification with bounded key-set caching (`max_keys = 16`), TTL refresh, stale-while-revalidate, cooldown-gated key-rotation refresh on unknown `kid`, pluggable HTTP transport or bounded `std.http.Client` + `std.Io.Select` request timeouts, and RFC 7519 / OIDC registered claim validation helpers (`iss`, `aud` string or array + `azp`, `exp`, `nbf`, `iat` with configurable clock skew).
2. **`oidc` (`OidcClient`)** — Generic OAuth2 Authorization Code + PKCE (`S256`) + refresh-token + OIDC ID-token verification client, including Google (`googleEndpoints()` / `google_issuers`) and Microsoft Entra ID (`microsoftEndpoints()`, `microsoftTenantEndpoints()`, `microsoftTenantIssuer()`, `isValidMicrosoftTenant()`) presets, customizable authorization URLs (`authorizationUrlWithOptions`), full OAuth2 token exchange (`exchangeCodeTokens`), refresh-token exchange (`refreshAccessToken`), HMAC-derived `nonce`, pluggable HTTP transport or bounded `std.http.Client` + `std.Io.Select` timeouts, and strict identity claim validation (`iss`, `aud`/`azp`, `nonce`, `iat`/`exp`/`nbf`, `sub`, normalized `email` + `email_verified`).
3. **`http_transport` (`HttpTransport`)** — Pluggable HTTP transport vtable (`Request`, `Response`, `Transport`) injectable into both `jwks.Config.transport` and `oidc.Config.transport` for custom TLS stacks, custom CA trust, or deterministic test doubles while preserving all URL, response-size, status, and cryptographic validation invariants.
4. **`hs256`** — Dedicated pure-Zig symmetric HS256 (`HMAC-SHA256`, constant-time verification via `std.crypto.timing_safe.eql`) JWT signer and verifier (`sign`, `verify`, `SignOptions`, `VerifyOptions`, `VerifiedHs256Token`), strictly isolated from `JwksVerifier` to eliminate RS256/HS256 algorithm confusion while composing directly with `jwks.extractBearerToken` and `jwks.validateRegisteredClaims`.
5. **`return_path`** — Pure `std`-only, allocation-free safe relative post-login redirect validator parameterized by caller-supplied exact routes, path prefixes, fallback path, and max length (safe for freestanding/WASM targets as well as servers).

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
    // Optional: inject a custom HttpTransport (defaults to bounded std.http.Client)
    .transport = custom_transport,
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

### OAuth2 PKCE, Refresh Tokens & OIDC (`oidc`)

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

// Standard OIDC login URL:
const url = try client.authorizationUrl(allocator, &state, &verifier);
defer allocator.free(url);

// Or customize scope, offline access, prompt, login_hint, or omit nonce for pure OAuth2 flows:
const api_url = try client.authorizationUrlWithOptions(allocator, &state, &verifier, .{
    .scope = "openid email https://www.googleapis.com/auth/calendar.events",
    .access_type = "offline",
    .prompt = "consent",
    .login_hint = "user@example.com",
    .include_nonce = true,
});
defer allocator.free(api_url);

// Exchange code for Identity only (v0.1.0 API):
var identity = try client.exchangeCode(allocator, code, &verifier);
defer identity.deinit(allocator);

// Or exchange code for full OAuth2 tokens + optional verified OIDC Identity:
var exchanged = try client.exchangeCodeTokens(allocator, code, &verifier, true);
defer exchanged.deinit(allocator);

// Refresh an access token (handles optional refresh-token rotation):
var refreshed = try client.refreshAccessToken(allocator, exchanged.tokens.refresh_token.?, .{});
defer refreshed.deinit(allocator);
```

### Microsoft Entra ID (Azure AD / Outlook) Presets

```zig
const oidc = jwks_oidc.oidc;

// Multi-tenant `common` v2.0 endpoints:
const common_endpoints = oidc.microsoftEndpoints();

// Tenant-specific v2.0 endpoints & issuer (validates tenant ID against traversal/injection):
var tenant_endpoints = try oidc.microsoftTenantEndpoints(allocator, tenant_id);
defer tenant_endpoints.deinit(allocator);
const tenant_issuer = try oidc.microsoftTenantIssuer(allocator, tenant_id);
defer allocator.free(tenant_issuer);

const issuers = [_][]const u8{tenant_issuer};
var ms_client = try oidc.OidcClient.initLazy(allocator, io, .{
    .client_id = ms_client_id,
    .client_secret = ms_client_secret,
    .redirect_uri = "https://app.example/auth/microsoft/callback",
    .endpoints = tenant_endpoints.asEndpoints(),
    .issuers = &issuers,
    .nonce_purpose = oidc.microsoft_nonce_purpose,
});
defer ms_client.deinit();
```

### Pluggable HTTP Transport (`http_transport`)

```zig
const jwks_oidc = @import("jwks_oidc");
const http_transport = jwks_oidc.http_transport;

// Implement `send(*anyopaque, Allocator, std.Io, http_transport.Request) anyerror!http_transport.Response`
// and pass `jwks_oidc.HttpTransport` into `jwks.Config.transport` or `oidc.Config.transport`.
// The transport context pointer is non-owning and must outlive the verifier/client.
```

When a custom `HttpTransport` is configured, `zig-jwks-oidc` still enforces URL validation, `max_jwks_bytes` / `max_token_response_bytes` limits, HTTP status checks (`200` required; `4xx` maps to `error.TokenExchangeRejected`, timeouts to `error.TokenExchangeTimeout`, other failures to `error.TokenExchangeFailed`), and full cryptographic/claim validation.

### Symmetric HS256 JWTs (`hs256`)

```zig
const jwks_oidc = @import("jwks_oidc");
const hs256 = jwks_oidc.hs256;
const jwks = jwks_oidc.jwks;

const raw_token = try hs256.sign(allocator, shared_secret, .{
    .iss = "https://app.example",
    .aud = "my-api",
    .sub = "user-42",
    .iat = now,
    .exp = now + 900,
}, .{});
defer allocator.free(raw_token);

var verified = try hs256.verify(allocator, shared_secret, raw_token, .{});
defer verified.deinit();

const claims_doc = try verified.parseClaimsObject(allocator);
defer claims_doc.deinit();

const registered = try jwks.validateRegisteredClaims(claims_doc.value.object, now, .{
    .allowed_issuers = &.{"https://app.example"},
    .expected_audience = "my-api",
});
_ = registered;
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

- **Strict algorithm isolation**: `JwksVerifier` enforces RS256-only (rejecting `alg: "none"`, HS256/HMAC algorithms, mismatched `typ`, missing/invalid `kid`, weak RSA exponents `e != 65537`, moduli `< 2048` bits, duplicate `kid` entries, and JWKS sets exceeding `max_keys` `16`). Symmetric `hs256` lives in a separate module, enforces `alg == "HS256"` only, rejects empty secrets and `alg: "none"`/`"RS256"`, uses `std.crypto.timing_safe.eql`, and verifies the MAC before parsing payload JSON.
- **Bounded network I/O**: Default `std.http.Client` disables HTTP redirects (`redirect_behavior = .unhandled`), disables transparent decompression (`accept_encoding = .omit`, requires `.identity`), enforces `Content-Length` and streaming body limits, and cancels timed-out requests via `std.Io.Select`. Custom `HttpTransport` responses are likewise checked against status codes and max byte bounds before parsing.
- **HTTPS-only endpoints & safe tenant IDs**: `oidc.validateUrl` rejects non-HTTPS URLs except loopback (`127.0.0.1`, `localhost`) and rejects embedded credentials, query parameters, and fragments. `oidc.isValidMicrosoftTenant` allows only ASCII alphanumeric, `-`, and `.` (no traversal `..`, leading/trailing `.`, slashes, query/fragment, `%`, or control bytes).
- **Zero libc**: Built with `.link_libc = false` and zero system library linkage.
- **Open-redirect defense**: `return_path.Policy` rejects protocol-relative `//`, traversal segments (`..`, `.`), trailing/double slashes, fragments (`#`), raw or percent-encoded control bytes (`%00`–`%1f`, `%7f`), backslashes (`\`, `%5c`), and non-ASCII bytes.

## Development & Verification

```bash
zig fmt --check build.zig build.zig.zon src
zig build test
zig build test -Doptimize=ReleaseSafe
```

## License

MIT — see [LICENSE](LICENSE).
