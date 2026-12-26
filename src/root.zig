//! Standalone JWKS RS256 verifier, symmetric HS256 JWT signer/verifier,
//! OAuth2/OIDC PKCE client with pluggable HTTP transport, and safe relative redirect validator.
pub const http_transport = @import("http_transport.zig");
pub const jwks = @import("jwks.zig");
pub const hs256 = @import("hs256.zig");
pub const oidc = @import("oidc.zig");
pub const return_path = @import("return_path.zig");

pub const HttpTransport = http_transport.Transport;
pub const JwksVerifier = jwks.JwksVerifier;
pub const VerifiedToken = jwks.VerifiedToken;
pub const OidcClient = oidc.OidcClient;

test {
    _ = http_transport;
    _ = jwks;
    _ = hs256;
    _ = oidc;
    _ = return_path;
}
