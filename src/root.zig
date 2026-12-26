//! Standalone JWKS RS256 verifier, OAuth2/OIDC PKCE client, and safe relative redirect validator.
pub const jwks = @import("jwks.zig");
pub const oidc = @import("oidc.zig");
pub const return_path = @import("return_path.zig");

pub const JwksVerifier = jwks.JwksVerifier;
pub const VerifiedToken = jwks.VerifiedToken;
pub const OidcClient = oidc.OidcClient;

test {
    _ = jwks;
    _ = oidc;
    _ = return_path;
}
