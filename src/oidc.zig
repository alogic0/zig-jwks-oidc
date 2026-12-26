//! Generic OAuth2 Authorization Code + PKCE (S256) + OpenID Connect ID-token client.
const std = @import("std");
const jwks = @import("jwks.zig");

pub const default_scope = "openid email";
pub const default_nonce_purpose = "oidc-id-token-nonce";
pub const google_nonce_purpose = "google-id-token-nonce";
pub const default_token_timeout_ms: u64 = 8_000;
pub const default_max_token_response_bytes: usize = 32 * 1024;
pub const default_clock_skew_seconds: i64 = jwks.default_clock_skew_seconds;

pub const Endpoints = struct {
    authorization: []const u8,
    token: []const u8,
    jwks: []const u8,
};

pub const google_issuers: []const []const u8 = &.{
    "https://accounts.google.com",
    "accounts.google.com",
};

pub fn googleEndpoints() Endpoints {
    return .{
        .authorization = "https://accounts.google.com/o/oauth2/v2/auth",
        .token = "https://oauth2.googleapis.com/token",
        .jwks = "https://www.googleapis.com/oauth2/v3/certs",
    };
}

pub const ConfigError = error{
    InvalidClientId,
    InvalidClientSecret,
    InvalidUrl,
    InvalidIssuer,
    InvalidScope,
    InvalidPrompt,
    InvalidNoncePurpose,
    InvalidJwksUrl,
    InvalidCachePolicy,
    InvalidClockSkew,
    InvalidLimit,
};

pub const Error = jwks.Error || error{
    InvalidState,
    InvalidCodeVerifier,
    InvalidAuthorizationCode,
    TokenExchangeFailed,
    TokenExchangeRejected,
    TokenExchangeTimeout,
    ResponseTooLarge,
    InvalidTokenResponse,
    InvalidNonce,
    InvalidSubject,
    InvalidEmail,
    EmailNotVerified,
};

pub const Config = struct {
    client_id: []const u8,
    client_secret: []const u8,
    redirect_uri: []const u8,
    endpoints: Endpoints,
    issuers: []const []const u8,
    scope: []const u8 = default_scope,
    prompt: ?[]const u8 = "select_account",
    nonce_purpose: []const u8 = default_nonce_purpose,
    require_email: bool = true,
    require_verified_email: bool = true,
    clock_skew_seconds: i64 = default_clock_skew_seconds,
    /// Strict `exp > now` by default for OIDC ID tokens; set > 0 to allow expiry skew.
    exp_clock_skew_seconds: i64 = 0,
    token_timeout_ms: u64 = default_token_timeout_ms,
    max_token_response_bytes: usize = default_max_token_response_bytes,
    jwks_cache_ttl_seconds: i64 = jwks.default_cache_ttl_seconds,
    jwks_max_stale_seconds: i64 = jwks.default_max_stale_seconds,
    jwks_forced_refresh_cooldown_seconds: i64 = jwks.default_forced_refresh_cooldown_seconds,
    jwks_request_timeout_ms: u64 = jwks.default_request_timeout_ms,
    jwks_max_bytes: usize = jwks.default_max_jwks_bytes,

    pub fn validate(self: Config) ConfigError!void {
        if (self.client_id.len == 0 or self.client_id.len > 256 or
            jwks.containsControl(self.client_id))
        {
            return error.InvalidClientId;
        }
        if (self.client_secret.len == 0 or self.client_secret.len > 1_024 or
            jwks.containsControl(self.client_secret))
        {
            return error.InvalidClientSecret;
        }
        try validateUrl(self.redirect_uri, false);
        try validateUrl(self.endpoints.authorization, false);
        try validateUrl(self.endpoints.token, false);
        try validateUrl(self.endpoints.jwks, false);

        if (self.issuers.len == 0) return error.InvalidIssuer;
        for (self.issuers) |issuer| {
            if (issuer.len == 0 or issuer.len > 2_048 or jwks.containsControl(issuer)) {
                return error.InvalidIssuer;
            }
        }
        if (self.scope.len == 0 or self.scope.len > 1_024 or jwks.containsControl(self.scope)) {
            return error.InvalidScope;
        }
        if (self.prompt) |prompt| {
            if (prompt.len == 0 or prompt.len > 128 or jwks.containsControl(prompt)) {
                return error.InvalidPrompt;
            }
        }
        if (self.nonce_purpose.len == 0 or self.nonce_purpose.len > 128 or
            jwks.containsControl(self.nonce_purpose))
        {
            return error.InvalidNoncePurpose;
        }
        if (self.clock_skew_seconds < 0 or self.clock_skew_seconds > 300 or
            self.exp_clock_skew_seconds < 0 or self.exp_clock_skew_seconds > 300)
        {
            return error.InvalidClockSkew;
        }
        if (self.token_timeout_ms < 100 or self.token_timeout_ms > 30_000 or
            self.max_token_response_bytes < 1_024 or
            self.max_token_response_bytes > 1024 * 1024)
        {
            return error.InvalidLimit;
        }
        try self.jwksConfig().validate();
    }

    fn jwksConfig(self: Config) jwks.Config {
        return .{
            .jwks_url = self.endpoints.jwks,
            .cache_ttl_seconds = self.jwks_cache_ttl_seconds,
            .max_stale_seconds = self.jwks_max_stale_seconds,
            .forced_refresh_cooldown_seconds = self.jwks_forced_refresh_cooldown_seconds,
            .request_timeout_ms = self.jwks_request_timeout_ms,
            .max_jwks_bytes = self.jwks_max_bytes,
        };
    }
};

pub const Identity = struct {
    issuer: []const u8,
    subject: []const u8,
    email: []const u8,
    email_verified: bool,

    pub fn deinit(self: *Identity, allocator: std.mem.Allocator) void {
        allocator.free(self.issuer);
        allocator.free(self.subject);
        allocator.free(self.email);
        self.* = undefined;
    }
};

const OwnedConfig = struct {
    client_id: []u8,
    client_secret: []u8,
    redirect_uri: []u8,
    authorization_endpoint: []u8,
    token_endpoint: []u8,
    issuers: [][]u8,
    scope: []u8,
    prompt: ?[]u8,
    nonce_purpose: []u8,
    require_email: bool,
    require_verified_email: bool,
    clock_skew_seconds: i64,
    exp_clock_skew_seconds: i64,
    token_timeout_ms: u64,
    max_token_response_bytes: usize,

    fn init(allocator: std.mem.Allocator, config: Config) (ConfigError || error{OutOfMemory})!OwnedConfig {
        try config.validate();

        const client_id = try allocator.dupe(u8, config.client_id);
        errdefer allocator.free(client_id);
        const client_secret = try allocator.dupe(u8, config.client_secret);
        errdefer allocator.free(client_secret);
        const redirect_uri = try allocator.dupe(u8, config.redirect_uri);
        errdefer allocator.free(redirect_uri);
        const authorization_endpoint = try allocator.dupe(u8, config.endpoints.authorization);
        errdefer allocator.free(authorization_endpoint);
        const token_endpoint = try allocator.dupe(u8, config.endpoints.token);
        errdefer allocator.free(token_endpoint);
        const scope = try allocator.dupe(u8, config.scope);
        errdefer allocator.free(scope);
        const prompt = if (config.prompt) |value| try allocator.dupe(u8, value) else null;
        errdefer if (prompt) |value| allocator.free(value);
        const nonce_purpose = try allocator.dupe(u8, config.nonce_purpose);
        errdefer allocator.free(nonce_purpose);

        const issuers = try allocator.alloc([]u8, config.issuers.len);
        var duped_count: usize = 0;
        errdefer {
            for (issuers[0..duped_count]) |item| allocator.free(item);
            allocator.free(issuers);
        }
        for (config.issuers, 0..) |issuer, index| {
            issuers[index] = try allocator.dupe(u8, issuer);
            duped_count += 1;
        }

        return .{
            .client_id = client_id,
            .client_secret = client_secret,
            .redirect_uri = redirect_uri,
            .authorization_endpoint = authorization_endpoint,
            .token_endpoint = token_endpoint,
            .issuers = issuers,
            .scope = scope,
            .prompt = prompt,
            .nonce_purpose = nonce_purpose,
            .require_email = config.require_email,
            .require_verified_email = config.require_verified_email,
            .clock_skew_seconds = config.clock_skew_seconds,
            .exp_clock_skew_seconds = config.exp_clock_skew_seconds,
            .token_timeout_ms = config.token_timeout_ms,
            .max_token_response_bytes = config.max_token_response_bytes,
        };
    }

    fn deinit(self: *OwnedConfig, allocator: std.mem.Allocator) void {
        allocator.free(self.client_id);
        allocator.free(self.client_secret);
        allocator.free(self.redirect_uri);
        allocator.free(self.authorization_endpoint);
        allocator.free(self.token_endpoint);
        for (self.issuers) |item| allocator.free(item);
        allocator.free(self.issuers);
        allocator.free(self.scope);
        if (self.prompt) |value| allocator.free(value);
        allocator.free(self.nonce_purpose);
        self.* = undefined;
    }

    fn issuerSlices(self: *const OwnedConfig) []const []const u8 {
        return self.issuers;
    }
};

pub const OidcClient = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    config: OwnedConfig,
    jwks_verifier: jwks.JwksVerifier,

    /// Initializes an OIDC client with lazy JWKS fetching (no network I/O during init).
    pub fn initLazy(
        allocator: std.mem.Allocator,
        io: std.Io,
        config: Config,
    ) (ConfigError || error{OutOfMemory})!OidcClient {
        var owned = try OwnedConfig.init(allocator, config);
        errdefer owned.deinit(allocator);
        const verifier = try jwks.JwksVerifier.initLazy(allocator, io, config.jwksConfig());
        return .{
            .allocator = allocator,
            .io = io,
            .config = owned,
            .jwks_verifier = verifier,
        };
    }

    /// Initializes an OIDC client and immediately fetches the remote JWKS document.
    pub fn initRemote(
        allocator: std.mem.Allocator,
        io: std.Io,
        config: Config,
    ) (ConfigError || jwks.Error)!OidcClient {
        var owned = try OwnedConfig.init(allocator, config);
        errdefer owned.deinit(allocator);
        const verifier = try jwks.JwksVerifier.initRemote(allocator, io, config.jwksConfig());
        return .{
            .allocator = allocator,
            .io = io,
            .config = owned,
            .jwks_verifier = verifier,
        };
    }

    /// Initializes an OIDC client with a static pre-loaded JWKS JSON document.
    pub fn initWithJwks(
        allocator: std.mem.Allocator,
        io: std.Io,
        config: Config,
        jwks_source: []const u8,
        fetched_at: i64,
    ) (ConfigError || jwks.Error)!OidcClient {
        var owned = try OwnedConfig.init(allocator, config);
        errdefer owned.deinit(allocator);
        const verifier = try jwks.JwksVerifier.initWithJwks(
            allocator,
            io,
            config.jwksConfig(),
            jwks_source,
            fetched_at,
        );
        return .{
            .allocator = allocator,
            .io = io,
            .config = owned,
            .jwks_verifier = verifier,
        };
    }

    pub fn deinit(self: *OidcClient) void {
        self.jwks_verifier.deinit();
        self.config.deinit(self.allocator);
        self.* = undefined;
    }

    /// Builds an OAuth2/OIDC authorization URL with PKCE S256 challenge and HMAC-derived nonce.
    /// Caller owns the returned slice.
    pub fn authorizationUrl(
        self: *const OidcClient,
        allocator: std.mem.Allocator,
        state: []const u8,
        verifier: []const u8,
    ) Error![]u8 {
        if (state.len == 0 or state.len > 512 or jwks.containsControl(state)) {
            return error.InvalidState;
        }
        if (!isValidPkceVerifier(verifier)) return error.InvalidCodeVerifier;

        const challenge = pkceChallenge(verifier);
        const expected_nonce = derivedNonce(self.config.nonce_purpose, verifier);

        if (self.config.prompt) |prompt| {
            return std.fmt.allocPrint(
                allocator,
                "{s}?client_id={f}&redirect_uri={f}&response_type=code&scope={f}" ++
                    "&state={f}&nonce={s}&code_challenge={s}&code_challenge_method=S256&prompt={f}",
                .{
                    self.config.authorization_endpoint,
                    escapedComponent(self.config.client_id),
                    escapedComponent(self.config.redirect_uri),
                    escapedComponent(self.config.scope),
                    escapedComponent(state),
                    &expected_nonce,
                    &challenge,
                    escapedComponent(prompt),
                },
            );
        }

        return std.fmt.allocPrint(
            allocator,
            "{s}?client_id={f}&redirect_uri={f}&response_type=code&scope={f}" ++
                "&state={f}&nonce={s}&code_challenge={s}&code_challenge_method=S256",
            .{
                self.config.authorization_endpoint,
                escapedComponent(self.config.client_id),
                escapedComponent(self.config.redirect_uri),
                escapedComponent(self.config.scope),
                escapedComponent(state),
                &expected_nonce,
                &challenge,
            },
        );
    }

    /// Exchanges an authorization code with the token endpoint using PKCE `code_verifier`,
    /// bounded response size, and timeout via `std.Io.Select`, then verifies the returned ID token.
    /// Caller owns the returned `Identity` (call `identity.deinit(allocator)` unless using an arena).
    pub fn exchangeCode(
        self: *OidcClient,
        allocator: std.mem.Allocator,
        code: []const u8,
        verifier: []const u8,
    ) Error!Identity {
        if (code.len == 0 or code.len > 4_096 or jwks.containsControl(code)) {
            return error.InvalidAuthorizationCode;
        }
        if (!isValidPkceVerifier(verifier)) return error.InvalidCodeVerifier;

        const body = try std.fmt.allocPrint(
            allocator,
            "grant_type=authorization_code&code={f}&client_id={f}&client_secret={f}" ++
                "&redirect_uri={f}&code_verifier={s}",
            .{
                escapedComponent(code),
                escapedComponent(self.config.client_id),
                escapedComponent(self.config.client_secret),
                escapedComponent(self.config.redirect_uri),
                verifier,
            },
        );
        defer allocator.free(body);

        const response = try self.fetchTokenWithTimeout(allocator, body);
        defer allocator.free(response);

        const TokenResponse = struct {
            id_token: []const u8,
        };
        const parsed = std.json.parseFromSlice(
            TokenResponse,
            allocator,
            response,
            .{ .ignore_unknown_fields = true },
        ) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidTokenResponse,
        };
        defer parsed.deinit();

        const expected_nonce = derivedNonce(self.config.nonce_purpose, verifier);
        return self.verifyIdTokenAt(
            allocator,
            parsed.value.id_token,
            &expected_nonce,
            jwks.nowSeconds(self.io),
        );
    }

    /// Verifies an OIDC ID token using the real clock.
    /// Caller owns the returned `Identity`.
    pub fn verifyIdToken(
        self: *OidcClient,
        allocator: std.mem.Allocator,
        raw_id_token: []const u8,
        expected_nonce: []const u8,
    ) Error!Identity {
        return self.verifyIdTokenAt(
            allocator,
            raw_id_token,
            expected_nonce,
            jwks.nowSeconds(self.io),
        );
    }

    /// Verifies an OIDC ID token at a caller-supplied Unix timestamp `now` (in seconds).
    /// Checks RS256 signature via `JwksVerifier`, issuer allowlist, `aud`/`azp`, `nonce`,
    /// `iat`/`exp`/`nbf`, `sub`, and `email`/`email_verified`.
    pub fn verifyIdTokenAt(
        self: *OidcClient,
        allocator: std.mem.Allocator,
        raw_id_token: []const u8,
        expected_nonce: []const u8,
        now: i64,
    ) Error!Identity {
        if (expected_nonce.len == 0 or jwks.containsControl(expected_nonce)) {
            return error.InvalidNonce;
        }

        var verified = try self.jwks_verifier.verifySignatureAt(
            raw_id_token,
            .{ .require_type = false },
            now,
        );
        defer verified.deinit();

        const claims_doc = try verified.parseClaimsObject(allocator);
        defer claims_doc.deinit();
        const obj = claims_doc.value.object;

        const registered = try jwks.validateRegisteredClaims(obj, now, .{
            .allowed_issuers = self.config.issuerSlices(),
            .expected_audience = self.config.client_id,
            .audience = .{
                .check_azp = true,
                .require_azp_when_multiple = true,
            },
            .time = .{
                .clock_skew_seconds = self.config.clock_skew_seconds,
                .exp_clock_skew_seconds = self.config.exp_clock_skew_seconds,
                .require_iat = true,
            },
        });

        const token_nonce = jwks.requiredString(obj, "nonce") orelse return error.InvalidNonce;
        if (!std.mem.eql(u8, token_nonce, expected_nonce)) return error.InvalidNonce;

        const subject = jwks.requiredString(obj, "sub") orelse return error.InvalidSubject;
        if (subject.len > 255) return error.InvalidSubject;
        for (subject) |ch| {
            if (ch < 33 or ch > 126) return error.InvalidSubject;
        }

        const email_verified: bool = if (obj.get("email_verified")) |verified_val| blk: {
            if (verified_val != .bool) return error.InvalidEmail;
            break :blk verified_val.bool;
        } else false;
        if (self.config.require_verified_email and !email_verified) {
            return error.EmailNotVerified;
        }

        var email_buf: [320]u8 = undefined;
        const normalized_email: []const u8 = if (obj.get("email")) |email_val| blk: {
            if (email_val != .string) return error.InvalidEmail;
            break :blk try normalizeEmail(email_val.string, &email_buf);
        } else blk: {
            if (self.config.require_email) return error.InvalidEmail;
            break :blk "";
        };

        const owned_issuer = try allocator.dupe(u8, registered.issuer);
        errdefer allocator.free(owned_issuer);
        const owned_subject = try allocator.dupe(u8, subject);
        errdefer allocator.free(owned_subject);
        const owned_email = try allocator.dupe(u8, normalized_email);

        return .{
            .issuer = owned_issuer,
            .subject = owned_subject,
            .email = owned_email,
            .email_verified = email_verified,
        };
    }

    fn fetchTokenWithTimeout(
        self: *const OidcClient,
        allocator: std.mem.Allocator,
        body: []u8,
    ) Error![]u8 {
        const Race = union(enum) {
            token: anyerror![]u8,
            timeout: void,
        };
        var buf: [2]Race = undefined;
        var race = std.Io.Select(Race).init(self.io, &buf);
        defer drainTokenRace(allocator, &race);

        race.concurrent(.token, fetchTokenOnce, .{
            allocator,
            self.io,
            self.config.token_endpoint,
            body,
            self.config.max_token_response_bytes,
        }) catch return error.TokenExchangeFailed;
        race.concurrent(.timeout, timeoutTask, .{
            self.io,
            self.config.token_timeout_ms,
        }) catch return error.TokenExchangeFailed;

        const first = race.await() catch return error.TokenExchangeFailed;
        return switch (first) {
            .token => |result| result catch |err| switch (err) {
                error.OutOfMemory => error.OutOfMemory,
                error.TokenExchangeRejected => error.TokenExchangeRejected,
                error.ResponseTooLarge => error.ResponseTooLarge,
                else => error.TokenExchangeFailed,
            },
            .timeout => error.TokenExchangeTimeout,
        };
    }
};

/// Generates a 256-bit cryptographically secure random token encoded as 64 lowercase hex characters.
pub fn randomToken(io: std.Io) ![64]u8 {
    var bytes: [32]u8 = undefined;
    try io.randomSecure(&bytes);
    return std.fmt.bytesToHex(bytes, .lower);
}

/// Computes the RFC 7636 PKCE `S256` code challenge (`BASE64URL-NO-PAD(SHA256(verifier))`).
pub fn pkceChallenge(verifier: []const u8) [43]u8 {
    var hash: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(verifier, &hash, .{});
    var encoded: [43]u8 = undefined;
    _ = std.base64.url_safe_no_pad.Encoder.encode(&encoded, &hash);
    return encoded;
}

/// Derives a domain-separated 256-bit hex OIDC `nonce` via `HMAC-SHA256(key=verifier, msg=purpose)`.
pub fn derivedNonce(purpose: []const u8, verifier: []const u8) [64]u8 {
    var mac: [32]u8 = undefined;
    std.crypto.auth.hmac.sha2.HmacSha256.create(&mac, purpose, verifier);
    return std.fmt.bytesToHex(mac, .lower);
}

/// Validates an OAuth2/OIDC endpoint or origin URL.
/// Requires `https://`, except `http://127.0.0.1` and `http://localhost` for local testing.
/// Rejects embedded credentials, query strings, fragments, and non-empty paths when `origin_only` is true.
pub fn validateUrl(source: []const u8, origin_only: bool) ConfigError!void {
    if (source.len == 0 or source.len > 2_048) return error.InvalidUrl;
    const uri = std.Uri.parse(source) catch return error.InvalidUrl;
    if (uri.host == null or uri.user != null or uri.password != null or
        (origin_only and !uri.path.isEmpty()) or
        uri.query != null or uri.fragment != null)
    {
        return error.InvalidUrl;
    }
    for (source) |ch| {
        if (!std.ascii.isAlphanumeric(ch) and std.mem.indexOfScalar(u8, "-.:/_", ch) == null) {
            return error.InvalidUrl;
        }
    }
    var buf: [256]u8 = undefined;
    const host = uri.host.?.toRaw(&buf) catch return error.InvalidUrl;
    if (host.len == 0) return error.InvalidUrl;
    if (std.mem.eql(u8, uri.scheme, "https")) return;
    if (!std.mem.eql(u8, uri.scheme, "http") or
        (!std.mem.eql(u8, host, "127.0.0.1") and !std.mem.eql(u8, host, "localhost")))
    {
        return error.InvalidUrl;
    }
}

/// Validates and lowercases an email address into `buffer`.
pub fn normalizeEmail(value: []const u8, buffer: *[320]u8) error{InvalidEmail}![]const u8 {
    const email = std.mem.trim(u8, value, " \t");
    if (email.len < 3 or email.len > buffer.len or std.mem.count(u8, email, "@") != 1 or
        email[0] == '@' or email[email.len - 1] == '@')
    {
        return error.InvalidEmail;
    }
    const domain = email[std.mem.indexOfScalar(u8, email, '@').? + 1 ..];
    if (std.mem.indexOfScalar(u8, domain, '.') == null or
        domain[0] == '.' or domain[domain.len - 1] == '.')
    {
        return error.InvalidEmail;
    }
    for (email) |ch| {
        if (ch < 33 or ch > 126) return error.InvalidEmail;
    }
    return std.ascii.lowerString(buffer, email);
}

fn isValidPkceVerifier(verifier: []const u8) bool {
    if (verifier.len < 43 or verifier.len > 128) return false;
    for (verifier) |ch| {
        if (!std.ascii.isAlphanumeric(ch) and
            ch != '-' and ch != '.' and ch != '_' and ch != '~')
        {
            return false;
        }
    }
    return true;
}

fn escapedComponent(raw: []const u8) std.fmt.Alt(std.Uri.Component, std.Uri.Component.formatEscaped) {
    return std.fmt.alt(std.Uri.Component{ .raw = raw }, .formatEscaped);
}

fn fetchTokenOnce(
    allocator: std.mem.Allocator,
    io: std.Io,
    url: []const u8,
    body: []u8,
    max_bytes: usize,
) ![]u8 {
    var client: std.http.Client = .{ .allocator = allocator, .io = io };
    defer client.deinit();
    var req = try client.request(.POST, try std.Uri.parse(url), .{
        .redirect_behavior = .unhandled,
        .keep_alive = false,
        .headers = .{
            .content_type = .{ .override = "application/x-www-form-urlencoded" },
            .accept_encoding = .omit,
        },
    });
    defer req.deinit();
    try req.sendBodyComplete(body);
    var res = try req.receiveHead(&.{});
    if (res.head.status != .ok or res.head.content_encoding != .identity) {
        return error.TokenExchangeRejected;
    }
    if (res.head.content_length) |length| {
        if (length > max_bytes) return error.ResponseTooLarge;
    }
    var buf: [4096]u8 = undefined;
    const limit = std.math.add(usize, max_bytes, 1) catch return error.ResponseTooLarge;
    const response_body = try res.reader(&buf).allocRemaining(allocator, .limited(limit));
    errdefer allocator.free(response_body);
    if (response_body.len > max_bytes) return error.ResponseTooLarge;
    return response_body;
}

fn timeoutTask(io: std.Io, milliseconds: u64) void {
    std.Io.sleep(io, .fromMilliseconds(@intCast(milliseconds)), .awake) catch {};
}

fn drainTokenRace(allocator: std.mem.Allocator, select: anytype) void {
    while (select.cancel()) |late| {
        switch (late) {
            .token => |result| allocator.free(result catch continue),
            .timeout => {},
        }
    }
}

test "PKCE S256 matches RFC 7636 Appendix B test vector and derivedNonce separates purposes" {
    // RFC 7636 Appendix B
    const verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    const expected_challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
    const actual_challenge = pkceChallenge(verifier);
    try std.testing.expectEqualStrings(expected_challenge, &actual_challenge);

    const n1 = derivedNonce(google_nonce_purpose, verifier);
    const n2 = derivedNonce(default_nonce_purpose, verifier);
    try std.testing.expect(!std.mem.eql(u8, &n1, &n2));

    const r1 = try randomToken(std.testing.io);
    const r2 = try randomToken(std.testing.io);
    try std.testing.expect(!std.mem.eql(u8, &r1, &r2));
    try std.testing.expect(isValidPkceVerifier(&r1));
}

test "validateUrl enforces HTTPS outside loopback and rejects credentials, query, and fragments" {
    try validateUrl("https://accounts.google.com/o/oauth2/v2/auth", false);
    try validateUrl("https://app.example.com", true);
    try validateUrl("http://127.0.0.1:8080/callback", false);
    try validateUrl("http://localhost:3000", true);

    for ([_][]const u8{
        "",
        "http://example.com/callback",
        "http://127.0.0.1.evil.test/callback",
        "https://user:pass@example.com/callback",
        "https://example.com/callback?a=1",
        "https://example.com/callback#frag",
        "ftp://example.com/callback",
    }) |bad| {
        try std.testing.expectError(error.InvalidUrl, validateUrl(bad, false));
    }
    try std.testing.expectError(
        error.InvalidUrl,
        validateUrl("https://app.example.com/path", true),
    );
}

test "authorizationUrl encodes scope, PKCE S256 challenge, and HMAC-derived nonce without leaks" {
    var client = try OidcClient.initWithJwks(
        std.testing.allocator,
        std.testing.io,
        .{
            .client_id = "web-client+1",
            .client_secret = "secret",
            .redirect_uri = "https://app.example.test/v1/auth/google/callback",
            .endpoints = googleEndpoints(),
            .issuers = google_issuers,
            .nonce_purpose = google_nonce_purpose,
        },
        jwks.testing.jwks,
        2_000_000_000,
    );
    defer client.deinit();

    const state = try randomToken(std.testing.io);
    const verifier = try randomToken(std.testing.io);
    const url = try client.authorizationUrl(std.testing.allocator, &state, &verifier);
    defer std.testing.allocator.free(url);

    const expected_challenge = pkceChallenge(&verifier);
    const expected_nonce = derivedNonce(google_nonce_purpose, &verifier);

    try std.testing.expect(std.mem.startsWith(u8, url, "https://accounts.google.com/o/oauth2/v2/auth?"));
    try std.testing.expect(std.mem.indexOf(u8, url, "client_id=web-client%2B1") != null);
    try std.testing.expect(std.mem.indexOf(u8, url, "scope=openid%20email") != null);
    try std.testing.expect(std.mem.indexOf(u8, url, "code_challenge_method=S256") != null);
    try std.testing.expect(std.mem.indexOf(u8, url, "prompt=select_account") != null);
    try std.testing.expect(std.mem.indexOf(u8, url, &expected_challenge) != null);
    try std.testing.expect(std.mem.indexOf(u8, url, &expected_nonce) != null);

    // Rejects short PKCE verifier and empty state
    try std.testing.expectError(
        error.InvalidCodeVerifier,
        client.authorizationUrl(std.testing.allocator, &state, "too-short"),
    );
    try std.testing.expectError(
        error.InvalidState,
        client.authorizationUrl(std.testing.allocator, "", &verifier),
    );

    // Omits prompt parameter when configured as null
    var no_prompt = try OidcClient.initWithJwks(
        std.testing.allocator,
        std.testing.io,
        .{
            .client_id = "web-client",
            .client_secret = "secret",
            .redirect_uri = "https://app.example.test/callback",
            .endpoints = googleEndpoints(),
            .issuers = google_issuers,
            .prompt = null,
        },
        jwks.testing.jwks,
        2_000_000_000,
    );
    defer no_prompt.deinit();
    const url_no_prompt = try no_prompt.authorizationUrl(std.testing.allocator, &state, &verifier);
    defer std.testing.allocator.free(url_no_prompt);
    try std.testing.expect(std.mem.indexOf(u8, url_no_prompt, "&prompt=") == null);
}

test "verifyIdToken supports multi-audience with azp and optional email mode" {
    const now: i64 = 2_000_000_000;
    var client = try OidcClient.initWithJwks(
        std.testing.allocator,
        std.testing.io,
        .{
            .client_id = "web-client",
            .client_secret = "fixture",
            .redirect_uri = "https://app.example.test/callback",
            .endpoints = googleEndpoints(),
            .issuers = google_issuers,
            .require_email = false,
            .require_verified_email = false,
        },
        jwks.testing.jwks,
        now,
    );
    defer client.deinit();

    // Multi-aud with matching azp and omitted email succeeds
    const multi_ok = try jwks.testing.makeSignedTokenWithHeader(
        std.testing.allocator,
        .{ .alg = "RS256", .kid = jwks.testing.default_kid },
        .{
            .iss = "https://accounts.google.com",
            .aud = &[_][]const u8{ "other-client", "web-client" },
            .azp = "web-client",
            .iat = now - 30,
            .exp = now + 600,
            .nonce = "nonce-1",
            .sub = "sub-multi",
        },
    );
    defer std.testing.allocator.free(multi_ok);
    var identity = try client.verifyIdTokenAt(std.testing.allocator, multi_ok, "nonce-1", now);
    defer identity.deinit(std.testing.allocator);
    try std.testing.expectEqualStrings("sub-multi", identity.subject);
    try std.testing.expectEqualStrings("", identity.email);
    try std.testing.expect(!identity.email_verified);

    // Multi-aud without azp is rejected per OIDC Core §3.1.3.7
    const multi_no_azp = try jwks.testing.makeSignedTokenWithHeader(
        std.testing.allocator,
        .{ .alg = "RS256", .kid = jwks.testing.default_kid },
        .{
            .iss = "https://accounts.google.com",
            .aud = &[_][]const u8{ "other-client", "web-client" },
            .iat = now - 30,
            .exp = now + 600,
            .nonce = "nonce-1",
            .sub = "sub-multi",
        },
    );
    defer std.testing.allocator.free(multi_no_azp);
    try std.testing.expectError(
        error.InvalidAudience,
        client.verifyIdTokenAt(std.testing.allocator, multi_no_azp, "nonce-1", now),
    );
}

test "verifyIdToken binds signature, issuer, audience, azp, time, nonce, sub, and verified email" {
    const now: i64 = 2_000_000_000;
    var client = try OidcClient.initWithJwks(
        std.testing.allocator,
        std.testing.io,
        .{
            .client_id = "web-client",
            .client_secret = "fixture",
            .redirect_uri = "https://app.example.test/callback",
            .endpoints = googleEndpoints(),
            .issuers = google_issuers,
        },
        jwks.testing.jwks,
        now,
    );
    defer client.deinit();

    const Case = enum {
        valid,
        issuer,
        audience,
        presenter,
        expired,
        future_iat,
        future_nbf,
        nonce,
        bad_sub,
        unverified,
        bad_email,
        signature,
    };

    for (std.enums.values(Case)) |case| {
        const claims = .{
            .iss = if (case == .issuer) @as([]const u8, "https://other.example") else "accounts.google.com",
            .aud = if (case == .audience) @as([]const u8, "other-client") else "web-client",
            .azp = if (case == .presenter) @as([]const u8, "other-client") else "web-client",
            .iat = if (case == .future_iat) now + 120 else now - 100,
            .exp = if (case == .expired) now else now + 3600,
            .nbf = if (case == .future_nbf) now + 120 else now - 100,
            .nonce = if (case == .nonce) @as([]const u8, "other-request") else "expected-nonce",
            .sub = if (case == .bad_sub) @as([]const u8, "bad sub") else "123456789012345678901",
            .email = if (case == .bad_email) @as([]const u8, "not-an-email") else "User@Example.test",
            .email_verified = case != .unverified,
        };
        const raw = try jwks.testing.makeSignedTokenWithHeader(
            std.testing.allocator,
            .{ .alg = "RS256", .kid = jwks.testing.default_kid },
            claims,
        );
        defer std.testing.allocator.free(raw);

        switch (case) {
            .valid => {
                var identity = try client.verifyIdTokenAt(
                    std.testing.allocator,
                    raw,
                    "expected-nonce",
                    now,
                );
                defer identity.deinit(std.testing.allocator);
                try std.testing.expectEqualStrings("accounts.google.com", identity.issuer);
                try std.testing.expectEqualStrings(claims.sub, identity.subject);
                try std.testing.expectEqualStrings("user@example.test", identity.email);
                try std.testing.expect(identity.email_verified);
            },
            .signature => {
                const tampered = try std.testing.allocator.dupe(u8, raw);
                defer std.testing.allocator.free(tampered);
                const idx = (std.mem.lastIndexOfScalar(u8, tampered, '.') orelse unreachable) + 1;
                tampered[idx] = if (tampered[idx] == 'A') 'B' else 'A';
                try std.testing.expectError(
                    error.InvalidToken,
                    client.verifyIdTokenAt(std.testing.allocator, tampered, "expected-nonce", now),
                );
            },
            .issuer => try std.testing.expectError(
                error.InvalidIssuer,
                client.verifyIdTokenAt(std.testing.allocator, raw, "expected-nonce", now),
            ),
            .audience, .presenter => try std.testing.expectError(
                error.InvalidAudience,
                client.verifyIdTokenAt(std.testing.allocator, raw, "expected-nonce", now),
            ),
            .expired => try std.testing.expectError(
                error.TokenExpired,
                client.verifyIdTokenAt(std.testing.allocator, raw, "expected-nonce", now),
            ),
            .future_iat, .future_nbf => try std.testing.expectError(
                error.TokenNotYetValid,
                client.verifyIdTokenAt(std.testing.allocator, raw, "expected-nonce", now),
            ),
            .nonce => try std.testing.expectError(
                error.InvalidNonce,
                client.verifyIdTokenAt(std.testing.allocator, raw, "expected-nonce", now),
            ),
            .bad_sub => try std.testing.expectError(
                error.InvalidSubject,
                client.verifyIdTokenAt(std.testing.allocator, raw, "expected-nonce", now),
            ),
            .unverified => try std.testing.expectError(
                error.EmailNotVerified,
                client.verifyIdTokenAt(std.testing.allocator, raw, "expected-nonce", now),
            ),
            .bad_email => try std.testing.expectError(
                error.InvalidEmail,
                client.verifyIdTokenAt(std.testing.allocator, raw, "expected-nonce", now),
            ),
        }
    }
}
