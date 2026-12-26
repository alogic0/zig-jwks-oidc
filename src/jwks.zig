//! Remote, lazy, and static JWKS RS256 signature verification with bounded
//! caching, stale-while-revalidate, cooldown-gated key rotation refresh, and
//! standard RFC 7519 / OIDC registered claim validation helpers.
const std = @import("std");
const jwt = @import("zig-jwt");
const http_transport = @import("http_transport.zig");

pub const default_cache_ttl_seconds: i64 = 10 * 60;
pub const default_max_stale_seconds: i64 = 60 * 60;
pub const default_forced_refresh_cooldown_seconds: i64 = 30;
pub const default_clock_skew_seconds: i64 = 60;
pub const default_request_timeout_ms: u64 = 5_000;
pub const default_max_jwks_bytes: usize = 64 * 1024;
pub const max_keys: usize = 16;
pub const max_token_bytes: usize = 16 * 1024;
pub const min_rsa_modulus_bytes: usize = 256;

pub const ConfigError = error{
    InvalidJwksUrl,
    InvalidCachePolicy,
    InvalidClockSkew,
    InvalidLimit,
};

pub const Config = struct {
    jwks_url: []const u8 = "",
    cache_ttl_seconds: i64 = default_cache_ttl_seconds,
    max_stale_seconds: i64 = default_max_stale_seconds,
    forced_refresh_cooldown_seconds: i64 = default_forced_refresh_cooldown_seconds,
    request_timeout_ms: u64 = default_request_timeout_ms,
    max_jwks_bytes: usize = default_max_jwks_bytes,
    /// Optional custom HTTP transport (non-owning; context must outlive the verifier).
    /// When null, uses bounded `std.http.Client` with `std.Io.Select` timeout enforcement.
    transport: ?http_transport.Transport = null,

    /// Validates configuration for remote or lazy JWKS fetching (requires `jwks_url`).
    pub fn validate(self: Config) ConfigError!void {
        if (self.jwks_url.len == 0 or self.jwks_url.len > 2_048 or containsControl(self.jwks_url)) {
            return error.InvalidJwksUrl;
        }
        try validateJwksUri(self.jwks_url);
        try self.validatePolicy();
    }

    /// Validates configuration for static JWKS verification (`jwks_url` may be empty).
    pub fn validateStatic(self: Config) ConfigError!void {
        if (self.jwks_url.len > 2_048 or containsControl(self.jwks_url)) {
            return error.InvalidJwksUrl;
        }
        try self.validatePolicy();
    }

    fn validatePolicy(self: Config) ConfigError!void {
        if (self.cache_ttl_seconds < 30 or self.cache_ttl_seconds > 24 * 60 * 60) {
            return error.InvalidCachePolicy;
        }
        if (self.max_stale_seconds < self.cache_ttl_seconds or
            self.max_stale_seconds > 7 * 24 * 60 * 60)
        {
            return error.InvalidCachePolicy;
        }
        if (self.forced_refresh_cooldown_seconds <= 0 or
            self.forced_refresh_cooldown_seconds > self.cache_ttl_seconds)
        {
            return error.InvalidCachePolicy;
        }
        if (self.request_timeout_ms < 100 or self.request_timeout_ms > 30_000 or
            self.max_jwks_bytes < 1_024 or self.max_jwks_bytes > 1024 * 1024)
        {
            return error.InvalidLimit;
        }
    }
};

pub const Error = error{
    OutOfMemory,
    MissingAuthorization,
    InvalidAuthorization,
    InvalidToken,
    UnsupportedAlgorithm,
    MissingKeyId,
    UnknownKey,
    InvalidIssuer,
    InvalidAudience,
    MissingTimeClaim,
    TokenNotYetValid,
    TokenExpired,
    KeySetUnavailable,
    InvalidKeySet,
};

pub const VerifyOptions = struct {
    /// When true, the JWT header must include `"typ": "JWT"`.
    /// When false, `"typ"` may be omitted, but if present must still equal `"JWT"`.
    require_type: bool = false,
};

pub const AudienceOptions = struct {
    /// When true, if `azp` is present it must be a string equal to `expected`.
    check_azp: bool = true,
    /// When true (OIDC Core §3.1.3.7), multi-element `aud` arrays require `azp`.
    require_azp_when_multiple: bool = true,
};

pub const TimeOptions = struct {
    clock_skew_seconds: i64 = default_clock_skew_seconds,
    /// Optional separate clock skew for `exp`. Defaults to `clock_skew_seconds` when null;
    /// set to `0` to enforce strict `exp > now`.
    exp_clock_skew_seconds: ?i64 = null,
    require_iat: bool = true,
    require_nbf: bool = false,

    pub fn validate(self: TimeOptions) ConfigError!void {
        if (self.clock_skew_seconds < 0 or self.clock_skew_seconds > 300) {
            return error.InvalidClockSkew;
        }
        if (self.exp_clock_skew_seconds) |exp_skew| {
            if (exp_skew < 0 or exp_skew > 300) return error.InvalidClockSkew;
        }
    }
};

pub const TimeClaims = struct {
    exp: i64,
    iat: ?i64,
    nbf: ?i64,
};

pub const RegisteredClaimsPolicy = struct {
    allowed_issuers: []const []const u8,
    expected_audience: []const u8,
    audience: AudienceOptions = .{},
    time: TimeOptions = .{},
};

pub const RegisteredClaims = struct {
    issuer: []const u8,
    time: TimeClaims,
};

pub const VerifiedToken = struct {
    token: jwt.Token,

    pub fn deinit(self: *VerifiedToken) void {
        self.token.deinit();
        self.* = undefined;
    }

    /// Returns the verified raw JSON claims payload. Valid until `deinit()`.
    pub fn rawClaims(self: *const VerifiedToken) []const u8 {
        return self.token.claims;
    }

    /// Returns the verified raw JSON header. Valid until `deinit()`.
    pub fn rawHeader(self: *const VerifiedToken) []const u8 {
        return self.token.header;
    }

    /// Parses the verified claims payload as a JSON object.
    pub fn parseClaimsObject(
        self: *const VerifiedToken,
        allocator: std.mem.Allocator,
    ) Error!std.json.Parsed(std.json.Value) {
        const parsed = std.json.parseFromSlice(
            std.json.Value,
            allocator,
            self.token.claims,
            .{},
        ) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidToken,
        };
        if (parsed.value != .object) {
            parsed.deinit();
            return error.InvalidToken;
        }
        return parsed;
    }

    /// Parses the verified claims payload into a caller-defined struct `T`.
    pub fn parseClaims(
        self: *const VerifiedToken,
        comptime T: type,
        allocator: std.mem.Allocator,
    ) Error!std.json.Parsed(T) {
        return std.json.parseFromSlice(
            T,
            allocator,
            self.token.claims,
            .{ .ignore_unknown_fields = true },
        ) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidToken,
        };
    }
};

const OwnedConfig = struct {
    jwks_url: []u8,
    cache_ttl_seconds: i64,
    max_stale_seconds: i64,
    forced_refresh_cooldown_seconds: i64,
    request_timeout_ms: u64,
    max_jwks_bytes: usize,
    transport: ?http_transport.Transport,

    fn init(allocator: std.mem.Allocator, config: Config, require_url: bool) (ConfigError || error{OutOfMemory})!OwnedConfig {
        if (require_url) {
            try config.validate();
        } else {
            try config.validateStatic();
        }
        const jwks_url = try allocator.dupe(u8, config.jwks_url);
        return .{
            .jwks_url = jwks_url,
            .cache_ttl_seconds = config.cache_ttl_seconds,
            .max_stale_seconds = config.max_stale_seconds,
            .forced_refresh_cooldown_seconds = config.forced_refresh_cooldown_seconds,
            .request_timeout_ms = config.request_timeout_ms,
            .max_jwks_bytes = config.max_jwks_bytes,
            .transport = config.transport,
        };
    }

    fn deinit(self: *OwnedConfig, allocator: std.mem.Allocator) void {
        allocator.free(self.jwks_url);
        self.* = undefined;
    }
};

const Key = struct {
    kid: []u8,
    public_key: jwt.crypto_rsa.PublicKey,
};

pub const KeySet = struct {
    allocator: std.mem.Allocator,
    keys: []Key,

    pub fn parse(allocator: std.mem.Allocator, source: []const u8) Error!KeySet {
        const Jwk = struct {
            kty: []const u8,
            kid: ?[]const u8 = null,
            use: ?[]const u8 = null,
            alg: ?[]const u8 = null,
            n: ?[]const u8 = null,
            e: ?[]const u8 = null,
        };
        const Document = struct {
            keys: []const Jwk,
        };

        const parsed = std.json.parseFromSlice(
            Document,
            allocator,
            source,
            .{ .ignore_unknown_fields = true },
        ) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidKeySet,
        };
        defer parsed.deinit();

        if (parsed.value.keys.len == 0 or parsed.value.keys.len > max_keys) {
            return error.InvalidKeySet;
        }

        var keys = try std.ArrayList(Key).initCapacity(allocator, parsed.value.keys.len);
        errdefer {
            for (keys.items) |key| allocator.free(key.kid);
            keys.deinit(allocator);
        }

        for (parsed.value.keys) |jwk| {
            if (!std.mem.eql(u8, jwk.kty, "RSA")) continue;
            if (jwk.use) |value| {
                if (!std.mem.eql(u8, value, "sig")) continue;
            }
            if (jwk.alg) |value| {
                if (!std.mem.eql(u8, value, "RS256")) continue;
            }
            const raw_kid = jwk.kid orelse return error.InvalidKeySet;
            if (!validKeyId(raw_kid)) return error.InvalidKeySet;
            for (keys.items) |existing| {
                if (std.mem.eql(u8, existing.kid, raw_kid)) return error.InvalidKeySet;
            }
            const modulus_encoded = jwk.n orelse return error.InvalidKeySet;
            const exponent_encoded = jwk.e orelse return error.InvalidKeySet;
            const modulus = decodeBase64Url(allocator, modulus_encoded) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.InvalidKeySet,
            };
            defer allocator.free(modulus);
            const exponent = decodeBase64Url(allocator, exponent_encoded) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.InvalidKeySet,
            };
            defer allocator.free(exponent);
            if (!std.mem.eql(u8, exponent, &.{ 0x01, 0x00, 0x01 })) {
                return error.InvalidKeySet;
            }
            const public_key = jwt.crypto_rsa.PublicKey.fromBytes(
                modulus,
                exponent,
            ) catch return error.InvalidKeySet;
            if (public_key.size() < min_rsa_modulus_bytes) {
                return error.InvalidKeySet;
            }
            const kid = try allocator.dupe(u8, raw_kid);
            errdefer allocator.free(kid);
            try keys.append(allocator, .{
                .kid = kid,
                .public_key = public_key,
            });
        }
        if (keys.items.len == 0) return error.InvalidKeySet;
        return .{
            .allocator = allocator,
            .keys = try keys.toOwnedSlice(allocator),
        };
    }

    pub fn deinit(self: *KeySet) void {
        for (self.keys) |key| self.allocator.free(key.kid);
        self.allocator.free(self.keys);
        self.* = undefined;
    }

    pub fn count(self: *const KeySet) usize {
        return self.keys.len;
    }

    fn find(self: *const KeySet, kid: []const u8) ?jwt.crypto_rsa.PublicKey {
        for (self.keys) |key| {
            if (std.mem.eql(u8, key.kid, kid)) return key.public_key;
        }
        return null;
    }
};

pub const JwksVerifier = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    http: std.http.Client,
    config: OwnedConfig,
    keys: KeySet,
    fetched_at: ?i64,
    last_refresh_attempt_at: ?i64,
    remote_refresh: bool,
    mutex: std.Io.Mutex = .init,

    /// Initializes a remote verifier without fetching JWKS until the first verification.
    pub fn initLazy(
        allocator: std.mem.Allocator,
        io: std.Io,
        config: Config,
    ) (ConfigError || error{OutOfMemory})!JwksVerifier {
        return .{
            .allocator = allocator,
            .io = io,
            .http = .{ .allocator = allocator, .io = io },
            .config = try OwnedConfig.init(allocator, config, true),
            .keys = .{ .allocator = allocator, .keys = &.{} },
            .fetched_at = null,
            .last_refresh_attempt_at = null,
            .remote_refresh = true,
        };
    }

    /// Initializes a remote verifier and immediately fetches and parses the JWKS document.
    pub fn initRemote(
        allocator: std.mem.Allocator,
        io: std.Io,
        config: Config,
    ) (ConfigError || Error)!JwksVerifier {
        var owned = try OwnedConfig.init(allocator, config, true);
        errdefer owned.deinit(allocator);
        var http: std.http.Client = .{ .allocator = allocator, .io = io };
        errdefer http.deinit();

        const source = fetchJwks(
            allocator,
            io,
            &http,
            owned.transport,
            owned.jwks_url,
            owned.request_timeout_ms,
            owned.max_jwks_bytes,
        ) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.KeySetUnavailable,
        };
        defer allocator.free(source);
        const keys = try KeySet.parse(allocator, source);
        return .{
            .allocator = allocator,
            .io = io,
            .http = http,
            .config = owned,
            .keys = keys,
            .fetched_at = nowSeconds(io),
            .last_refresh_attempt_at = null,
            .remote_refresh = true,
        };
    }

    /// Initializes a static verifier backed by a pre-loaded JWKS JSON document (no network refresh).
    pub fn initWithJwks(
        allocator: std.mem.Allocator,
        io: std.Io,
        config: Config,
        source: []const u8,
        fetched_at: i64,
    ) (ConfigError || Error)!JwksVerifier {
        var owned = try OwnedConfig.init(allocator, config, false);
        errdefer owned.deinit(allocator);
        const keys = try KeySet.parse(allocator, source);
        return .{
            .allocator = allocator,
            .io = io,
            .http = .{ .allocator = allocator, .io = io },
            .config = owned,
            .keys = keys,
            .fetched_at = fetched_at,
            .last_refresh_attempt_at = null,
            .remote_refresh = false,
        };
    }

    pub fn deinit(self: *JwksVerifier) void {
        self.keys.deinit();
        self.config.deinit(self.allocator);
        self.http.deinit();
        self.* = undefined;
    }

    pub fn keyCount(self: *JwksVerifier) usize {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        return self.keys.count();
    }

    /// Verifies the RS256 signature against this verifier's JWKS using the real clock.
    /// Consumers must validate their own issuer, audience, expiration, and domain claims.
    pub fn verifySignature(
        self: *JwksVerifier,
        token: []const u8,
        options: VerifyOptions,
    ) Error!VerifiedToken {
        return self.verifySignatureAt(token, options, nowSeconds(self.io));
    }

    /// Verifies the RS256 signature at a caller-supplied Unix timestamp `now` (in seconds).
    /// Handles TTL refresh, stale-while-revalidate, and cooldown-gated refresh on unknown `kid`.
    pub fn verifySignatureAt(
        self: *JwksVerifier,
        token: []const u8,
        options: VerifyOptions,
        now: i64,
    ) Error!VerifiedToken {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);

        if (self.remote_refresh) {
            const needs_refresh = if (self.fetched_at) |fetched|
                self.keys.keys.len == 0 or now -| fetched >= self.config.cache_ttl_seconds
            else
                true;

            if (needs_refresh) {
                if (self.cooldownElapsed(now)) {
                    self.last_refresh_attempt_at = now;
                    self.refresh(now) catch {};
                }
                const too_stale = if (self.fetched_at) |fetched|
                    self.keys.keys.len == 0 or now -| fetched > self.config.max_stale_seconds
                else
                    true;
                if (too_stale) {
                    return error.KeySetUnavailable;
                }
            }
        }

        return self.signedToken(token, options) catch |err| {
            if (err != error.UnknownKey or !self.remote_refresh) return err;
            if (!self.cooldownElapsed(now)) {
                return error.UnknownKey;
            }
            self.last_refresh_attempt_at = now;
            self.refresh(now) catch return error.KeySetUnavailable;
            return self.signedToken(token, options);
        };
    }

    /// Verifies the RS256 signature using only currently cached keys (never performs network I/O).
    pub fn verifyWithCurrentKeys(
        self: *JwksVerifier,
        token: []const u8,
        options: VerifyOptions,
    ) Error!VerifiedToken {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        return self.signedToken(token, options);
    }

    fn cooldownElapsed(self: *const JwksVerifier, now: i64) bool {
        const last = self.last_refresh_attempt_at orelse return true;
        return now -| last >= self.config.forced_refresh_cooldown_seconds;
    }

    fn refresh(self: *JwksVerifier, now: i64) Error!void {
        const source = fetchJwks(
            self.allocator,
            self.io,
            &self.http,
            self.config.transport,
            self.config.jwks_url,
            self.config.request_timeout_ms,
            self.config.max_jwks_bytes,
        ) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.KeySetUnavailable,
        };
        defer self.allocator.free(source);
        var replacement = try KeySet.parse(self.allocator, source);
        errdefer replacement.deinit();
        self.keys.deinit();
        self.keys = replacement;
        self.fetched_at = now;
    }

    fn signedToken(
        self: *JwksVerifier,
        token_string: []const u8,
        options: VerifyOptions,
    ) Error!VerifiedToken {
        if (token_string.len == 0 or token_string.len > max_token_bytes) {
            return error.InvalidToken;
        }
        const first_dot = std.mem.indexOfScalar(u8, token_string, '.') orelse
            return error.InvalidToken;
        const second_dot_rel = std.mem.indexOfScalar(u8, token_string[first_dot + 1 ..], '.') orelse
            return error.InvalidToken;
        const second_dot = first_dot + 1 + second_dot_rel;
        if (std.mem.indexOfScalar(u8, token_string[second_dot + 1 ..], '.') != null) {
            return error.InvalidToken;
        }
        if (first_dot == 0 or second_dot == first_dot + 1 or second_dot + 1 == token_string.len) {
            return error.InvalidToken;
        }

        var header = jwt.getTokenHeader(self.allocator, token_string) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidToken,
        };
        defer header.deinit();

        if (header.headers.value != .object) return error.InvalidToken;
        const header_obj = header.headers.value.object;
        if (header_obj.get("typ")) |typ_value| {
            if (typ_value != .string or !std.mem.eql(u8, typ_value.string, "JWT")) {
                return error.InvalidToken;
            }
        } else if (options.require_type) {
            return error.InvalidToken;
        }
        const alg_value = header_obj.get("alg") orelse return error.UnsupportedAlgorithm;
        if (alg_value != .string or !std.mem.eql(u8, alg_value.string, "RS256")) {
            return error.UnsupportedAlgorithm;
        }
        const kid_value = header_obj.get("kid") orelse return error.MissingKeyId;
        if (kid_value != .string or !validKeyId(kid_value.string)) {
            return error.MissingKeyId;
        }

        const public_key = self.keys.find(kid_value.string) orelse return error.UnknownKey;

        const method = jwt.SigningMethodRS256.init(self.allocator);
        const parsed = method.parse(token_string, public_key) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidToken,
        };
        return .{ .token = parsed };
    }
};

/// Extracts a raw bearer token from an HTTP `Authorization` header value.
pub fn extractBearerToken(authorization: ?[]const u8) Error![]const u8 {
    const value = authorization orelse return error.MissingAuthorization;
    const prefix = "Bearer ";
    if (!std.mem.startsWith(u8, value, prefix)) return error.InvalidAuthorization;
    const token = value[prefix.len..];
    if (token.len == 0 or std.mem.indexOfScalar(u8, token, ' ') != null or containsControl(token)) {
        return error.InvalidAuthorization;
    }
    return token;
}

/// Validates the `iss` claim against an allowlist of accepted issuers and returns the matched issuer.
pub fn validateIssuer(
    claims: std.json.ObjectMap,
    allowed_issuers: []const []const u8,
) Error![]const u8 {
    const issuer = requiredString(claims, "iss") orelse return error.InvalidIssuer;
    for (allowed_issuers) |allowed| {
        if (std.mem.eql(u8, issuer, allowed)) return issuer;
    }
    return error.InvalidIssuer;
}

/// Validates `aud` (string or string array) and optional `azp` against `expected`.
pub fn validateAudience(
    claims: std.json.ObjectMap,
    expected: []const u8,
    options: AudienceOptions,
) Error!void {
    return validateAudienceValue(claims.get("aud"), claims.get("azp"), expected, options);
}

/// Validates explicit `aud` and `azp` JSON values against `expected`.
pub fn validateAudienceValue(
    aud: ?std.json.Value,
    azp: ?std.json.Value,
    expected: []const u8,
    options: AudienceOptions,
) Error!void {
    const audience = aud orelse return error.InvalidAudience;

    var has_valid_azp = false;
    if (azp) |azp_value| {
        switch (azp_value) {
            .null => {},
            .string => |party| {
                if (options.check_azp and !std.mem.eql(u8, party, expected)) {
                    return error.InvalidAudience;
                }
                has_valid_azp = std.mem.eql(u8, party, expected);
            },
            else => {
                if (options.check_azp or options.require_azp_when_multiple) {
                    return error.InvalidAudience;
                }
            },
        }
    }

    switch (audience) {
        .string => |text| {
            if (!std.mem.eql(u8, text, expected)) return error.InvalidAudience;
        },
        .array => |items| {
            if (items.items.len == 0) return error.InvalidAudience;
            if (items.items.len > 1 and options.require_azp_when_multiple and !has_valid_azp) {
                return error.InvalidAudience;
            }
            var found = false;
            for (items.items) |entry| {
                if (entry != .string) return error.InvalidAudience;
                if (std.mem.eql(u8, entry.string, expected)) found = true;
            }
            if (!found) return error.InvalidAudience;
        },
        else => return error.InvalidAudience,
    }
}

/// Validates `exp`, `iat`, and `nbf` claims at Unix timestamp `now` (in seconds).
pub fn validateTimeClaims(
    claims: std.json.ObjectMap,
    now: i64,
    options: TimeOptions,
) Error!TimeClaims {
    const skew = @max(options.clock_skew_seconds, 0);
    const exp_skew = @max(options.exp_clock_skew_seconds orelse skew, 0);

    const exp_value = claims.get("exp") orelse return error.MissingTimeClaim;
    if (exp_value != .integer) return error.InvalidToken;
    const exp = exp_value.integer;

    var iat: ?i64 = null;
    if (claims.get("iat")) |iat_value| {
        if (iat_value != .integer) return error.InvalidToken;
        iat = iat_value.integer;
    } else if (options.require_iat) {
        return error.MissingTimeClaim;
    }

    if (iat) |issued_at| {
        if (exp <= issued_at) return error.InvalidToken;
    }
    if (exp <= now -| exp_skew) return error.TokenExpired;
    if (iat) |issued_at| {
        if (issued_at > now +| skew) return error.TokenNotYetValid;
    }

    var nbf: ?i64 = null;
    if (claims.get("nbf")) |nbf_value| {
        if (nbf_value != .null) {
            if (nbf_value != .integer) return error.InvalidToken;
            if (exp <= nbf_value.integer) return error.InvalidToken;
            if (nbf_value.integer > now +| skew) return error.TokenNotYetValid;
            nbf = nbf_value.integer;
        } else if (options.require_nbf) {
            return error.MissingTimeClaim;
        }
    } else if (options.require_nbf) {
        return error.MissingTimeClaim;
    }

    return .{
        .exp = exp,
        .iat = iat,
        .nbf = nbf,
    };
}

/// Validates `iss`, `aud`/`azp`, and `exp`/`iat`/`nbf` registered claims in a single call.
pub fn validateRegisteredClaims(
    claims: std.json.ObjectMap,
    now: i64,
    policy: RegisteredClaimsPolicy,
) Error!RegisteredClaims {
    const issuer = try validateIssuer(claims, policy.allowed_issuers);
    try validateAudience(claims, policy.expected_audience, policy.audience);
    const time = try validateTimeClaims(claims, now, policy.time);
    return .{
        .issuer = issuer,
        .time = time,
    };
}

pub fn requiredString(claims: std.json.ObjectMap, name: []const u8) ?[]const u8 {
    const value = claims.get(name) orelse return null;
    if (value != .string or value.string.len == 0) return null;
    return value.string;
}

pub fn requiredInteger(claims: std.json.ObjectMap, name: []const u8) ?i64 {
    const value = claims.get(name) orelse return null;
    if (value != .integer) return null;
    return value.integer;
}

pub fn validKeyId(value: []const u8) bool {
    if (value.len == 0 or value.len > 128) return false;
    for (value) |byte| {
        if (byte < 0x21 or byte > 0x7e) return false;
    }
    return true;
}

pub fn containsControl(value: []const u8) bool {
    for (value) |byte| {
        if (byte < 0x20 or byte == 0x7f) return true;
    }
    return false;
}

fn validateJwksUri(url: []const u8) ConfigError!void {
    const uri = std.Uri.parse(url) catch return error.InvalidJwksUrl;
    if (uri.host == null or uri.user != null or uri.password != null) {
        return error.InvalidJwksUrl;
    }
    if (!std.mem.eql(u8, uri.scheme, "https") and !std.mem.eql(u8, uri.scheme, "http")) {
        return error.InvalidJwksUrl;
    }
}

fn fetchJwks(
    allocator: std.mem.Allocator,
    io: std.Io,
    client: *std.http.Client,
    custom_transport: ?http_transport.Transport,
    url: []const u8,
    timeout_ms: u64,
    max_bytes: usize,
) ![]u8 {
    if (custom_transport) |transport| {
        try validateJwksUri(url);
        var response = try transport.send(transport.context, allocator, io, .{
            .method = .GET,
            .url = url,
            .headers = &.{},
            .body = null,
            .timeout_ms = timeout_ms,
            .max_response_bytes = max_bytes,
        });
        errdefer response.deinit(allocator);
        if (response.status != 200) return error.UnexpectedStatus;
        if (response.body.len > max_bytes) return error.ResponseTooLarge;
        return response.body;
    }
    const Race = union(enum) {
        fetch: anyerror![]u8,
        timeout: void,
    };
    var completed: [2]Race = undefined;
    var select = std.Io.Select(Race).init(io, &completed);
    defer drainFetchRace(allocator, &select);
    try select.concurrent(.fetch, fetchJwksOnce, .{ allocator, client, url, max_bytes });
    try select.concurrent(.timeout, timeoutTask, .{ io, timeout_ms });
    const first = try select.await();
    return switch (first) {
        .fetch => |result| result,
        .timeout => error.Timeout,
    };
}

fn fetchJwksOnce(
    allocator: std.mem.Allocator,
    client: *std.http.Client,
    url: []const u8,
    max_bytes: usize,
) ![]u8 {
    const uri = try std.Uri.parse(url);
    var request = try client.request(.GET, uri, .{
        .redirect_behavior = .unhandled,
        .keep_alive = false,
        .headers = .{ .accept_encoding = .omit },
    });
    defer request.deinit();
    try request.sendBodiless();
    var response = try request.receiveHead(&.{});
    if (response.head.status != .ok) return error.UnexpectedStatus;
    if (response.head.content_encoding != .identity) return error.UnsupportedContentEncoding;
    if (response.head.content_length) |length| {
        if (length > max_bytes) return error.ResponseTooLarge;
    }
    var transfer_buffer: [4096]u8 = undefined;
    const reader = response.reader(&transfer_buffer);
    const limit = std.math.add(usize, max_bytes, 1) catch return error.ResponseTooLarge;
    const body = try reader.allocRemaining(allocator, .limited(limit));
    errdefer allocator.free(body);
    if (body.len > max_bytes) return error.ResponseTooLarge;
    return body;
}

fn timeoutTask(io: std.Io, milliseconds: u64) void {
    std.Io.sleep(io, .fromMilliseconds(@intCast(milliseconds)), .awake) catch {};
}

fn drainFetchRace(allocator: std.mem.Allocator, select: anytype) void {
    while (select.cancel()) |late| {
        switch (late) {
            .fetch => |result| allocator.free(result catch continue),
            .timeout => {},
        }
    }
}

pub fn nowSeconds(io: std.Io) i64 {
    return @intCast(std.Io.Clock.real.now(io).toSeconds());
}

fn decodeBase64Url(allocator: std.mem.Allocator, source: []const u8) ![]u8 {
    const decoder = std.base64.url_safe_no_pad.Decoder;
    const size = try decoder.calcSizeForSlice(source);
    const decoded = try allocator.alloc(u8, size);
    errdefer allocator.free(decoded);
    try decoder.decode(decoded, source);
    return decoded;
}

const test_modulus_b64 =
    "4f5wg5l2hKsTeNem_V41fGnJm6gOdrj8ym3rFkEU_wT8RDtnSgFEZOQpHEgQ7JL38xUfU0Y3g6aYw9QT0hJ7mCpz9Er5qLaMXJwZxzHzAahlfA0icqabvJOMvQtzD6uQv6wPEyZtDTWiQi9AXwBpHssPnpYGIn20ZZuNlX2BrClciHhCPUIIZOQn_MmqTD31jSyjoQoV7MhhMTATKJx2XrHhR-1DcKJzQBSTAGnpYVaqpsARap-nwRipr3nUTuxyGohBTSmjJ2usSeQXHI3bODIRe1AuTyHceAbewn8b462yEWKARdpd9AjQW5SIVPfdsz5B6GlYQ5LdYKtznTuy7w";

const test_jwks =
    "{\"keys\":[{\"kty\":\"RSA\",\"kid\":\"test-rs256\",\"use\":\"sig\",\"alg\":\"RS256\",\"n\":\"" ++
    test_modulus_b64 ++
    "\",\"e\":\"AQAB\"}]}";

const test_private_key =
    "MIIEowIBAAKCAQEA4f5wg5l2hKsTeNem/V41fGnJm6gOdrj8ym3rFkEU/wT8RDtnSgFEZOQpHEgQ7JL38xUfU0Y3g6aYw9QT0hJ7mCpz9Er5qLaMXJwZxzHzAahlfA0icqabvJOMvQtzD6uQv6wPEyZtDTWiQi9AXwBpHssPnpYGIn20ZZuNlX2BrClciHhCPUIIZOQn/MmqTD31jSyjoQoV7MhhMTATKJx2XrHhR+1DcKJzQBSTAGnpYVaqpsARap+nwRipr3nUTuxyGohBTSmjJ2usSeQXHI3bODIRe1AuTyHceAbewn8b462yEWKARdpd9AjQW5SIVPfdsz5B6GlYQ5LdYKtznTuy7wIDAQABAoIBAQCwia1k7+2oZ2d3n6agCAbqIE1QXfCmh41ZqJHbOY3oRQG3X1wpcGH4Gk+O+zDVTV2JszdcOt7E5dAyMaomETAhRxB7hlIOnEN7WKm+dGNrKRvV0wDU5ReFMRHg31/Lnu8c+5BvGjZX+ky9POIhFFYJqwCRlopGSUIxmVj5rSgtzk3iWOQXr+ah1bjEXvlxDOWkHN6YfpV5ThdEKdBIPGEVqa63r9n2h+qazKrtiRqJqGnOrHzOECYbRFYhexsNFz7YT02xdfSHn7gMIvabDDP/Qp0PjE1jdouiMaFHYnLBbgvlnZW9yuVf/rpXTUq/njxIXMmvmEyyvSDnFcFikB8pAoGBAPF77hK4m3/rdGT7X8a/gwvZ2R121aBcdPwEaUhvj/36dx596zvYmEOjrWfZhF083/nYWE2kVquj2wjs+otCLfifEEgXcVPTnEOPO9Zg3uNSL0nNQghjFuD3iGLTUBCtM66oTe0jLSslHe8gLGEQqyMzHOzYxNqibxcOZIe8Qt0NAoGBAO+UI5+XWjWEgDmvyC3TrOSf/KCGjtu0TSv30ipv27bDLMrpvPmD/5lpptTFwcxvVhCs2b+chCjlghFSWFbBULBrfci2FtliClOVMYrlNBdUSJhf3aYSG2Doe6Bgt1n2CpNn/iu37Y3NfemZBJA7hNl4dYe+f+uzM87cdQ214+jrAoGAXA0XxX8ll2+ToOLJsaNTOvNB9h9Uc5qK5X5w+7G7O998BN2PC/MWp8H+2fVqpXgNENpNXttkRm1hk1dych86EunfdPuqsX+as44oCyJGFHVBnWpm33eWQw9YqANRI+pCJzP08I5WK3osnPiwshd+hR54yjgfYhBFNI7B95PmEQkCgYBzFSz7h1+s34Ycr8SvxsOBWxymG5zaCsUbPsL04aCgLScCHb9J+E86aVbbVFdglYa5Id7DPTL61ixhl7WZjujspeXZGSbmq0KcnckbmDgqkLECiOJW2NHP/j0McAkDLL4tysF8TLDO8gvuvzNC+WQ6drO2ThrypLVZQ+ryeBIPmwKBgEZxhqa0gVvHQG/7Od69KWj4eJP28kq13RhKay8JOoN0vPmspXJo1HY3CKuHRG+AP579dncdUnOMvfXOtkdM4vk0+hWASBQzM9xzVcztCa+koAugjVaLS9A+9uQoqEeVNTckxx0S2bYevRy7hGQmUJTyQm3j1zEUR5jpdbL83Fbq";

/// Test-only RSA-2048 JWKS fixture and RS256 token signing helpers for downstream tests.
/// Never use this embedded key pair in production.
pub const testing = struct {
    pub const default_kid: []const u8 = "test-rs256";
    pub const jwks: []const u8 = test_jwks;

    /// Builds a valid JWKS JSON document containing the test RSA-2048 public key with a custom `kid`.
    pub fn jwksWithKid(allocator: std.mem.Allocator, kid: []const u8) ![]u8 {
        return std.json.Stringify.valueAlloc(allocator, .{
            .keys = &.{.{
                .kty = "RSA",
                .kid = kid,
                .use = "sig",
                .alg = "RS256",
                .n = test_modulus_b64,
                .e = "AQAB",
            }},
        }, .{});
    }

    /// Signs `claims` with RS256 using the embedded test private key and default header (`typ: "JWT"`, `alg: "RS256"`, `kid: "test-rs256"`).
    pub fn makeSignedToken(allocator: std.mem.Allocator, claims: anytype) ![]const u8 {
        return makeSignedTokenWithHeader(allocator, .{
            .typ = "JWT",
            .alg = "RS256",
            .kid = default_kid,
        }, claims);
    }

    /// Signs `claims` with RS256 using the embedded test private key and a custom header struct.
    pub fn makeSignedTokenWithHeader(
        allocator: std.mem.Allocator,
        header: anytype,
        claims: anytype,
    ) ![]const u8 {
        const key_bytes = try jwt.utils.base64Decode(allocator, test_private_key);
        defer allocator.free(key_bytes);
        const secret_key = try jwt.crypto_rsa.SecretKey.fromDer(key_bytes);
        return jwt.SigningMethodRS256.init(allocator).signWithHeader(header, claims, secret_key);
    }
};

test "config validates JWKS URL, cache policy, and limits" {
    const valid: Config = .{
        .jwks_url = "https://issuer.example/.well-known/jwks.json",
    };
    try valid.validate();

    try std.testing.expectError(error.InvalidJwksUrl, (Config{}).validate());
    try (Config{}).validateStatic();
    try std.testing.expectError(
        error.InvalidJwksUrl,
        (Config{ .jwks_url = "https://issuer.example/\njwks" }).validate(),
    );
    try std.testing.expectError(
        error.InvalidJwksUrl,
        (Config{ .jwks_url = "ftp://issuer.example/jwks.json" }).validate(),
    );
    try std.testing.expectError(
        error.InvalidJwksUrl,
        (Config{ .jwks_url = "https://user:pass@issuer.example/jwks.json" }).validate(),
    );
    try std.testing.expectError(
        error.InvalidJwksUrl,
        (Config{ .jwks_url = "not-a-uri" }).validate(),
    );
    try std.testing.expectError(
        error.InvalidCachePolicy,
        (Config{ .jwks_url = valid.jwks_url, .cache_ttl_seconds = 10 }).validate(),
    );
    try std.testing.expectError(
        error.InvalidCachePolicy,
        (Config{
            .jwks_url = valid.jwks_url,
            .cache_ttl_seconds = 120,
            .max_stale_seconds = 60,
        }).validate(),
    );
    try std.testing.expectError(
        error.InvalidCachePolicy,
        (Config{
            .jwks_url = valid.jwks_url,
            .cache_ttl_seconds = 60,
            .forced_refresh_cooldown_seconds = 0,
        }).validate(),
    );
    try std.testing.expectError(
        error.InvalidLimit,
        (Config{ .jwks_url = valid.jwks_url, .request_timeout_ms = 50 }).validate(),
    );
    try std.testing.expectError(
        error.InvalidLimit,
        (Config{ .jwks_url = valid.jwks_url, .max_jwks_bytes = 512 }).validate(),
    );
    try std.testing.expectError(
        error.InvalidClockSkew,
        (TimeOptions{ .clock_skew_seconds = -1 }).validate(),
    );
    try std.testing.expectError(
        error.InvalidClockSkew,
        (TimeOptions{ .clock_skew_seconds = 301 }).validate(),
    );
}

test "verifies RS256 signatures and enforces typ, alg, kid, and tampering checks" {
    const now: i64 = 2_000_000_000;
    var verifier = try JwksVerifier.initWithJwks(
        std.testing.allocator,
        std.testing.io,
        .{},
        testing.jwks,
        now,
    );
    defer verifier.deinit();
    try std.testing.expectEqual(@as(usize, 1), verifier.keyCount());

    const claims = .{
        .iss = "https://issuer.example",
        .aud = "my-service",
        .sub = "user-123",
        .iat = now - 30,
        .exp = now + 3600,
    };

    const valid_token = try testing.makeSignedToken(std.testing.allocator, claims);
    defer std.testing.allocator.free(valid_token);
    var verified = try verifier.verifySignatureAt(valid_token, .{ .require_type = true }, now);
    defer verified.deinit();

    const parsed = try verified.parseClaimsObject(std.testing.allocator);
    defer parsed.deinit();
    const registered = try validateRegisteredClaims(parsed.value.object, now, .{
        .allowed_issuers = &.{"https://issuer.example"},
        .expected_audience = "my-service",
    });
    try std.testing.expectEqualStrings("https://issuer.example", registered.issuer);
    try std.testing.expectEqual(now + 3600, registered.time.exp);

    // Omitted typ: accepted when require_type = false, rejected when require_type = true
    const no_typ = try testing.makeSignedTokenWithHeader(
        std.testing.allocator,
        .{ .alg = "RS256", .kid = testing.default_kid },
        claims,
    );
    defer std.testing.allocator.free(no_typ);
    var verified_no_typ = try verifier.verifySignatureAt(no_typ, .{ .require_type = false }, now);
    verified_no_typ.deinit();
    try std.testing.expectError(
        error.InvalidToken,
        verifier.verifySignatureAt(no_typ, .{ .require_type = true }, now),
    );

    // Wrong typ
    const bad_typ = try testing.makeSignedTokenWithHeader(
        std.testing.allocator,
        .{ .typ = "at+jwt", .alg = "RS256", .kid = testing.default_kid },
        claims,
    );
    defer std.testing.allocator.free(bad_typ);
    try std.testing.expectError(
        error.InvalidToken,
        verifier.verifySignatureAt(bad_typ, .{ .require_type = false }, now),
    );

    // Wrong alg (HS256 and none)
    const wrong_alg = try testing.makeSignedTokenWithHeader(
        std.testing.allocator,
        .{ .typ = "JWT", .alg = "HS256", .kid = testing.default_kid },
        claims,
    );
    defer std.testing.allocator.free(wrong_alg);
    try std.testing.expectError(
        error.UnsupportedAlgorithm,
        verifier.verifySignatureAt(wrong_alg, .{ .require_type = true }, now),
    );

    const none_alg = try testing.makeSignedTokenWithHeader(
        std.testing.allocator,
        .{ .typ = "JWT", .alg = "none", .kid = testing.default_kid },
        claims,
    );
    defer std.testing.allocator.free(none_alg);
    try std.testing.expectError(
        error.UnsupportedAlgorithm,
        verifier.verifySignatureAt(none_alg, .{ .require_type = true }, now),
    );

    // Missing and invalid kid
    const missing_kid = try testing.makeSignedTokenWithHeader(
        std.testing.allocator,
        .{ .typ = "JWT", .alg = "RS256" },
        claims,
    );
    defer std.testing.allocator.free(missing_kid);
    try std.testing.expectError(
        error.MissingKeyId,
        verifier.verifySignatureAt(missing_kid, .{}, now),
    );

    const unknown_kid = try testing.makeSignedTokenWithHeader(
        std.testing.allocator,
        .{ .typ = "JWT", .alg = "RS256", .kid = "unknown-kid" },
        claims,
    );
    defer std.testing.allocator.free(unknown_kid);
    try std.testing.expectError(
        error.UnknownKey,
        verifier.verifySignatureAt(unknown_kid, .{}, now),
    );

    // Tampered signature
    const tampered = try std.testing.allocator.dupe(u8, valid_token);
    defer std.testing.allocator.free(tampered);
    tampered[tampered.len - 1] = if (tampered[tampered.len - 1] == 'A') 'B' else 'A';
    try std.testing.expectError(
        error.InvalidToken,
        verifier.verifySignatureAt(tampered, .{}, now),
    );

    // Malformed segment counts / empty segments
    for ([_][]const u8{ "", "a.b", "a.b.c.d", ".b.c", "a..c", "a.b." }) |malformed| {
        try std.testing.expectError(
            error.InvalidToken,
            verifier.verifySignatureAt(malformed, .{}, now),
        );
    }
}

test "KeySet.parse rejects duplicate kids, bad exponents, empty sets, and > max_keys" {
    const duplicate =
        "{\"keys\":[" ++
        "{\"kty\":\"RSA\",\"kid\":\"dup\",\"alg\":\"RS256\",\"n\":\"" ++ test_modulus_b64 ++ "\",\"e\":\"AQAB\"}," ++
        "{\"kty\":\"RSA\",\"kid\":\"dup\",\"alg\":\"RS256\",\"n\":\"" ++ test_modulus_b64 ++ "\",\"e\":\"AQAB\"}" ++
        "]}";
    try std.testing.expectError(error.InvalidKeySet, KeySet.parse(std.testing.allocator, duplicate));
    try std.testing.expectError(error.InvalidKeySet, KeySet.parse(std.testing.allocator, "{\"keys\":[]}"));

    // Weak exponent e=3 ("Aw")
    const weak_exp =
        "{\"keys\":[{\"kty\":\"RSA\",\"kid\":\"k1\",\"alg\":\"RS256\",\"n\":\"" ++
        test_modulus_b64 ++ "\",\"e\":\"Aw\"}]}";
    try std.testing.expectError(error.InvalidKeySet, KeySet.parse(std.testing.allocator, weak_exp));

    // > max_keys (17 keys)
    var many = std.ArrayList(u8).empty;
    defer many.deinit(std.testing.allocator);
    try many.appendSlice(std.testing.allocator, "{\"keys\":[");
    for (0..max_keys + 1) |idx| {
        if (idx > 0) try many.append(std.testing.allocator, ',');
        const entry = try std.fmt.allocPrint(
            std.testing.allocator,
            "{{\"kty\":\"RSA\",\"kid\":\"k{d}\",\"alg\":\"RS256\",\"n\":\"" ++ test_modulus_b64 ++ "\",\"e\":\"AQAB\"}}",
            .{idx},
        );
        defer std.testing.allocator.free(entry);
        try many.appendSlice(std.testing.allocator, entry);
    }
    try many.appendSlice(std.testing.allocator, "]}");
    try std.testing.expectError(error.InvalidKeySet, KeySet.parse(std.testing.allocator, many.items));

    // Skips non-RSA / non-sig / non-RS256 entries while accepting valid RS256 key
    const mixed =
        "{\"keys\":[" ++
        "{\"kty\":\"EC\",\"kid\":\"ec1\",\"alg\":\"ES256\"}," ++
        "{\"kty\":\"RSA\",\"kid\":\"enc1\",\"use\":\"enc\",\"n\":\"" ++ test_modulus_b64 ++ "\",\"e\":\"AQAB\"}," ++
        "{\"kty\":\"RSA\",\"kid\":\"rs256\",\"use\":\"sig\",\"alg\":\"RS256\",\"n\":\"" ++ test_modulus_b64 ++ "\",\"e\":\"AQAB\"}" ++
        "]}";
    var set = try KeySet.parse(std.testing.allocator, mixed);
    defer set.deinit();
    try std.testing.expectEqual(@as(usize, 1), set.count());

    // Rejects JWKS with no eligible RS256 signing keys
    const enc_only =
        "{\"keys\":[{\"kty\":\"RSA\",\"kid\":\"enc1\",\"use\":\"enc\",\"n\":\"" ++
        test_modulus_b64 ++ "\",\"e\":\"AQAB\"}]}";
    try std.testing.expectError(error.InvalidKeySet, KeySet.parse(std.testing.allocator, enc_only));

    // Rejects RSA modulus smaller than 2048 bits (128-byte = 1024-bit modulus)
    var small_mod_bytes: [128]u8 = @splat(0xab);
    small_mod_bytes[0] = 0x80;
    small_mod_bytes[127] = 0x01;
    var small_mod_b64: [std.base64.url_safe_no_pad.Encoder.calcSize(128)]u8 = undefined;
    const small_n = std.base64.url_safe_no_pad.Encoder.encode(&small_mod_b64, &small_mod_bytes);
    const small_key_jwks = try std.fmt.allocPrint(
        std.testing.allocator,
        "{{\"keys\":[{{\"kty\":\"RSA\",\"kid\":\"small\",\"use\":\"sig\",\"alg\":\"RS256\",\"n\":\"{s}\",\"e\":\"AQAB\"}}]}}",
        .{small_n},
    );
    defer std.testing.allocator.free(small_key_jwks);
    try std.testing.expectError(
        error.InvalidKeySet,
        KeySet.parse(std.testing.allocator, small_key_jwks),
    );
}

test "VerifiedToken parses typed custom claims and rejects non-object JSON" {
    const now: i64 = 2_000_000_000;
    var verifier = try JwksVerifier.initWithJwks(
        std.testing.allocator,
        std.testing.io,
        .{},
        testing.jwks,
        now,
    );
    defer verifier.deinit();

    const raw = try testing.makeSignedToken(std.testing.allocator, .{
        .iss = "https://issuer.example",
        .sub = "usr_42",
        .role = "member",
    });
    defer std.testing.allocator.free(raw);

    var verified = try verifier.verifyWithCurrentKeys(raw, .{ .require_type = true });
    defer verified.deinit();
    try std.testing.expect(verified.rawHeader().len > 0);
    try std.testing.expect(verified.rawClaims().len > 0);

    const Custom = struct {
        iss: []const u8,
        sub: []const u8,
        role: []const u8,
    };
    const parsed = try verified.parseClaims(Custom, std.testing.allocator);
    defer parsed.deinit();
    try std.testing.expectEqualStrings("https://issuer.example", parsed.value.iss);
    try std.testing.expectEqualStrings("usr_42", parsed.value.sub);
    try std.testing.expectEqualStrings("member", parsed.value.role);
}

test "registered claim helpers validate aud arrays, azp, time claims, and bearer headers" {
    const now: i64 = 2_000_000_000;

    // Multi-audience with matching azp succeeds; missing or mismatched azp fails when required
    {
        const doc = try std.json.parseFromSlice(
            std.json.Value,
            std.testing.allocator,
            "{\"iss\":\"https://a.example\",\"aud\":[\"other\",\"client-1\"],\"azp\":\"client-1\",\"iat\":1999999950,\"exp\":2000003600,\"nbf\":1999999950}",
            .{},
        );
        defer doc.deinit();
        const reg = try validateRegisteredClaims(doc.value.object, now, .{
            .allowed_issuers = &.{ "https://a.example", "https://b.example" },
            .expected_audience = "client-1",
        });
        try std.testing.expectEqualStrings("https://a.example", reg.issuer);
        try std.testing.expectEqual(@as(?i64, 1999999950), reg.time.nbf);
    }

    {
        const no_azp = try std.json.parseFromSlice(
            std.json.Value,
            std.testing.allocator,
            "{\"aud\":[\"other\",\"client-1\"]}",
            .{},
        );
        defer no_azp.deinit();
        try std.testing.expectError(
            error.InvalidAudience,
            validateAudience(no_azp.value.object, "client-1", .{}),
        );
        // Allowed when require_azp_when_multiple is disabled
        try validateAudience(no_azp.value.object, "client-1", .{
            .check_azp = false,
            .require_azp_when_multiple = false,
        });
    }

    {
        const bad_azp = try std.json.parseFromSlice(
            std.json.Value,
            std.testing.allocator,
            "{\"aud\":\"client-1\",\"azp\":\"other-client\"}",
            .{},
        );
        defer bad_azp.deinit();
        try std.testing.expectError(
            error.InvalidAudience,
            validateAudience(bad_azp.value.object, "client-1", .{}),
        );
    }

    // Time claims: strict exp vs skewed exp, future iat, future nbf, exp <= iat
    {
        const at_boundary = try std.json.parseFromSlice(
            std.json.Value,
            std.testing.allocator,
            "{\"iat\":1999999900,\"exp\":2000000000}",
            .{},
        );
        defer at_boundary.deinit();
        // With exp_clock_skew_seconds = 0, exp == now is expired
        try std.testing.expectError(
            error.TokenExpired,
            validateTimeClaims(at_boundary.value.object, now, .{ .exp_clock_skew_seconds = 0 }),
        );
        // With default 60s skew, exp == now is still within skew
        _ = try validateTimeClaims(at_boundary.value.object, now, .{});
    }

    {
        const future_nbf = try std.json.parseFromSlice(
            std.json.Value,
            std.testing.allocator,
            "{\"iat\":1999999900,\"nbf\":2000000120,\"exp\":2000003600}",
            .{},
        );
        defer future_nbf.deinit();
        try std.testing.expectError(
            error.TokenNotYetValid,
            validateTimeClaims(future_nbf.value.object, now, .{}),
        );
    }

    {
        const inverted = try std.json.parseFromSlice(
            std.json.Value,
            std.testing.allocator,
            "{\"iat\":2000000010,\"exp\":2000000010}",
            .{},
        );
        defer inverted.deinit();
        try std.testing.expectError(
            error.InvalidToken,
            validateTimeClaims(inverted.value.object, now, .{}),
        );
    }

    // Bearer header parsing
    try std.testing.expectError(error.MissingAuthorization, extractBearerToken(null));
    try std.testing.expectError(error.InvalidAuthorization, extractBearerToken("Basic abc"));
    try std.testing.expectError(error.InvalidAuthorization, extractBearerToken("Bearer "));
    try std.testing.expectError(error.InvalidAuthorization, extractBearerToken("Bearer a b"));
    try std.testing.expectError(error.InvalidAuthorization, extractBearerToken("Bearer a\r\nb"));
    try std.testing.expectEqualStrings("tok.en.sig", try extractBearerToken("Bearer tok.en.sig"));
}
