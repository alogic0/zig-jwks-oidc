//! Generic OAuth2 Authorization Code + PKCE (S256) + OpenID Connect ID-token client.
const std = @import("std");
const jwks = @import("jwks.zig");
const http_transport = @import("http_transport.zig");

pub const default_scope = "openid email";
pub const default_nonce_purpose = "oidc-id-token-nonce";
pub const google_nonce_purpose = "google-id-token-nonce";
pub const microsoft_nonce_purpose = "microsoft-id-token-nonce";
pub const default_token_timeout_ms: u64 = 8_000;
pub const default_max_token_response_bytes: usize = 32 * 1024;
pub const default_clock_skew_seconds: i64 = jwks.default_clock_skew_seconds;

pub const Endpoints = struct {
    authorization: []const u8,
    token: []const u8,
    jwks: []const u8,
};

pub const OwnedEndpoints = struct {
    authorization: []u8,
    token: []u8,
    jwks: []u8,

    pub fn asEndpoints(self: OwnedEndpoints) Endpoints {
        return .{
            .authorization = self.authorization,
            .token = self.token,
            .jwks = self.jwks,
        };
    }

    pub fn deinit(self: *OwnedEndpoints, allocator: std.mem.Allocator) void {
        allocator.free(self.authorization);
        allocator.free(self.token);
        allocator.free(self.jwks);
        self.* = undefined;
    }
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

/// Returns Microsoft Entra ID (Azure AD / Outlook) `common` v2.0 OAuth2/OIDC endpoints.
pub fn microsoftEndpoints() Endpoints {
    return .{
        .authorization = "https://login.microsoftonline.com/common/oauth2/v2.0/authorize",
        .token = "https://login.microsoftonline.com/common/oauth2/v2.0/token",
        .jwks = "https://login.microsoftonline.com/common/discovery/v2.0/keys",
    };
}

/// Validates a Microsoft Entra ID tenant identifier (e.g. `common`, `organizations`,
/// `consumers`, a tenant GUID, or a verified domain name).
/// Allows ASCII alphanumeric characters, `-`, and `.` up to 128 bytes while rejecting
/// path separators, query/fragment/percent characters, `..`, leading/trailing `.`, and control bytes.
pub fn isValidMicrosoftTenant(tenant: []const u8) bool {
    if (tenant.len == 0 or tenant.len > 128) return false;
    if (tenant[0] == '.' or tenant[tenant.len - 1] == '.') return false;
    var prev_dot = false;
    for (tenant) |ch| {
        if (ch == '.') {
            if (prev_dot) return false;
            prev_dot = true;
        } else if (std.ascii.isAlphanumeric(ch) or ch == '-') {
            prev_dot = false;
        } else {
            return false;
        }
    }
    return true;
}

/// Builds tenant-specific Microsoft Entra ID v2.0 OAuth2/OIDC endpoints.
/// Caller owns the returned `OwnedEndpoints` and must call `deinit(allocator)`.
pub fn microsoftTenantEndpoints(
    allocator: std.mem.Allocator,
    tenant_id: []const u8,
) error{ InvalidTenant, OutOfMemory }!OwnedEndpoints {
    if (!isValidMicrosoftTenant(tenant_id)) return error.InvalidTenant;
    const authorization = try std.fmt.allocPrint(
        allocator,
        "https://login.microsoftonline.com/{s}/oauth2/v2.0/authorize",
        .{tenant_id},
    );
    errdefer allocator.free(authorization);
    const token = try std.fmt.allocPrint(
        allocator,
        "https://login.microsoftonline.com/{s}/oauth2/v2.0/token",
        .{tenant_id},
    );
    errdefer allocator.free(token);
    const jwks_url = try std.fmt.allocPrint(
        allocator,
        "https://login.microsoftonline.com/{s}/discovery/v2.0/keys",
        .{tenant_id},
    );
    return .{
        .authorization = authorization,
        .token = token,
        .jwks = jwks_url,
    };
}

/// Builds the tenant-specific Microsoft Entra ID v2.0 issuer string
/// (`https://login.microsoftonline.com/<tenant_id>/v2.0`).
/// Caller owns the returned slice.
pub fn microsoftTenantIssuer(
    allocator: std.mem.Allocator,
    tenant_id: []const u8,
) error{ InvalidTenant, OutOfMemory }![]u8 {
    if (!isValidMicrosoftTenant(tenant_id)) return error.InvalidTenant;
    return std.fmt.allocPrint(
        allocator,
        "https://login.microsoftonline.com/{s}/v2.0",
        .{tenant_id},
    );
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
    InvalidTenant,
};

pub const Error = jwks.Error || error{
    InvalidState,
    InvalidCodeVerifier,
    InvalidAuthorizationCode,
    InvalidRefreshToken,
    InvalidScope,
    InvalidPrompt,
    InvalidAccessType,
    InvalidLoginHint,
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
    /// Optional custom HTTP transport (non-owning; context must outlive the client).
    /// Applied to both OAuth2 token requests and internal JWKS fetches.
    transport: ?http_transport.Transport = null,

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
            .transport = self.transport,
        };
    }
};

pub const AuthorizationUrlOptions = struct {
    scope: ?[]const u8 = null,
    access_type: ?[]const u8 = null,
    prompt: ?[]const u8 = null,
    login_hint: ?[]const u8 = null,
    include_nonce: bool = true,
};

pub const RefreshOptions = struct {
    scope: ?[]const u8 = null,
};

pub const TokenResponse = struct {
    access_token: []u8,
    token_type: []u8,
    expires_in: ?i64 = null,
    refresh_token: ?[]u8 = null,
    scope: ?[]u8 = null,
    id_token: ?[]u8 = null,

    pub fn deinit(self: *TokenResponse, allocator: std.mem.Allocator) void {
        allocator.free(self.access_token);
        allocator.free(self.token_type);
        if (self.refresh_token) |value| allocator.free(value);
        if (self.scope) |value| allocator.free(value);
        if (self.id_token) |value| allocator.free(value);
        self.* = undefined;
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

pub const CodeExchangeResult = struct {
    tokens: TokenResponse,
    identity: ?Identity = null,

    pub fn deinit(self: *CodeExchangeResult, allocator: std.mem.Allocator) void {
        self.tokens.deinit(allocator);
        if (self.identity) |*id| id.deinit(allocator);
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
    transport: ?http_transport.Transport,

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
            .transport = config.transport,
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
        return self.authorizationUrlWithOptions(allocator, state, verifier, .{});
    }

    /// Builds an OAuth2/OIDC authorization URL with PKCE S256 challenge and customizable
    /// query options (`scope`, `prompt`, `access_type`, `login_hint`, `include_nonce`).
    /// Caller owns the returned slice.
    pub fn authorizationUrlWithOptions(
        self: *const OidcClient,
        allocator: std.mem.Allocator,
        state: []const u8,
        code_verifier: []const u8,
        options: AuthorizationUrlOptions,
    ) Error![]u8 {
        if (state.len == 0 or state.len > 512 or jwks.containsControl(state)) {
            return error.InvalidState;
        }
        if (!isValidPkceVerifier(code_verifier)) return error.InvalidCodeVerifier;

        const scope = if (options.scope) |override| blk: {
            if (override.len == 0 or override.len > 1_024 or jwks.containsControl(override)) {
                return error.InvalidScope;
            }
            break :blk override;
        } else self.config.scope;

        const prompt: ?[]const u8 = if (options.prompt) |override| blk: {
            if (override.len == 0 or override.len > 128 or jwks.containsControl(override)) {
                return error.InvalidPrompt;
            }
            break :blk override;
        } else self.config.prompt;

        if (options.access_type) |access_type| {
            if (access_type.len == 0 or access_type.len > 64 or jwks.containsControl(access_type)) {
                return error.InvalidAccessType;
            }
        }
        if (options.login_hint) |login_hint| {
            if (login_hint.len == 0 or login_hint.len > 320 or jwks.containsControl(login_hint)) {
                return error.InvalidLoginHint;
            }
        }

        const challenge = pkceChallenge(code_verifier);
        var url = std.ArrayList(u8).empty;
        errdefer url.deinit(allocator);

        try url.print(
            allocator,
            "{s}?client_id={f}&redirect_uri={f}&response_type=code&scope={f}&state={f}",
            .{
                self.config.authorization_endpoint,
                escapedComponent(self.config.client_id),
                escapedComponent(self.config.redirect_uri),
                escapedComponent(scope),
                escapedComponent(state),
            },
        );
        if (options.include_nonce) {
            const expected_nonce = derivedNonce(self.config.nonce_purpose, code_verifier);
            try url.print(allocator, "&nonce={s}", .{&expected_nonce});
        }
        try url.print(allocator, "&code_challenge={s}&code_challenge_method=S256", .{&challenge});
        if (prompt) |value| {
            try url.print(allocator, "&prompt={f}", .{escapedComponent(value)});
        }
        if (options.access_type) |value| {
            try url.print(allocator, "&access_type={f}", .{escapedComponent(value)});
        }
        if (options.login_hint) |value| {
            try url.print(allocator, "&login_hint={f}", .{escapedComponent(value)});
        }

        return url.toOwnedSlice(allocator);
    }

    /// Exchanges an authorization code with the token endpoint using PKCE `code_verifier`,
    /// bounded response size, and timeout via `std.Io.Select` (or configured `transport`),
    /// returning the full OAuth2 `TokenResponse` and optionally verifying `id_token` into `identity`.
    /// Caller owns the returned `CodeExchangeResult` (call `result.deinit(allocator)`).
    pub fn exchangeCodeTokens(
        self: *OidcClient,
        allocator: std.mem.Allocator,
        code: []const u8,
        code_verifier: []const u8,
        verify_id_token: bool,
    ) Error!CodeExchangeResult {
        if (code.len == 0 or code.len > 4_096 or jwks.containsControl(code)) {
            return error.InvalidAuthorizationCode;
        }
        if (!isValidPkceVerifier(code_verifier)) return error.InvalidCodeVerifier;

        const body = try std.fmt.allocPrint(
            allocator,
            "grant_type=authorization_code&code={f}&client_id={f}&client_secret={f}" ++
                "&redirect_uri={f}&code_verifier={s}",
            .{
                escapedComponent(code),
                escapedComponent(self.config.client_id),
                escapedComponent(self.config.client_secret),
                escapedComponent(self.config.redirect_uri),
                code_verifier,
            },
        );
        defer allocator.free(body);

        const response = try self.postTokenEndpoint(allocator, body);
        defer allocator.free(response);

        var tokens = try parseTokenResponse(allocator, response, !verify_id_token);
        errdefer tokens.deinit(allocator);

        if (!verify_id_token) {
            return .{
                .tokens = tokens,
                .identity = null,
            };
        }

        const raw_id_token = tokens.id_token orelse return error.InvalidTokenResponse;
        const expected_nonce = derivedNonce(self.config.nonce_purpose, code_verifier);
        const identity = try self.verifyIdTokenAt(
            allocator,
            raw_id_token,
            &expected_nonce,
            jwks.nowSeconds(self.io),
        );
        return .{
            .tokens = tokens,
            .identity = identity,
        };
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
        var result = try self.exchangeCodeTokens(allocator, code, verifier, true);
        const identity = result.identity orelse {
            result.deinit(allocator);
            return error.InvalidTokenResponse;
        };
        result.tokens.deinit(allocator);
        return identity;
    }

    /// Refreshes an OAuth2 access token using a `refresh_token` grant against `endpoints.token`.
    /// Returns the parsed `TokenResponse` (including rotated `refresh_token` if returned by the provider).
    /// Caller owns the returned `TokenResponse` (call `tokens.deinit(allocator)`).
    pub fn refreshAccessToken(
        self: *const OidcClient,
        allocator: std.mem.Allocator,
        refresh_token: []const u8,
        options: RefreshOptions,
    ) Error!TokenResponse {
        if (refresh_token.len == 0 or refresh_token.len > 8_192 or jwks.containsControl(refresh_token)) {
            return error.InvalidRefreshToken;
        }
        if (options.scope) |scope| {
            if (scope.len == 0 or scope.len > 1_024 or jwks.containsControl(scope)) {
                return error.InvalidScope;
            }
        }

        var body = std.ArrayList(u8).empty;
        defer body.deinit(allocator);
        try body.print(
            allocator,
            "grant_type=refresh_token&refresh_token={f}&client_id={f}&client_secret={f}",
            .{
                escapedComponent(refresh_token),
                escapedComponent(self.config.client_id),
                escapedComponent(self.config.client_secret),
            },
        );
        if (options.scope) |scope| {
            try body.print(allocator, "&scope={f}", .{escapedComponent(scope)});
        }

        const response = try self.postTokenEndpoint(allocator, body.items);
        defer allocator.free(response);

        return parseTokenResponse(allocator, response, true);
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

    fn postTokenEndpoint(
        self: *const OidcClient,
        allocator: std.mem.Allocator,
        body: []u8,
    ) Error![]u8 {
        if (self.config.transport) |transport| {
            validateUrl(self.config.token_endpoint, false) catch return error.TokenExchangeFailed;
            const headers: []const std.http.Header = &.{
                .{ .name = "Content-Type", .value = "application/x-www-form-urlencoded" },
                .{ .name = "Accept", .value = "application/json" },
            };
            var response = transport.send(transport.context, allocator, self.io, .{
                .method = .POST,
                .url = self.config.token_endpoint,
                .headers = headers,
                .body = body,
                .timeout_ms = self.config.token_timeout_ms,
                .max_response_bytes = self.config.max_token_response_bytes,
            }) catch |err| return mapTransportError(err);
            errdefer response.deinit(allocator);
            if (response.status >= 400 and response.status < 500) {
                return error.TokenExchangeRejected;
            }
            if (response.status != 200) {
                return error.TokenExchangeFailed;
            }
            if (response.body.len > self.config.max_token_response_bytes) {
                return error.ResponseTooLarge;
            }
            return response.body;
        }
        return self.fetchTokenWithTimeout(allocator, body);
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

fn mapTransportError(err: anyerror) Error {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.Timeout, error.TimedOut, error.TokenExchangeTimeout => error.TokenExchangeTimeout,
        error.ResponseTooLarge => error.ResponseTooLarge,
        error.TokenExchangeRejected => error.TokenExchangeRejected,
        else => error.TokenExchangeFailed,
    };
}

fn parseTokenResponse(
    allocator: std.mem.Allocator,
    raw_json: []const u8,
    require_access_token: bool,
) Error!TokenResponse {
    const parsed = std.json.parseFromSlice(
        std.json.Value,
        allocator,
        raw_json,
        .{},
    ) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidTokenResponse,
    };
    defer parsed.deinit();
    if (parsed.value != .object) return error.InvalidTokenResponse;
    const obj = parsed.value.object;

    const raw_access_token = try parseOptionalTokenString(obj, "access_token", 16_384, false);
    if (require_access_token and raw_access_token == null) {
        return error.InvalidTokenResponse;
    }
    const raw_token_type = try parseOptionalTokenString(obj, "token_type", 64, false);
    const raw_refresh_token = try parseOptionalTokenString(obj, "refresh_token", 16_384, false);
    const raw_scope = try parseOptionalTokenString(obj, "scope", 4_096, true);
    const raw_id_token = try parseOptionalTokenString(obj, "id_token", jwks.max_token_bytes, false);

    var expires_in: ?i64 = null;
    if (obj.get("expires_in")) |val| {
        switch (val) {
            .null => {},
            .integer => |n| {
                if (n < 0) return error.InvalidTokenResponse;
                expires_in = n;
            },
            else => return error.InvalidTokenResponse,
        }
    }

    const access_token = try allocator.dupe(u8, raw_access_token orelse "");
    errdefer allocator.free(access_token);

    const default_token_type: []const u8 = if (raw_access_token != null) "Bearer" else "";
    const token_type = try allocator.dupe(u8, raw_token_type orelse default_token_type);
    errdefer allocator.free(token_type);

    const refresh_token = if (raw_refresh_token) |v| try allocator.dupe(u8, v) else null;
    errdefer if (refresh_token) |v| allocator.free(v);

    const scope = if (raw_scope) |v| try allocator.dupe(u8, v) else null;
    errdefer if (scope) |v| allocator.free(v);

    const id_token = if (raw_id_token) |v| try allocator.dupe(u8, v) else null;

    return .{
        .access_token = access_token,
        .token_type = token_type,
        .expires_in = expires_in,
        .refresh_token = refresh_token,
        .scope = scope,
        .id_token = id_token,
    };
}

fn parseOptionalTokenString(
    obj: std.json.ObjectMap,
    key: []const u8,
    max_len: usize,
    allow_empty: bool,
) Error!?[]const u8 {
    const value = obj.get(key) orelse return null;
    switch (value) {
        .null => return null,
        .string => |text| {
            if ((!allow_empty and text.len == 0) or text.len > max_len or jwks.containsControl(text)) {
                return error.InvalidTokenResponse;
            }
            return text;
        },
        else => return error.InvalidTokenResponse,
    }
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
    const status_code = @backingInt(res.head.status);
    if (status_code >= 400 and status_code < 500) {
        return error.TokenExchangeRejected;
    }
    if (res.head.status != .ok or res.head.content_encoding != .identity) {
        return error.TokenExchangeFailed;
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

test "authorizationUrlWithOptions supports custom scope, prompt, access_type, login_hint, and nonce toggle" {
    const allocator = std.testing.allocator;
    var client = try OidcClient.initWithJwks(
        allocator,
        std.testing.io,
        .{
            .client_id = "web-client",
            .client_secret = "secret",
            .redirect_uri = "https://app.example.test/callback",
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

    // Default options produce identical output to authorizationUrl
    const default_url = try client.authorizationUrl(allocator, &state, &verifier);
    defer allocator.free(default_url);
    const opt_default_url = try client.authorizationUrlWithOptions(allocator, &state, &verifier, .{});
    defer allocator.free(opt_default_url);
    try std.testing.expectEqualStrings(default_url, opt_default_url);

    // Custom options with nonce omitted (e.g. pure OAuth2 API flow)
    const custom_url = try client.authorizationUrlWithOptions(allocator, &state, &verifier, .{
        .scope = "https://www.googleapis.com/auth/calendar.events offline_access",
        .access_type = "offline",
        .prompt = "consent",
        .login_hint = "agent+1@agency.example",
        .include_nonce = false,
    });
    defer allocator.free(custom_url);

    const expected_challenge = pkceChallenge(&verifier);
    try std.testing.expect(std.mem.indexOf(u8, custom_url, "&nonce=") == null);
    try std.testing.expect(std.mem.indexOf(u8, custom_url, &expected_challenge) != null);
    try std.testing.expect(std.mem.indexOf(u8, custom_url, "code_challenge_method=S256") != null);
    try std.testing.expect(std.mem.indexOf(u8, custom_url, "&prompt=consent") != null);
    try std.testing.expect(std.mem.indexOf(u8, custom_url, "&access_type=offline") != null);
    try std.testing.expect(std.mem.indexOf(u8, custom_url, "&login_hint=agent%2B1%40agency.example") != null);
    try std.testing.expect(std.mem.indexOf(u8, custom_url, "calendar.events%20offline_access") != null);

    // Rejects invalid / empty / control-char options
    try std.testing.expectError(
        error.InvalidScope,
        client.authorizationUrlWithOptions(allocator, &state, &verifier, .{ .scope = "" }),
    );
    try std.testing.expectError(
        error.InvalidScope,
        client.authorizationUrlWithOptions(allocator, &state, &verifier, .{ .scope = "openid\r\n" }),
    );
    try std.testing.expectError(
        error.InvalidPrompt,
        client.authorizationUrlWithOptions(allocator, &state, &verifier, .{ .prompt = "" }),
    );
    try std.testing.expectError(
        error.InvalidPrompt,
        client.authorizationUrlWithOptions(allocator, &state, &verifier, .{ .prompt = "consent\n" }),
    );
    try std.testing.expectError(
        error.InvalidAccessType,
        client.authorizationUrlWithOptions(allocator, &state, &verifier, .{ .access_type = "" }),
    );
    try std.testing.expectError(
        error.InvalidAccessType,
        client.authorizationUrlWithOptions(allocator, &state, &verifier, .{ .access_type = "offline\x00" }),
    );
    try std.testing.expectError(
        error.InvalidLoginHint,
        client.authorizationUrlWithOptions(allocator, &state, &verifier, .{ .login_hint = "" }),
    );
    try std.testing.expectError(
        error.InvalidLoginHint,
        client.authorizationUrlWithOptions(allocator, &state, &verifier, .{ .login_hint = "a\nb@x.com" }),
    );
}

test "Microsoft Entra ID presets and tenant validation reject traversal and injection" {
    const allocator = std.testing.allocator;

    const common = microsoftEndpoints();
    try std.testing.expectEqualStrings(
        "https://login.microsoftonline.com/common/oauth2/v2.0/authorize",
        common.authorization,
    );
    try std.testing.expectEqualStrings(
        "https://login.microsoftonline.com/common/oauth2/v2.0/token",
        common.token,
    );
    try std.testing.expectEqualStrings(
        "https://login.microsoftonline.com/common/discovery/v2.0/keys",
        common.jwks,
    );
    try validateUrl(common.authorization, false);
    try validateUrl(common.token, false);
    try validateUrl(common.jwks, false);

    // Distinct nonce domain separation
    const n_google = derivedNonce(google_nonce_purpose, "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk");
    const n_ms = derivedNonce(microsoft_nonce_purpose, "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk");
    try std.testing.expect(!std.mem.eql(u8, &n_google, &n_ms));

    for ([_][]const u8{
        "common",
        "organizations",
        "consumers",
        "9188040d-6c67-4c5b-b112-36a304b66dad",
        "contoso.onmicrosoft.com",
    }) |valid_tenant| {
        try std.testing.expect(isValidMicrosoftTenant(valid_tenant));
    }

    const too_long: [129]u8 = @splat('a');
    for ([_][]const u8{
        "",
        &too_long,
        ".",
        "..",
        ".contoso.com",
        "contoso.com.",
        "contoso..com",
        "tenant/evil",
        "tenant\\evil",
        "tenant?foo=bar",
        "tenant#frag",
        "tenant%2fother",
        "tenant\nnewline",
        "tenant\r\ncrlf",
        "tenant space",
        "tenant@evil.com",
    }) |bad_tenant| {
        try std.testing.expect(!isValidMicrosoftTenant(bad_tenant));
        try std.testing.expectError(
            error.InvalidTenant,
            microsoftTenantEndpoints(allocator, bad_tenant),
        );
        try std.testing.expectError(
            error.InvalidTenant,
            microsoftTenantIssuer(allocator, bad_tenant),
        );
    }

    const tid = "9188040d-6c67-4c5b-b112-36a304b66dad";
    var owned = try microsoftTenantEndpoints(allocator, tid);
    defer owned.deinit(allocator);
    const endpoints = owned.asEndpoints();
    try std.testing.expectEqualStrings(
        "https://login.microsoftonline.com/9188040d-6c67-4c5b-b112-36a304b66dad/oauth2/v2.0/authorize",
        endpoints.authorization,
    );
    try std.testing.expectEqualStrings(
        "https://login.microsoftonline.com/9188040d-6c67-4c5b-b112-36a304b66dad/oauth2/v2.0/token",
        endpoints.token,
    );
    try std.testing.expectEqualStrings(
        "https://login.microsoftonline.com/9188040d-6c67-4c5b-b112-36a304b66dad/discovery/v2.0/keys",
        endpoints.jwks,
    );
    try validateUrl(endpoints.authorization, false);
    try validateUrl(endpoints.token, false);
    try validateUrl(endpoints.jwks, false);

    const issuer = try microsoftTenantIssuer(allocator, tid);
    defer allocator.free(issuer);
    try std.testing.expectEqualStrings(
        "https://login.microsoftonline.com/9188040d-6c67-4c5b-b112-36a304b66dad/v2.0",
        issuer,
    );
}
