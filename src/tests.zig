//! Loopback HTTP integration tests exercising the public `jwks_oidc` API:
//! remote/lazy JWKS caching, stale-while-revalidate, key rotation with cooldown,
//! response size/redirect/timeout enforcement, and full OAuth2 PKCE + OIDC token exchange.
const std = @import("std");
const jwks_oidc = @import("jwks_oidc");

const jwks = jwks_oidc.jwks;
const oidc = jwks_oidc.oidc;
const return_path = jwks_oidc.return_path;

const MockBehavior = struct {
    jwks_body: []const u8,
    jwks_status: std.http.Status = .ok,
    jwks_delay_ms: u64 = 0,
    jwks_redirect: ?[]const u8 = null,
    jwks_requests: std.atomic.Value(usize) = .init(0),

    token_status: std.http.Status = .ok,
    token_delay_ms: u64 = 0,
    token_override_body: ?[]const u8 = null,
    expected_code: []const u8 = "valid-code",
    expected_verifier: []const u8 = "",
    expected_nonce: []const u8 = "",
    expected_client_id: []const u8 = "fixture-client",
    expected_client_secret: []const u8 = "fixture-secret",
    token_requests: std.atomic.Value(usize) = .init(0),

    mutex: std.Io.Mutex = .init,
    stop: std.atomic.Value(bool) = .init(false),
};

const LoopbackServer = struct {
    io: std.Io,
    allocator: std.mem.Allocator,
    listener: std.Io.net.Server,
    port: u16,
    behavior: *MockBehavior,
    thread: std.Thread,

    fn start(allocator: std.mem.Allocator, io: std.Io, behavior: *MockBehavior) !*LoopbackServer {
        const addr = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
        const listener = try addr.listen(io, .{ .reuse_address = true });
        const port = listener.socket.address.getPort();
        const self = try allocator.create(LoopbackServer);
        self.* = .{
            .io = io,
            .allocator = allocator,
            .listener = listener,
            .port = port,
            .behavior = behavior,
            .thread = undefined,
        };
        self.thread = try std.Thread.spawn(.{}, serveLoop, .{self});
        return self;
    }

    fn shutdown(self: *LoopbackServer) void {
        self.behavior.stop.store(true, .release);
        // Poke the listener to wake accept() cleanly
        const addr = std.Io.net.IpAddress.parse("127.0.0.1", self.port) catch unreachable;
        if (addr.connect(self.io, .{ .mode = .stream })) |stream| {
            stream.close(self.io);
        } else |_| {}
        self.thread.join();
        self.listener.deinit(self.io);
        self.allocator.destroy(self);
    }

    fn serveLoop(self: *LoopbackServer) void {
        while (!self.behavior.stop.load(.acquire)) {
            const stream = self.listener.accept(self.io) catch break;
            defer stream.close(self.io);
            if (self.behavior.stop.load(.acquire)) break;
            self.handleConnection(stream) catch {};
        }
    }

    fn handleConnection(self: *LoopbackServer, stream: std.Io.net.Stream) !void {
        var rb: [8192]u8 = undefined;
        var wb: [8192]u8 = undefined;
        var reader = stream.reader(self.io, &rb);
        var writer = stream.writer(self.io, &wb);
        var server = std.http.Server.init(&reader.interface, &writer.interface);
        var req = try server.receiveHead();

        if (std.mem.eql(u8, req.head.target, "/keys")) {
            _ = self.behavior.jwks_requests.fetchAdd(1, .acq_rel);
            self.behavior.mutex.lockUncancelable(self.io);
            const body = self.behavior.jwks_body;
            const status = self.behavior.jwks_status;
            const delay_ms = self.behavior.jwks_delay_ms;
            const redirect = self.behavior.jwks_redirect;
            self.behavior.mutex.unlock(self.io);

            if (delay_ms > 0) {
                std.Io.sleep(self.io, .fromMilliseconds(@intCast(delay_ms)), .awake) catch {};
            }
            if (redirect) |location| {
                return req.respond("", .{
                    .status = .found,
                    .keep_alive = false,
                    .extra_headers = &.{.{ .name = "Location", .value = location }},
                });
            }
            return req.respond(body, .{
                .status = status,
                .keep_alive = false,
                .extra_headers = &.{.{ .name = "Content-Type", .value = "application/json" }},
            });
        }

        if (std.mem.eql(u8, req.head.target, "/token") and req.head.method == .POST) {
            _ = self.behavior.token_requests.fetchAdd(1, .acq_rel);
            var arena = std.heap.ArenaAllocator.init(self.allocator);
            defer arena.deinit();
            const a = arena.allocator();

            const raw_body = try (try req.readerExpectContinue(&.{})).allocRemaining(a, .limited(8192));

            self.behavior.mutex.lockUncancelable(self.io);
            const delay_ms = self.behavior.token_delay_ms;
            const status = self.behavior.token_status;
            const override_body = self.behavior.token_override_body;
            const expected_code = self.behavior.expected_code;
            const expected_verifier = self.behavior.expected_verifier;
            const expected_nonce = self.behavior.expected_nonce;
            const expected_client_id = self.behavior.expected_client_id;
            const expected_client_secret = self.behavior.expected_client_secret;
            self.behavior.mutex.unlock(self.io);

            if (delay_ms > 0) {
                std.Io.sleep(self.io, .fromMilliseconds(@intCast(delay_ms)), .awake) catch {};
            }
            if (override_body) |custom| {
                return req.respond(custom, .{ .status = status, .keep_alive = false });
            }
            if (status != .ok) {
                return req.respond("{\"error\":\"invalid_grant\"}", .{ .status = status, .keep_alive = false });
            }

            if (!std.mem.eql(u8, formParam(raw_body, "grant_type"), "authorization_code") or
                !std.mem.eql(u8, formParam(raw_body, "code"), expected_code) or
                !std.mem.eql(u8, formParam(raw_body, "client_id"), expected_client_id) or
                !std.mem.eql(u8, formParam(raw_body, "client_secret"), expected_client_secret) or
                !std.mem.eql(u8, formParam(raw_body, "code_verifier"), expected_verifier))
            {
                return req.respond("{\"error\":\"invalid_request\"}", .{ .status = .bad_request, .keep_alive = false });
            }

            const now = jwks.nowSeconds(self.io);
            const id_token = try jwks.testing.makeSignedTokenWithHeader(
                a,
                .{ .alg = "RS256", .kid = jwks.testing.default_kid },
                .{
                    .iss = "https://accounts.google.com",
                    .aud = expected_client_id,
                    .azp = expected_client_id,
                    .sub = "sub-loopback-42",
                    .email = "Loopback@Example.test",
                    .email_verified = true,
                    .nonce = expected_nonce,
                    .iat = now - 10,
                    .exp = now + 300,
                },
            );
            const payload = try std.json.Stringify.valueAlloc(a, .{ .id_token = id_token }, .{});
            return req.respond(payload, .{
                .status = .ok,
                .keep_alive = false,
                .extra_headers = &.{.{ .name = "Content-Type", .value = "application/json" }},
            });
        }

        return req.respond("not found", .{ .status = .not_found, .keep_alive = false });
    }
};

fn formParam(data: []const u8, key: []const u8) []const u8 {
    var pairs = std.mem.splitScalar(u8, data, '&');
    while (pairs.next()) |pair| {
        const eq = std.mem.indexOfScalar(u8, pair, '=') orelse continue;
        if (std.mem.eql(u8, pair[0..eq], key)) return pair[eq + 1 ..];
    }
    return "";
}

test "remote JWKS verifier handles lazy init, TTL, stale-while-revalidate, key rotation, and cooldown" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;

    var behavior: MockBehavior = .{ .jwks_body = jwks.testing.jwks };
    const server = try LoopbackServer.start(allocator, io, &behavior);
    defer server.shutdown();

    const jwks_url = try std.fmt.allocPrint(allocator, "http://127.0.0.1:{d}/keys", .{server.port});
    defer allocator.free(jwks_url);

    var verifier = try jwks.JwksVerifier.initLazy(allocator, io, .{
        .jwks_url = jwks_url,
        .cache_ttl_seconds = 60,
        .max_stale_seconds = 180,
        .forced_refresh_cooldown_seconds = 30,
        .request_timeout_ms = 2_000,
    });
    defer verifier.deinit();
    try std.testing.expectEqual(@as(usize, 0), behavior.jwks_requests.load(.acquire));

    const t0: i64 = 2_000_000_000;
    const tok_v1 = try jwks.testing.makeSignedToken(allocator, .{ .sub = "u1" });
    defer allocator.free(tok_v1);

    // 1. Lazy initial fetch on first verification
    var verified1 = try verifier.verifySignatureAt(tok_v1, .{ .require_type = true }, t0);
    verified1.deinit();
    try std.testing.expectEqual(@as(usize, 1), behavior.jwks_requests.load(.acquire));

    // 2. Cached hit within TTL does not refetch
    var verified2 = try verifier.verifySignatureAt(tok_v1, .{ .require_type = true }, t0 + 10);
    verified2.deinit();
    try std.testing.expectEqual(@as(usize, 1), behavior.jwks_requests.load(.acquire));

    // 3. Unknown kid inside forced-refresh cooldown does NOT trigger a network fetch
    const tok_rotated = try jwks.testing.makeSignedTokenWithHeader(
        allocator,
        .{ .typ = "JWT", .alg = "RS256", .kid = "rotated-rs256" },
        .{ .sub = "u2" },
    );
    defer allocator.free(tok_rotated);

    const rotated_jwks = try jwks.testing.jwksWithKid(allocator, "rotated-rs256");
    defer allocator.free(rotated_jwks);
    behavior.mutex.lockUncancelable(io);
    behavior.jwks_body = rotated_jwks;
    behavior.mutex.unlock(io);

    try std.testing.expectError(
        error.UnknownKey,
        verifier.verifySignatureAt(tok_rotated, .{ .require_type = true }, t0 + 15),
    );
    try std.testing.expectEqual(@as(usize, 1), behavior.jwks_requests.load(.acquire));

    // 4. Unknown kid after cooldown elapsed triggers forced refresh and verifies rotated key
    var verified_rotated = try verifier.verifySignatureAt(
        tok_rotated,
        .{ .require_type = true },
        t0 + 35,
    );
    verified_rotated.deinit();
    try std.testing.expectEqual(@as(usize, 2), behavior.jwks_requests.load(.acquire));

    // 5. Upstream serves corrupted JWKS past TTL: stale-while-revalidate preserves valid cached keys
    behavior.mutex.lockUncancelable(io);
    behavior.jwks_body = "{\"keys\":[]}";
    behavior.mutex.unlock(io);

    // At t0 + 100 (65s after last fetch at t0 + 35 -> past 60s TTL, within 180s max_stale)
    var stale_corrupt_ok = try verifier.verifySignatureAt(
        tok_rotated,
        .{ .require_type = true },
        t0 + 100,
    );
    stale_corrupt_ok.deinit();
    try std.testing.expectEqual(@as(usize, 3), behavior.jwks_requests.load(.acquire));

    // Cooldown prevents re-fetching within 30s (at t0 + 110) while still serving stale keys
    var stale_cooldown_ok = try verifier.verifySignatureAt(
        tok_rotated,
        .{ .require_type = true },
        t0 + 110,
    );
    stale_cooldown_ok.deinit();
    try std.testing.expectEqual(@as(usize, 3), behavior.jwks_requests.load(.acquire));

    // 6. Upstream goes 503 past max_stale_seconds (t0 + 35 + 181 = t0 + 216) -> KeySetUnavailable
    behavior.mutex.lockUncancelable(io);
    behavior.jwks_status = .service_unavailable;
    behavior.mutex.unlock(io);

    try std.testing.expectError(
        error.KeySetUnavailable,
        verifier.verifySignatureAt(tok_rotated, .{ .require_type = true }, t0 + 220),
    );
    try std.testing.expectEqual(@as(usize, 4), behavior.jwks_requests.load(.acquire));

    // 7. Lazy verifier against initially unavailable upstream respects cooldown
    var failing_lazy = try jwks.JwksVerifier.initLazy(allocator, io, .{
        .jwks_url = jwks_url,
        .cache_ttl_seconds = 60,
        .max_stale_seconds = 180,
        .forced_refresh_cooldown_seconds = 30,
    });
    defer failing_lazy.deinit();
    try std.testing.expectError(
        error.KeySetUnavailable,
        failing_lazy.verifySignatureAt(tok_v1, .{}, t0),
    );
    try std.testing.expectEqual(@as(usize, 5), behavior.jwks_requests.load(.acquire));
    // Inside cooldown: does not hammer upstream
    try std.testing.expectError(
        error.KeySetUnavailable,
        failing_lazy.verifySignatureAt(tok_v1, .{}, t0 + 10),
    );
    try std.testing.expectEqual(@as(usize, 5), behavior.jwks_requests.load(.acquire));
}

test "remote JWKS rejects redirects, oversized responses, and timeouts" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;

    // 1. Redirect rejected (redirect_behavior = .unhandled)
    {
        var behavior: MockBehavior = .{
            .jwks_body = jwks.testing.jwks,
            .jwks_redirect = "/other",
        };
        const server = try LoopbackServer.start(allocator, io, &behavior);
        defer server.shutdown();

        const url = try std.fmt.allocPrint(allocator, "http://127.0.0.1:{d}/keys", .{server.port});
        defer allocator.free(url);
        try std.testing.expectError(
            error.KeySetUnavailable,
            jwks.JwksVerifier.initRemote(allocator, io, .{ .jwks_url = url }),
        );
    }

    // 2. Oversized JWKS rejected (max_jwks_bytes = 1024)
    {
        const huge = try allocator.alloc(u8, 2048);
        defer allocator.free(huge);
        @memset(huge, ' ');
        var behavior: MockBehavior = .{ .jwks_body = huge };
        const server = try LoopbackServer.start(allocator, io, &behavior);
        defer server.shutdown();

        const url = try std.fmt.allocPrint(allocator, "http://127.0.0.1:{d}/keys", .{server.port});
        defer allocator.free(url);
        try std.testing.expectError(
            error.KeySetUnavailable,
            jwks.JwksVerifier.initRemote(allocator, io, .{
                .jwks_url = url,
                .max_jwks_bytes = 1_024,
            }),
        );
    }

    // 3. Slow JWKS times out via std.Io.Select without leaking
    {
        var behavior: MockBehavior = .{
            .jwks_body = jwks.testing.jwks,
            .jwks_delay_ms = 500,
        };
        const server = try LoopbackServer.start(allocator, io, &behavior);
        defer server.shutdown();

        const url = try std.fmt.allocPrint(allocator, "http://127.0.0.1:{d}/keys", .{server.port});
        defer allocator.free(url);
        try std.testing.expectError(
            error.KeySetUnavailable,
            jwks.JwksVerifier.initRemote(allocator, io, .{
                .jwks_url = url,
                .request_timeout_ms = 120,
            }),
        );
    }
}

test "OidcClient end-to-end loopback code exchange, timeout, and return_path policy" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;

    const state = try oidc.randomToken(io);
    const verifier_tok = try oidc.randomToken(io);
    const expected_nonce = oidc.derivedNonce(oidc.google_nonce_purpose, &verifier_tok);

    var behavior: MockBehavior = .{
        .jwks_body = jwks.testing.jwks,
        .expected_code = "auth-code-123",
        .expected_verifier = &verifier_tok,
        .expected_nonce = &expected_nonce,
    };
    const server = try LoopbackServer.start(allocator, io, &behavior);
    defer server.shutdown();

    const auth_url = try std.fmt.allocPrint(allocator, "http://127.0.0.1:{d}/authorize", .{server.port});
    defer allocator.free(auth_url);
    const token_url = try std.fmt.allocPrint(allocator, "http://127.0.0.1:{d}/token", .{server.port});
    defer allocator.free(token_url);
    const keys_url = try std.fmt.allocPrint(allocator, "http://127.0.0.1:{d}/keys", .{server.port});
    defer allocator.free(keys_url);

    var client = try oidc.OidcClient.initLazy(allocator, io, .{
        .client_id = "fixture-client",
        .client_secret = "fixture-secret",
        .redirect_uri = "http://127.0.0.1:9999/v1/auth/callback",
        .endpoints = .{
            .authorization = auth_url,
            .token = token_url,
            .jwks = keys_url,
        },
        .issuers = oidc.google_issuers,
        .nonce_purpose = oidc.google_nonce_purpose,
        .token_timeout_ms = 2_000,
    });
    defer client.deinit();

    const redirect_to_idp = try client.authorizationUrl(allocator, &state, &verifier_tok);
    defer allocator.free(redirect_to_idp);
    try std.testing.expect(std.mem.indexOf(u8, redirect_to_idp, &expected_nonce) != null);

    // Successful exchange + lazy JWKS fetch + ID token verification
    var identity = try client.exchangeCode(allocator, "auth-code-123", &verifier_tok);
    defer identity.deinit(allocator);
    try std.testing.expectEqualStrings("https://accounts.google.com", identity.issuer);
    try std.testing.expectEqualStrings("sub-loopback-42", identity.subject);
    try std.testing.expectEqualStrings("loopback@example.test", identity.email);
    try std.testing.expect(identity.email_verified);

    // Rejected authorization code
    try std.testing.expectError(
        error.TokenExchangeRejected,
        client.exchangeCode(allocator, "wrong-code", &verifier_tok),
    );

    // Mismatched nonce in ID token returned by token endpoint
    behavior.mutex.lockUncancelable(io);
    behavior.expected_nonce = "wrong-nonce";
    behavior.mutex.unlock(io);
    try std.testing.expectError(
        error.InvalidNonce,
        client.exchangeCode(allocator, "auth-code-123", &verifier_tok),
    );
    behavior.mutex.lockUncancelable(io);
    behavior.expected_nonce = &expected_nonce;
    behavior.mutex.unlock(io);

    // Invalid token endpoint JSON (missing id_token)
    behavior.mutex.lockUncancelable(io);
    behavior.token_override_body = "{\"access_token\":\"only\"}";
    behavior.mutex.unlock(io);
    try std.testing.expectError(
        error.InvalidTokenResponse,
        client.exchangeCode(allocator, "auth-code-123", &verifier_tok),
    );

    // Oversized token endpoint response rejected
    const oversized_token_resp = try allocator.alloc(u8, 40 * 1024);
    defer allocator.free(oversized_token_resp);
    @memset(oversized_token_resp, ' ');
    behavior.mutex.lockUncancelable(io);
    behavior.token_override_body = oversized_token_resp;
    behavior.mutex.unlock(io);
    try std.testing.expectError(
        error.ResponseTooLarge,
        client.exchangeCode(allocator, "auth-code-123", &verifier_tok),
    );
    behavior.mutex.lockUncancelable(io);
    behavior.token_override_body = null;
    behavior.mutex.unlock(io);

    // Timeout during token exchange
    var slow_client = try oidc.OidcClient.initLazy(allocator, io, .{
        .client_id = "fixture-client",
        .client_secret = "fixture-secret",
        .redirect_uri = "http://127.0.0.1:9999/v1/auth/callback",
        .endpoints = .{
            .authorization = auth_url,
            .token = token_url,
            .jwks = keys_url,
        },
        .issuers = oidc.google_issuers,
        .nonce_purpose = oidc.google_nonce_purpose,
        .token_timeout_ms = 120,
    });
    defer slow_client.deinit();

    behavior.mutex.lockUncancelable(io);
    behavior.token_delay_ms = 500;
    behavior.mutex.unlock(io);
    try std.testing.expectError(
        error.TokenExchangeTimeout,
        slow_client.exchangeCode(allocator, "auth-code-123", &verifier_tok),
    );

    // Safe post-login redirect policy check via public module
    const redirect_policy: return_path.Policy = .{
        .fallback = "/app",
        .exact_paths = &.{ "/app", "/billing" },
        .prefixes = &.{"/app/"},
    };
    try std.testing.expectEqualStrings("/app/jobs?page=2", redirect_policy.resolve("/app/jobs?page=2"));
    try std.testing.expectEqualStrings("/app", redirect_policy.resolve("//evil.test/app"));
}
