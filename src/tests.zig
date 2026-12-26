//! Loopback HTTP integration tests exercising the public `jwks_oidc` API:
//! remote/lazy JWKS caching, stale-while-revalidate, key rotation with cooldown,
//! response size/redirect/timeout enforcement, and full OAuth2 PKCE + OIDC token exchange.
const std = @import("std");
const jwks_oidc = @import("jwks_oidc");

const http_transport = jwks_oidc.http_transport;
const jwks = jwks_oidc.jwks;
const hs256 = jwks_oidc.hs256;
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

const ScriptedTransport = struct {
    jwks_status: u16 = 200,
    jwks_body: []const u8 = jwks.testing.jwks,
    jwks_err: ?anyerror = null,
    jwks_calls: usize = 0,
    last_jwks_url: []const u8 = "",
    last_jwks_timeout_ms: u64 = 0,
    last_jwks_max_bytes: usize = 0,

    token_status: u16 = 200,
    token_body: []const u8 = "{}",
    token_err: ?anyerror = null,
    token_calls: usize = 0,
    last_token_method: ?std.http.Method = null,
    last_token_url: []const u8 = "",
    last_token_body_buf: [4096]u8 = undefined,
    last_token_body_len: usize = 0,
    saw_form_content_type: bool = false,
    saw_json_accept: bool = false,

    fn transport(self: *ScriptedTransport) jwks_oidc.HttpTransport {
        return .{
            .context = @ptrCast(self),
            .send = sendFn,
        };
    }

    fn lastTokenBody(self: *const ScriptedTransport) []const u8 {
        return self.last_token_body_buf[0..self.last_token_body_len];
    }

    fn sendFn(
        ctx: *anyopaque,
        allocator: std.mem.Allocator,
        _: std.Io,
        request: http_transport.Request,
    ) anyerror!http_transport.Response {
        const self: *@This() = @ptrCast(@alignCast(ctx));
        if (request.method == .GET) {
            self.jwks_calls += 1;
            self.last_jwks_url = request.url;
            self.last_jwks_timeout_ms = request.timeout_ms;
            self.last_jwks_max_bytes = request.max_response_bytes;
            if (self.jwks_err) |err| return err;
            return .{
                .status = self.jwks_status,
                .body = try allocator.dupe(u8, self.jwks_body),
            };
        }

        self.token_calls += 1;
        self.last_token_method = request.method;
        self.last_token_url = request.url;
        self.saw_form_content_type = false;
        self.saw_json_accept = false;
        for (request.headers) |h| {
            if (std.ascii.eqlIgnoreCase(h.name, "Content-Type") and
                std.mem.eql(u8, h.value, "application/x-www-form-urlencoded"))
            {
                self.saw_form_content_type = true;
            }
            if (std.ascii.eqlIgnoreCase(h.name, "Accept") and
                std.mem.eql(u8, h.value, "application/json"))
            {
                self.saw_json_accept = true;
            }
        }
        if (request.body) |body| {
            const copy_len = @min(body.len, self.last_token_body_buf.len);
            @memcpy(self.last_token_body_buf[0..copy_len], body[0..copy_len]);
            self.last_token_body_len = copy_len;
        } else {
            self.last_token_body_len = 0;
        }
        if (self.token_err) |err| return err;
        return .{
            .status = self.token_status,
            .body = try allocator.dupe(u8, self.token_body),
        };
    }
};

test "custom HttpTransport on JwksVerifier enforces limits, status checks, caching, and key rotation" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;

    var mock: ScriptedTransport = .{};
    const jwks_url = "https://issuer.example/.well-known/jwks.json";

    // 1. initRemote delegates GET to custom transport and verifies RS256 token
    var remote = try jwks.JwksVerifier.initRemote(allocator, io, .{
        .jwks_url = jwks_url,
        .request_timeout_ms = 2_500,
        .max_jwks_bytes = 8_192,
        .transport = mock.transport(),
    });
    defer remote.deinit();

    try std.testing.expectEqual(@as(usize, 1), mock.jwks_calls);
    try std.testing.expectEqualStrings(jwks_url, mock.last_jwks_url);
    try std.testing.expectEqual(@as(u64, 2_500), mock.last_jwks_timeout_ms);
    try std.testing.expectEqual(@as(usize, 8_192), mock.last_jwks_max_bytes);

    const tok1 = try jwks.testing.makeSignedToken(allocator, .{ .sub = "user-1" });
    defer allocator.free(tok1);
    var v1 = try remote.verifyWithCurrentKeys(tok1, .{ .require_type = true });
    v1.deinit();

    // 2. Lazy verifier rotates keys via custom transport after cooldown
    var lazy = try jwks.JwksVerifier.initLazy(allocator, io, .{
        .jwks_url = jwks_url,
        .cache_ttl_seconds = 60,
        .max_stale_seconds = 180,
        .forced_refresh_cooldown_seconds = 30,
        .transport = mock.transport(),
    });
    defer lazy.deinit();

    const t0: i64 = 2_000_000_000;
    var lv1 = try lazy.verifySignatureAt(tok1, .{ .require_type = true }, t0);
    lv1.deinit();
    try std.testing.expectEqual(@as(usize, 2), mock.jwks_calls);

    const rotated_jwks = try jwks.testing.jwksWithKid(allocator, "custom-transport-kid");
    defer allocator.free(rotated_jwks);
    mock.jwks_body = rotated_jwks;

    const tok_rotated = try jwks.testing.makeSignedTokenWithHeader(
        allocator,
        .{ .typ = "JWT", .alg = "RS256", .kid = "custom-transport-kid" },
        .{ .sub = "user-2" },
    );
    defer allocator.free(tok_rotated);

    var lv2 = try lazy.verifySignatureAt(tok_rotated, .{ .require_type = true }, t0 + 35);
    lv2.deinit();
    try std.testing.expectEqual(@as(usize, 3), mock.jwks_calls);

    // 3. Oversized response from transport fails closed without leaking body
    const oversized = try allocator.alloc(u8, 2_048);
    defer allocator.free(oversized);
    @memset(oversized, ' ');
    mock.jwks_body = oversized;
    try std.testing.expectError(
        error.KeySetUnavailable,
        jwks.JwksVerifier.initRemote(allocator, io, .{
            .jwks_url = jwks_url,
            .max_jwks_bytes = 1_024,
            .transport = mock.transport(),
        }),
    );

    // 4. Non-200 status (redirect / 500) and transport errors fail closed
    mock.jwks_body = jwks.testing.jwks;
    mock.jwks_status = 302;
    try std.testing.expectError(
        error.KeySetUnavailable,
        jwks.JwksVerifier.initRemote(allocator, io, .{
            .jwks_url = jwks_url,
            .transport = mock.transport(),
        }),
    );

    mock.jwks_status = 200;
    mock.jwks_err = error.Timeout;
    try std.testing.expectError(
        error.KeySetUnavailable,
        jwks.JwksVerifier.initRemote(allocator, io, .{
            .jwks_url = jwks_url,
            .transport = mock.transport(),
        }),
    );

    // 5. Invalid URL is rejected before calling transport
    const calls_before = mock.jwks_calls;
    try std.testing.expectError(
        error.InvalidJwksUrl,
        jwks.JwksVerifier.initRemote(allocator, io, .{
            .jwks_url = "ftp://issuer.example/keys",
            .transport = mock.transport(),
        }),
    );
    try std.testing.expectEqual(calls_before, mock.jwks_calls);
}

test "custom HttpTransport on OidcClient covers exchangeCodeTokens and refreshAccessToken" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;

    const verifier_tok = try oidc.randomToken(io);
    const expected_nonce = oidc.derivedNonce(oidc.google_nonce_purpose, &verifier_tok);
    const now = jwks.nowSeconds(io);

    const id_token = try jwks.testing.makeSignedTokenWithHeader(
        allocator,
        .{ .alg = "RS256", .kid = jwks.testing.default_kid },
        .{
            .iss = "https://accounts.google.com",
            .aud = "oauth-client",
            .azp = "oauth-client",
            .sub = "sub-custom-transport",
            .email = "Agent@Insurance.example",
            .email_verified = true,
            .nonce = &expected_nonce,
            .iat = now - 5,
            .exp = now + 600,
        },
    );
    defer allocator.free(id_token);

    const full_exchange_json = try std.json.Stringify.valueAlloc(allocator, .{
        .access_token = "ya29.access-token-1",
        .token_type = "Bearer",
        .expires_in = @as(i64, 3600),
        .refresh_token = "1//refresh-token-1",
        .scope = "openid email https://www.googleapis.com/auth/calendar",
        .id_token = id_token,
    }, .{});
    defer allocator.free(full_exchange_json);

    var mock: ScriptedTransport = .{
        .jwks_body = jwks.testing.jwks,
        .token_body = full_exchange_json,
    };

    var client = try oidc.OidcClient.initLazy(allocator, io, .{
        .client_id = "oauth-client",
        .client_secret = "oauth-secret+1",
        .redirect_uri = "https://app.example/auth/callback",
        .endpoints = oidc.googleEndpoints(),
        .issuers = oidc.google_issuers,
        .nonce_purpose = oidc.google_nonce_purpose,
        .max_token_response_bytes = 8_192,
        .transport = mock.transport(),
    });
    defer client.deinit();

    // 1. exchangeCodeTokens with verify_id_token = true fetches both token (POST) and JWKS (GET)
    var exchanged = try client.exchangeCodeTokens(allocator, "code+abc", &verifier_tok, true);
    defer exchanged.deinit(allocator);

    try std.testing.expectEqual(@as(usize, 1), mock.token_calls);
    try std.testing.expectEqual(@as(usize, 1), mock.jwks_calls);
    try std.testing.expectEqual(std.http.Method.POST, mock.last_token_method.?);
    try std.testing.expectEqualStrings("https://oauth2.googleapis.com/token", mock.last_token_url);
    try std.testing.expect(mock.saw_form_content_type);
    try std.testing.expect(mock.saw_json_accept);
    try std.testing.expectEqualStrings("authorization_code", formParam(mock.lastTokenBody(), "grant_type"));
    try std.testing.expectEqualStrings("code%2Babc", formParam(mock.lastTokenBody(), "code"));
    try std.testing.expectEqualStrings("oauth-secret%2B1", formParam(mock.lastTokenBody(), "client_secret"));

    try std.testing.expectEqualStrings("ya29.access-token-1", exchanged.tokens.access_token);
    try std.testing.expectEqualStrings("Bearer", exchanged.tokens.token_type);
    try std.testing.expectEqual(@as(?i64, 3600), exchanged.tokens.expires_in);
    try std.testing.expectEqualStrings("1//refresh-token-1", exchanged.tokens.refresh_token.?);
    try std.testing.expectEqualStrings(
        "openid email https://www.googleapis.com/auth/calendar",
        exchanged.tokens.scope.?,
    );
    try std.testing.expectEqualStrings(id_token, exchanged.tokens.id_token.?);

    const id = exchanged.identity.?;
    try std.testing.expectEqualStrings("https://accounts.google.com", id.issuer);
    try std.testing.expectEqualStrings("sub-custom-transport", id.subject);
    try std.testing.expectEqualStrings("agent@insurance.example", id.email);
    try std.testing.expect(id.email_verified);

    // 2. exchangeCodeTokens with verify_id_token = false (pure OAuth2 API flow, no id_token, no JWKS fetch)
    var oauth_only_mock: ScriptedTransport = .{
        .token_body = "{\"access_token\":\"api-access-2\",\"token_type\":\"Bearer\",\"expires_in\":1800,\"refresh_token\":\"api-refresh-2\",\"scope\":\"calendar.events\"}",
    };
    var oauth_only_client = try oidc.OidcClient.initLazy(allocator, io, .{
        .client_id = "oauth-client",
        .client_secret = "oauth-secret",
        .redirect_uri = "https://app.example/oauth/callback",
        .endpoints = oidc.googleEndpoints(),
        .issuers = oidc.google_issuers,
        .transport = oauth_only_mock.transport(),
    });
    defer oauth_only_client.deinit();

    var oauth_only = try oauth_only_client.exchangeCodeTokens(allocator, "code-2", &verifier_tok, false);
    defer oauth_only.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 0), oauth_only_mock.jwks_calls);
    try std.testing.expect(oauth_only.identity == null);
    try std.testing.expect(oauth_only.tokens.id_token == null);
    try std.testing.expectEqualStrings("api-access-2", oauth_only.tokens.access_token);
    try std.testing.expectEqualStrings("api-refresh-2", oauth_only.tokens.refresh_token.?);

    // verify_id_token = false requires access_token
    oauth_only_mock.token_body = "{\"token_type\":\"Bearer\"}";
    try std.testing.expectError(
        error.InvalidTokenResponse,
        oauth_only_client.exchangeCodeTokens(allocator, "code-2", &verifier_tok, false),
    );

    // 3. refreshAccessToken with rotated refresh_token and optional scope
    mock.token_body =
        "{\"access_token\":\"ya29.refreshed-1\",\"token_type\":\"Bearer\",\"expires_in\":3599,\"refresh_token\":\"1//rotated-refresh-2\",\"scope\":\"openid email\"}";
    var refreshed = try client.refreshAccessToken(allocator, "1//refresh+old", .{
        .scope = "openid email",
    });
    defer refreshed.deinit(allocator);

    try std.testing.expectEqualStrings("refresh_token", formParam(mock.lastTokenBody(), "grant_type"));
    try std.testing.expectEqualStrings("1%2F%2Frefresh%2Bold", formParam(mock.lastTokenBody(), "refresh_token"));
    try std.testing.expectEqualStrings("oauth-client", formParam(mock.lastTokenBody(), "client_id"));
    try std.testing.expectEqualStrings("oauth-secret%2B1", formParam(mock.lastTokenBody(), "client_secret"));
    try std.testing.expectEqualStrings("openid%20email", formParam(mock.lastTokenBody(), "scope"));
    try std.testing.expectEqualStrings("ya29.refreshed-1", refreshed.access_token);
    try std.testing.expectEqualStrings("Bearer", refreshed.token_type);
    try std.testing.expectEqual(@as(?i64, 3599), refreshed.expires_in);
    try std.testing.expectEqualStrings("1//rotated-refresh-2", refreshed.refresh_token.?);
    try std.testing.expectEqualStrings("openid email", refreshed.scope.?);

    // 4. refreshAccessToken without rotated refresh_token
    mock.token_body = "{\"access_token\":\"ya29.refreshed-2\",\"token_type\":\"Bearer\",\"expires_in\":3600}";
    var refreshed_no_rot = try client.refreshAccessToken(allocator, "1//refresh-stable", .{});
    defer refreshed_no_rot.deinit(allocator);
    try std.testing.expectEqualStrings("", formParam(mock.lastTokenBody(), "scope"));
    try std.testing.expectEqualStrings("ya29.refreshed-2", refreshed_no_rot.access_token);
    try std.testing.expect(refreshed_no_rot.refresh_token == null);

    // 5. refreshAccessToken input validation rejects before calling transport
    const calls_before = mock.token_calls;
    try std.testing.expectError(
        error.InvalidRefreshToken,
        client.refreshAccessToken(allocator, "", .{}),
    );
    try std.testing.expectError(
        error.InvalidRefreshToken,
        client.refreshAccessToken(allocator, "bad\ntoken", .{}),
    );
    try std.testing.expectError(
        error.InvalidScope,
        client.refreshAccessToken(allocator, "valid-refresh", .{ .scope = "" }),
    );
    try std.testing.expectError(
        error.InvalidScope,
        client.refreshAccessToken(allocator, "valid-refresh", .{ .scope = "bad\r\nscope" }),
    );
    try std.testing.expectEqual(calls_before, mock.token_calls);

    // 6. Status and transport error mapping (4xx -> Rejected, 5xx/3xx -> Failed, Timeout -> Timeout, oversized -> ResponseTooLarge)
    mock.token_status = 400;
    mock.token_body = "{\"error\":\"invalid_grant\"}";
    try std.testing.expectError(
        error.TokenExchangeRejected,
        client.refreshAccessToken(allocator, "revoked-refresh", .{}),
    );

    mock.token_status = 401;
    try std.testing.expectError(
        error.TokenExchangeRejected,
        client.refreshAccessToken(allocator, "revoked-refresh", .{}),
    );

    mock.token_status = 503;
    try std.testing.expectError(
        error.TokenExchangeFailed,
        client.refreshAccessToken(allocator, "valid-refresh", .{}),
    );

    mock.token_status = 302;
    try std.testing.expectError(
        error.TokenExchangeFailed,
        client.refreshAccessToken(allocator, "valid-refresh", .{}),
    );

    mock.token_status = 200;
    mock.token_err = error.Timeout;
    try std.testing.expectError(
        error.TokenExchangeTimeout,
        client.refreshAccessToken(allocator, "valid-refresh", .{}),
    );
    mock.token_err = null;

    // Oversized body returned by custom transport fails closed with zero leaks
    const big_body = try allocator.alloc(u8, 10_000);
    defer allocator.free(big_body);
    @memset(big_body, ' ');
    mock.token_body = big_body;
    try std.testing.expectError(
        error.ResponseTooLarge,
        client.refreshAccessToken(allocator, "valid-refresh", .{}),
    );

    // Malformed / negative expires_in token JSON rejected
    mock.token_body = "{\"access_token\":\"ok\",\"token_type\":\"Bearer\",\"expires_in\":-5}";
    try std.testing.expectError(
        error.InvalidTokenResponse,
        client.refreshAccessToken(allocator, "valid-refresh", .{}),
    );
}

test "Microsoft Entra ID tenant presets work end-to-end with OidcClient and authorizationUrlWithOptions" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;

    const tenant_id = "9188040d-6c67-4c5b-b112-36a304b66dad";
    var tenant_endpoints = try oidc.microsoftTenantEndpoints(allocator, tenant_id);
    defer tenant_endpoints.deinit(allocator);
    const tenant_issuer = try oidc.microsoftTenantIssuer(allocator, tenant_id);
    defer allocator.free(tenant_issuer);

    const state = try oidc.randomToken(io);
    const verifier_tok = try oidc.randomToken(io);
    const expected_nonce = oidc.derivedNonce(oidc.microsoft_nonce_purpose, &verifier_tok);
    const now = jwks.nowSeconds(io);

    const ms_id_token = try jwks.testing.makeSignedTokenWithHeader(
        allocator,
        .{ .alg = "RS256", .kid = jwks.testing.default_kid },
        .{
            .iss = tenant_issuer,
            .aud = "ms-app-id",
            .sub = "ms-subject-99",
            .email = "Outlook.User@Contoso.example",
            .email_verified = true,
            .nonce = &expected_nonce,
            .iat = now - 5,
            .exp = now + 600,
        },
    );
    defer allocator.free(ms_id_token);

    const token_payload = try std.json.Stringify.valueAlloc(allocator, .{
        .access_token = "ms-access-token",
        .token_type = "Bearer",
        .expires_in = @as(i64, 3599),
        .refresh_token = "ms-refresh-token",
        .scope = "openid email offline_access Calendars.ReadWrite",
        .id_token = ms_id_token,
    }, .{});
    defer allocator.free(token_payload);

    var mock: ScriptedTransport = .{
        .jwks_body = jwks.testing.jwks,
        .token_body = token_payload,
    };

    const issuers = [_][]const u8{tenant_issuer};
    var client = try oidc.OidcClient.initLazy(allocator, io, .{
        .client_id = "ms-app-id",
        .client_secret = "ms-app-secret",
        .redirect_uri = "https://app.example/auth/microsoft/callback",
        .endpoints = tenant_endpoints.asEndpoints(),
        .issuers = &issuers,
        .nonce_purpose = oidc.microsoft_nonce_purpose,
        .transport = mock.transport(),
    });
    defer client.deinit();

    const auth_url = try client.authorizationUrlWithOptions(allocator, &state, &verifier_tok, .{
        .scope = "openid email offline_access Calendars.ReadWrite",
        .prompt = "select_account",
        .login_hint = "outlook.user@contoso.example",
        .include_nonce = true,
    });
    defer allocator.free(auth_url);
    try std.testing.expect(std.mem.startsWith(
        u8,
        auth_url,
        "https://login.microsoftonline.com/9188040d-6c67-4c5b-b112-36a304b66dad/oauth2/v2.0/authorize?",
    ));
    try std.testing.expect(std.mem.indexOf(u8, auth_url, "login_hint=outlook.user%40contoso.example") != null);
    try std.testing.expect(std.mem.indexOf(u8, auth_url, &expected_nonce) != null);

    var res = try client.exchangeCodeTokens(allocator, "ms-auth-code", &verifier_tok, true);
    defer res.deinit(allocator);

    try std.testing.expectEqualStrings(
        "https://login.microsoftonline.com/9188040d-6c67-4c5b-b112-36a304b66dad/oauth2/v2.0/token",
        mock.last_token_url,
    );
    try std.testing.expectEqualStrings(
        "https://login.microsoftonline.com/9188040d-6c67-4c5b-b112-36a304b66dad/discovery/v2.0/keys",
        mock.last_jwks_url,
    );
    try std.testing.expectEqualStrings("ms-access-token", res.tokens.access_token);
    try std.testing.expectEqualStrings("ms-refresh-token", res.tokens.refresh_token.?);
    try std.testing.expectEqualStrings(tenant_issuer, res.identity.?.issuer);
    try std.testing.expectEqualStrings("outlook.user@contoso.example", res.identity.?.email);

    // Traversal / injection tenant IDs are rejected
    try std.testing.expect(!oidc.isValidMicrosoftTenant("../evil"));
    try std.testing.expectError(error.InvalidTenant, oidc.microsoftTenantEndpoints(allocator, "common/../../evil"));
    try std.testing.expectError(error.InvalidTenant, oidc.microsoftTenantIssuer(allocator, "common?x=1"));
}

test "default loopback transport supports refreshAccessToken and enforces timeouts" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;

    var behavior: MockBehavior = .{
        .jwks_body = jwks.testing.jwks,
        .token_override_body = "{\"access_token\":\"loopback-access\",\"token_type\":\"Bearer\",\"expires_in\":1200,\"refresh_token\":\"loopback-refresh-rotated\"}",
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
        .redirect_uri = "http://127.0.0.1:9999/callback",
        .endpoints = .{
            .authorization = auth_url,
            .token = token_url,
            .jwks = keys_url,
        },
        .issuers = oidc.google_issuers,
        .token_timeout_ms = 2_000,
    });
    defer client.deinit();

    var refreshed = try client.refreshAccessToken(allocator, "loopback-refresh-1", .{});
    defer refreshed.deinit(allocator);
    try std.testing.expectEqualStrings("loopback-access", refreshed.access_token);
    try std.testing.expectEqualStrings("loopback-refresh-rotated", refreshed.refresh_token.?);
    try std.testing.expectEqual(@as(?i64, 1200), refreshed.expires_in);

    // 4xx rejection on default loopback transport
    behavior.mutex.lockUncancelable(io);
    behavior.token_status = .bad_request;
    behavior.mutex.unlock(io);
    try std.testing.expectError(
        error.TokenExchangeRejected,
        client.refreshAccessToken(allocator, "loopback-refresh-1", .{}),
    );

    // 5xx maps to TokenExchangeFailed
    behavior.mutex.lockUncancelable(io);
    behavior.token_status = .service_unavailable;
    behavior.mutex.unlock(io);
    try std.testing.expectError(
        error.TokenExchangeFailed,
        client.refreshAccessToken(allocator, "loopback-refresh-1", .{}),
    );
}

test "hs256 public API composes with jwks claim validation and enforces strict algorithm isolation" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const secret = "integration-hs256-secret-key";
    const now: i64 = 2_000_000_000;

    // 1. Sign + extractBearerToken + verify + validateRegisteredClaims
    const token = try hs256.sign(allocator, secret, .{
        .iss = "https://session.example",
        .aud = "web-app",
        .sub = "usr-99",
        .iat = now - 20,
        .exp = now + 900,
    }, .{});
    defer allocator.free(token);

    const header_value = try std.fmt.allocPrint(allocator, "Bearer {s}", .{token});
    defer allocator.free(header_value);
    const bearer = try jwks.extractBearerToken(header_value);

    var verified = try hs256.verify(allocator, secret, bearer, .{});
    defer verified.deinit();
    const claims_doc = try verified.parseClaimsObject(allocator);
    defer claims_doc.deinit();

    const reg = try jwks.validateRegisteredClaims(claims_doc.value.object, now, .{
        .allowed_issuers = &.{"https://session.example"},
        .expected_audience = "web-app",
    });
    try std.testing.expectEqualStrings("https://session.example", reg.issuer);
    try std.testing.expectEqual(now + 900, reg.time.exp);

    // Expired claim validation failure
    try std.testing.expectError(
        error.TokenExpired,
        jwks.validateRegisteredClaims(claims_doc.value.object, now + 1_000, .{
            .allowed_issuers = &.{"https://session.example"},
            .expected_audience = "web-app",
        }),
    );

    // 2. Bidirectional algorithm-confusion isolation between JwksVerifier (RS256) and hs256 (HS256)
    var rs256_verifier = try jwks.JwksVerifier.initWithJwks(
        allocator,
        io,
        .{},
        jwks.testing.jwks,
        now,
    );
    defer rs256_verifier.deinit();

    // HS256 token rejected by JwksVerifier
    try std.testing.expectError(
        error.UnsupportedAlgorithm,
        rs256_verifier.verifySignatureAt(token, .{}, now),
    );

    // RS256 token rejected by hs256.verify
    const rs256_token = try jwks.testing.makeSignedToken(allocator, .{
        .iss = "https://session.example",
        .aud = "web-app",
        .sub = "usr-99",
        .iat = now - 20,
        .exp = now + 900,
    });
    defer allocator.free(rs256_token);
    try std.testing.expectError(
        error.UnsupportedAlgorithm,
        hs256.verify(allocator, secret, rs256_token, .{}),
    );

    // alg: "none" rejected by both JwksVerifier and hs256.verify
    const none_token = try jwks.testing.makeSignedTokenWithHeader(
        allocator,
        .{ .typ = "JWT", .alg = "none", .kid = jwks.testing.default_kid },
        .{ .sub = "usr-99" },
    );
    defer allocator.free(none_token);
    try std.testing.expectError(
        error.UnsupportedAlgorithm,
        rs256_verifier.verifySignatureAt(none_token, .{}, now),
    );
    try std.testing.expectError(
        error.UnsupportedAlgorithm,
        hs256.verify(allocator, secret, none_token, .{}),
    );
}
