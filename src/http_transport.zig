//! Pluggable HTTP transport vtable for JWKS fetching and OAuth2/OIDC token requests.
//!
//! Callers can inject a custom HTTP/TLS implementation (for example custom CA trust
//! or deterministic test doubles) into `jwks.Config.transport` or `oidc.Config.transport`
//! without altering the concrete `JwksVerifier` or `OidcClient` types.
const std = @import("std");

pub const Request = struct {
    method: std.http.Method,
    url: []const u8,
    headers: []const std.http.Header = &.{},
    body: ?[]const u8 = null,
    timeout_ms: u64,
    max_response_bytes: usize,
};

pub const Response = struct {
    status: u16,
    body: []u8,

    pub fn deinit(self: *Response, allocator: std.mem.Allocator) void {
        allocator.free(self.body);
        self.* = undefined;
    }
};

/// Non-owning HTTP transport interface.
/// The caller must keep `context` alive for the lifetime of any verifier or client using it.
pub const Transport = struct {
    context: *anyopaque,
    send: *const fn (
        context: *anyopaque,
        allocator: std.mem.Allocator,
        io: std.Io,
        request: Request,
    ) anyerror!Response,
};

test "Transport dispatches request and Response.deinit frees owned body" {
    const Mock = struct {
        calls: usize = 0,
        last_method: ?std.http.Method = null,
        last_url: []const u8 = "",

        fn sendFn(
            ctx: *anyopaque,
            allocator: std.mem.Allocator,
            _: std.Io,
            request: Request,
        ) anyerror!Response {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            self.calls += 1;
            self.last_method = request.method;
            self.last_url = request.url;
            return .{
                .status = 200,
                .body = try allocator.dupe(u8, "{\"ok\":true}"),
            };
        }
    };

    var mock: Mock = .{};
    const transport: Transport = .{
        .context = @ptrCast(&mock),
        .send = Mock.sendFn,
    };

    var res = try transport.send(transport.context, std.testing.allocator, std.testing.io, .{
        .method = .GET,
        .url = "https://issuer.example/.well-known/jwks.json",
        .timeout_ms = 5_000,
        .max_response_bytes = 64 * 1024,
    });
    defer res.deinit(std.testing.allocator);

    try std.testing.expectEqual(@as(usize, 1), mock.calls);
    try std.testing.expectEqual(std.http.Method.GET, mock.last_method.?);
    try std.testing.expectEqualStrings("https://issuer.example/.well-known/jwks.json", mock.last_url);
    try std.testing.expectEqual(@as(u16, 200), res.status);
    try std.testing.expectEqualStrings("{\"ok\":true}", res.body);
}
