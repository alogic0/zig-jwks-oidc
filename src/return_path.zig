//! Safe relative post-login redirect validator parameterized by caller policy.
//! Pure `std`-only module with no allocations or I/O (safe for freestanding/WASM targets).
const std = @import("std");

pub const default_max_length: usize = 2048;

pub const Policy = struct {
    fallback: []const u8,
    exact_paths: []const []const u8 = &.{},
    prefixes: []const []const u8 = &.{},
    max_length: usize = default_max_length,

    /// Returns `value` if it satisfies all safety checks and matches `exact_paths`
    /// or `prefixes`; otherwise returns `self.fallback`.
    pub fn resolve(self: Policy, value: []const u8) []const u8 {
        return if (self.isAllowed(value)) value else self.fallback;
    }

    /// Returns true when `value` is a safe relative path (with optional query string)
    /// matching `exact_paths` or `prefixes`.
    pub fn isAllowed(self: Policy, value: []const u8) bool {
        if (value.len == 0 or value.len > self.max_length) return false;
        if (value[0] != '/') return false;
        if (value.len >= 2 and value[1] == '/') return false;

        const path = std.mem.sliceTo(value, '?');
        if (!self.matchesRoute(path)) return false;

        if (path.len > 1) {
            var parts = std.mem.splitScalar(u8, path[1..], '/');
            while (parts.next()) |part| {
                if (part.len == 0) return false;
                for (part) |c| {
                    if (!std.ascii.isAlphanumeric(c) and c != '-' and c != '_') return false;
                }
            }
        }

        var i = path.len;
        while (i < value.len) : (i += 1) {
            const c = value[i];
            if (c <= ' ' or c >= 127 or c == '\\' or c == '#') return false;
            if (c == '%') {
                if (value.len - i < 3) return false;
                if (!std.ascii.isHex(value[i + 1]) or !std.ascii.isHex(value[i + 2])) return false;
                const decoded = std.fmt.parseInt(u8, value[i + 1 ..][0..2], 16) catch return false;
                if (decoded < 32 or decoded == 127 or decoded == '\\') return false;
                i += 2;
            }
        }

        return true;
    }

    fn matchesRoute(self: Policy, path: []const u8) bool {
        for (self.exact_paths) |exact| {
            if (std.mem.eql(u8, path, exact)) return true;
        }
        for (self.prefixes) |prefix| {
            if (prefix.len == 0 or prefix[0] != '/') continue;
            if (std.mem.eql(u8, prefix, "/")) return true;
            if (prefix[prefix.len - 1] == '/') {
                if (std.mem.startsWith(u8, path, prefix)) return true;
            } else {
                if (std.mem.eql(u8, path, prefix)) return true;
                if (std.mem.startsWith(u8, path, prefix) and path[prefix.len] == '/') return true;
            }
        }
        return false;
    }
};

pub fn resolve(policy: Policy, value: []const u8) []const u8 {
    return policy.resolve(value);
}

pub fn isAllowed(policy: Policy, value: []const u8) bool {
    return policy.isAllowed(value);
}

test "allows configured exact routes, prefixes, and safe query parameters" {
    const policy: Policy = .{
        .fallback = "/dashboard",
        .exact_paths = &.{ "/dashboard", "/cleaner", "/checkout", "/checkout/return" },
        .prefixes = &.{"/dashboard/"},
    };

    for ([_][]const u8{
        "/dashboard",
        "/dashboard/cleaner-history?state=queued&offset=2",
        "/dashboard/support?search=two%20words",
        "/cleaner",
        "/checkout?kind=oneoff&credits=25000",
        "/checkout/return?paymentId=owned",
    }) |valid| {
        try std.testing.expect(policy.isAllowed(valid));
        try std.testing.expectEqualStrings(valid, policy.resolve(valid));
    }
}

test "rejects open redirects, traversal, control bytes, fragments, and non-ASCII" {
    const policy: Policy = .{
        .fallback = "/dashboard",
        .exact_paths = &.{ "/dashboard", "/cleaner", "/checkout", "/checkout/return" },
        .prefixes = &.{"/dashboard/"},
    };

    for ([_][]const u8{
        "",
        "/",
        "https://example.test/dashboard",
        "//example.test",
        "//dashboard",
        "/dashboard/",
        "/dashboard//nested",
        "/dashboard/../logout",
        "/dashboard/.",
        "/dashboard/..",
        "/dashboard/%252e%252e",
        "/dashboard/\\host",
        "/dashboard#fragment",
        "/dashboard?q=ok#fragment",
        "/dashboard?q=%0d",
        "/dashboard?q=%0a",
        "/dashboard?q=%00",
        "/dashboard?q=%1f",
        "/dashboard?q=%7f",
        "/dashboard?q=%5c",
        "/dashboard?q=%5C",
        "/dashboard?q=\\evil",
        "/dashboard?q=has space",
        "/dashboard?q=caf\xc3\xa9",
        "/dashboard/caf\xc3\xa9",
        "/dashboard?q=%zz",
        "/dashboard?q=%+1",
        "/dashboard?q=%2",
        "/dashboard?q=%",
        "/login",
        "/v1/auth/logout",
    }) |rejected| {
        try std.testing.expect(!policy.isAllowed(rejected));
        try std.testing.expectEqualStrings("/dashboard", policy.resolve(rejected));
    }
}

test "enforces max_length, segment boundaries on prefixes, and explicit root path" {
    const bounded: Policy = .{
        .fallback = "/home",
        .exact_paths = &.{"/"},
        .prefixes = &.{"/app"},
        .max_length = 16,
    };

    try std.testing.expectEqualStrings("/", resolve(bounded, "/"));
    try std.testing.expectEqualStrings("/?tab=1", resolve(bounded, "/?tab=1"));
    try std.testing.expectEqualStrings("/app", resolve(bounded, "/app"));
    try std.testing.expectEqualStrings("/app/settings", resolve(bounded, "/app/settings"));
    // Segment boundary: /app must not match /app-admin
    try std.testing.expectEqualStrings("/home", resolve(bounded, "/app-admin"));
    // Length limit
    try std.testing.expectEqualStrings("/home", resolve(bounded, "/app/123456789012"));
    // Fragment or encoded control on root query still rejected
    try std.testing.expectEqualStrings("/home", resolve(bounded, "/?x=%0d"));
    try std.testing.expectEqualStrings("/home", resolve(bounded, "/#top"));
}
