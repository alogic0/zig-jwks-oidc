//! Dedicated symmetric HS256 (HMAC-SHA256) JWT signing and verification module.
//!
//! Intentionally isolated from `jwks.JwksVerifier` (RS256-only) so symmetric shared-secret
//! verification can never suffer algorithm-confusion vulnerabilities with asymmetric JWKS keys.
//! Composes directly with `jwks.extractBearerToken` and `jwks.validateRegisteredClaims`.
const std = @import("std");
const jwks = @import("jwks.zig");

const HmacSha256 = std.crypto.auth.hmac.sha2.HmacSha256;

pub const Error = error{
    InvalidSecret,
    InvalidTokenFormat,
    UnsupportedAlgorithm,
    InvalidTokenType,
    InvalidSignature,
    InvalidPayload,
    TokenTooLarge,
    OutOfMemory,
};

pub const SignOptions = struct {
    /// Value for the JWT header `"typ"` field. Set to `null` to omit `"typ"`.
    typ: ?[]const u8 = "JWT",
};

pub const VerifyOptions = struct {
    /// When true, the JWT header must include `"typ"` matching `expected_type`.
    /// When false, `"typ"` may be omitted; if present, it must still match `expected_type`
    /// unless `expected_type` is empty.
    require_type: bool = true,
    expected_type: []const u8 = "JWT",
    max_token_bytes: usize = jwks.max_token_bytes,
};

pub const VerifiedHs256Token = struct {
    allocator: std.mem.Allocator,
    header_json: []u8,
    payload_json: []u8,

    pub fn deinit(self: *VerifiedHs256Token) void {
        self.allocator.free(self.header_json);
        self.allocator.free(self.payload_json);
        self.* = undefined;
    }

    /// Returns the verified raw JSON header bytes. Valid until `deinit()`.
    pub fn rawHeader(self: *const VerifiedHs256Token) []const u8 {
        return self.header_json;
    }

    /// Returns the verified raw JSON claims payload bytes. Valid until `deinit()`.
    pub fn rawClaims(self: *const VerifiedHs256Token) []const u8 {
        return self.payload_json;
    }

    /// Parses the verified claims payload as a JSON object.
    pub fn parseClaimsObject(
        self: *const VerifiedHs256Token,
        allocator: std.mem.Allocator,
    ) Error!std.json.Parsed(std.json.Value) {
        const parsed = std.json.parseFromSlice(
            std.json.Value,
            allocator,
            self.payload_json,
            .{},
        ) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidPayload,
        };
        if (parsed.value != .object) {
            parsed.deinit();
            return error.InvalidPayload;
        }
        return parsed;
    }

    /// Parses the verified claims payload into a caller-defined struct `T`.
    pub fn parseClaims(
        self: *const VerifiedHs256Token,
        comptime T: type,
        allocator: std.mem.Allocator,
    ) Error!std.json.Parsed(T) {
        return std.json.parseFromSlice(
            T,
            allocator,
            self.payload_json,
            .{ .ignore_unknown_fields = true },
        ) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidPayload,
        };
    }
};

/// Signs JSON-serializable `claims` (must serialize to a JSON object) as a compact HS256 JWT.
/// Caller owns the returned slice.
pub fn sign(
    allocator: std.mem.Allocator,
    secret: []const u8,
    claims: anytype,
    options: SignOptions,
) Error![]u8 {
    if (secret.len == 0) return error.InvalidSecret;
    if (options.typ) |typ| {
        if (typ.len == 0 or jwks.containsControl(typ)) {
            return error.InvalidTokenType;
        }
    }

    const header_json = if (options.typ) |typ|
        try std.json.Stringify.valueAlloc(allocator, .{ .alg = "HS256", .typ = typ }, .{})
    else
        try std.json.Stringify.valueAlloc(allocator, .{ .alg = "HS256" }, .{});
    defer allocator.free(header_json);

    const payload_json = try std.json.Stringify.valueAlloc(allocator, claims, .{});
    defer allocator.free(payload_json);

    const trimmed_payload = std.mem.trim(u8, payload_json, " \t\r\n");
    if (trimmed_payload.len < 2 or trimmed_payload[0] != '{' or trimmed_payload[trimmed_payload.len - 1] != '}') {
        return error.InvalidPayload;
    }

    const encoder = std.base64.url_safe_no_pad.Encoder;
    const header_b64_len = encoder.calcSize(header_json.len);
    const payload_b64_len = encoder.calcSize(payload_json.len);
    const sig_b64_len = encoder.calcSize(HmacSha256.mac_length);

    const signing_input_len = header_b64_len + 1 + payload_b64_len;
    const total_len = signing_input_len + 1 + sig_b64_len;

    const token = try allocator.alloc(u8, total_len);
    errdefer allocator.free(token);

    _ = encoder.encode(token[0..header_b64_len], header_json);
    token[header_b64_len] = '.';
    _ = encoder.encode(token[header_b64_len + 1 .. signing_input_len], payload_json);
    token[signing_input_len] = '.';

    var mac: [HmacSha256.mac_length]u8 = undefined;
    HmacSha256.create(&mac, token[0..signing_input_len], secret);
    _ = encoder.encode(token[signing_input_len + 1 ..], &mac);

    return token;
}

/// Verifies a compact HS256 JWT using constant-time HMAC-SHA256 comparison.
/// Rejects empty secrets, oversized tokens, malformed segment counts, non-HS256 algorithms
/// (including `none` and `RS256`), invalid `typ`, invalid base64url, mismatched signatures,
/// and non-object JSON payloads.
/// Consumers should validate registered claims via `jwks.validateRegisteredClaims`.
pub fn verify(
    allocator: std.mem.Allocator,
    secret: []const u8,
    raw_token: []const u8,
    options: VerifyOptions,
) Error!VerifiedHs256Token {
    if (secret.len == 0) return error.InvalidSecret;
    if (raw_token.len == 0) return error.InvalidTokenFormat;
    if (raw_token.len > options.max_token_bytes) return error.TokenTooLarge;

    const first_dot = std.mem.indexOfScalar(u8, raw_token, '.') orelse
        return error.InvalidTokenFormat;
    const second_dot_rel = std.mem.indexOfScalar(u8, raw_token[first_dot + 1 ..], '.') orelse
        return error.InvalidTokenFormat;
    const second_dot = first_dot + 1 + second_dot_rel;
    if (std.mem.indexOfScalar(u8, raw_token[second_dot + 1 ..], '.') != null) {
        return error.InvalidTokenFormat;
    }
    if (first_dot == 0 or second_dot == first_dot + 1 or second_dot + 1 == raw_token.len) {
        return error.InvalidTokenFormat;
    }

    const header_b64 = raw_token[0..first_dot];
    const payload_b64 = raw_token[first_dot + 1 .. second_dot];
    const sig_b64 = raw_token[second_dot + 1 ..];
    const signing_input = raw_token[0..second_dot];

    const header_json = try decodeBase64Url(allocator, header_b64);
    errdefer allocator.free(header_json);

    const parsed_header = std.json.parseFromSlice(
        std.json.Value,
        allocator,
        header_json,
        .{},
    ) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidTokenFormat,
    };
    defer parsed_header.deinit();

    if (parsed_header.value != .object) return error.InvalidTokenFormat;
    const header_obj = parsed_header.value.object;

    const alg_value = header_obj.get("alg") orelse return error.UnsupportedAlgorithm;
    if (alg_value != .string or !std.mem.eql(u8, alg_value.string, "HS256")) {
        return error.UnsupportedAlgorithm;
    }

    if (header_obj.get("typ")) |typ_value| {
        if (typ_value != .string) return error.InvalidTokenType;
        if (options.require_type or options.expected_type.len > 0) {
            if (!std.mem.eql(u8, typ_value.string, options.expected_type)) {
                return error.InvalidTokenType;
            }
        }
    } else if (options.require_type) {
        return error.InvalidTokenType;
    }

    const decoder = std.base64.url_safe_no_pad.Decoder;
    const sig_len = decoder.calcSizeForSlice(sig_b64) catch return error.InvalidTokenFormat;
    if (sig_len != HmacSha256.mac_length) {
        const tmp = try allocator.alloc(u8, sig_len);
        defer allocator.free(tmp);
        decoder.decode(tmp, sig_b64) catch return error.InvalidTokenFormat;
        return error.InvalidSignature;
    }

    var provided_mac: [HmacSha256.mac_length]u8 = undefined;
    decoder.decode(&provided_mac, sig_b64) catch return error.InvalidTokenFormat;

    var expected_mac: [HmacSha256.mac_length]u8 = undefined;
    HmacSha256.create(&expected_mac, signing_input, secret);
    if (!std.crypto.timing_safe.eql([HmacSha256.mac_length]u8, expected_mac, provided_mac)) {
        return error.InvalidSignature;
    }

    const payload_json = try decodeBase64Url(allocator, payload_b64);
    errdefer allocator.free(payload_json);

    const parsed_payload = std.json.parseFromSlice(
        std.json.Value,
        allocator,
        payload_json,
        .{},
    ) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidPayload,
    };
    defer parsed_payload.deinit();
    if (parsed_payload.value != .object) return error.InvalidPayload;

    return .{
        .allocator = allocator,
        .header_json = header_json,
        .payload_json = payload_json,
    };
}

fn decodeBase64Url(allocator: std.mem.Allocator, source: []const u8) Error![]u8 {
    const decoder = std.base64.url_safe_no_pad.Decoder;
    const size = decoder.calcSizeForSlice(source) catch return error.InvalidTokenFormat;
    const decoded = try allocator.alloc(u8, size);
    errdefer allocator.free(decoded);
    decoder.decode(decoded, source) catch return error.InvalidTokenFormat;
    return decoded;
}

fn makeRawHs256Token(
    allocator: std.mem.Allocator,
    secret: []const u8,
    header_json: []const u8,
    payload_json: []const u8,
) ![]u8 {
    const encoder = std.base64.url_safe_no_pad.Encoder;
    const header_len = encoder.calcSize(header_json.len);
    const payload_len = encoder.calcSize(payload_json.len);
    const sig_len = encoder.calcSize(HmacSha256.mac_length);
    const signing_input_len = header_len + 1 + payload_len;
    const out = try allocator.alloc(u8, signing_input_len + 1 + sig_len);
    errdefer allocator.free(out);
    _ = encoder.encode(out[0..header_len], header_json);
    out[header_len] = '.';
    _ = encoder.encode(out[header_len + 1 .. signing_input_len], payload_json);
    out[signing_input_len] = '.';
    var mac: [HmacSha256.mac_length]u8 = undefined;
    HmacSha256.create(&mac, out[0..signing_input_len], secret);
    _ = encoder.encode(out[signing_input_len + 1 ..], &mac);
    return out;
}

test "sign and verify round-trip with RFC 7515 Appendix A.1 test vector and claim composition" {
    const allocator = std.testing.allocator;
    const secret = "super-secret-hs256-key-32-bytes!";
    const now: i64 = 2_000_000_000;

    // 1. Round-trip sign + verify + jwks.validateRegisteredClaims + jwks.extractBearerToken
    const token = try sign(allocator, secret, .{
        .iss = "https://auth.example",
        .aud = "my-api",
        .sub = "user-7",
        .iat = now - 10,
        .exp = now + 300,
    }, .{});
    defer allocator.free(token);

    const auth_header = try std.fmt.allocPrint(allocator, "Bearer {s}", .{token});
    defer allocator.free(auth_header);
    const extracted = try jwks.extractBearerToken(auth_header);

    var verified = try verify(allocator, secret, extracted, .{});
    defer verified.deinit();
    try std.testing.expect(std.mem.indexOf(u8, verified.rawHeader(), "\"HS256\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, verified.rawClaims(), "\"user-7\"") != null);

    const claims_doc = try verified.parseClaimsObject(allocator);
    defer claims_doc.deinit();
    const reg = try jwks.validateRegisteredClaims(claims_doc.value.object, now, .{
        .allowed_issuers = &.{"https://auth.example"},
        .expected_audience = "my-api",
    });
    try std.testing.expectEqualStrings("https://auth.example", reg.issuer);
    try std.testing.expectEqual(now + 300, reg.time.exp);

    const Custom = struct { sub: []const u8 };
    const typed = try verified.parseClaims(Custom, allocator);
    defer typed.deinit();
    try std.testing.expectEqualStrings("user-7", typed.value.sub);

    // 2. RFC 7515 Appendix A.1 known-answer vector
    const rfc_key_b64 = "AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow";
    const rfc_key = try decodeBase64Url(allocator, rfc_key_b64);
    defer allocator.free(rfc_key);
    const rfc_token =
        "eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9." ++
        "eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ." ++
        "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    var rfc_verified = try verify(allocator, rfc_key, rfc_token, .{});
    defer rfc_verified.deinit();
    const rfc_claims = try rfc_verified.parseClaimsObject(allocator);
    defer rfc_claims.deinit();
    try std.testing.expectEqualStrings("joe", jwks.requiredString(rfc_claims.value.object, "iss").?);
}

test "verify and sign enforce strict error cases and reject algorithm confusion" {
    const allocator = std.testing.allocator;
    const secret = "hs256-test-secret";

    // Empty secret
    try std.testing.expectError(error.InvalidSecret, sign(allocator, "", .{ .sub = "u" }, .{}));
    try std.testing.expectError(error.InvalidSecret, verify(allocator, "", "a.b.c", .{}));

    // Invalid sign typ / non-object payload
    try std.testing.expectError(error.InvalidTokenType, sign(allocator, secret, .{ .sub = "u" }, .{ .typ = "" }));
    try std.testing.expectError(error.InvalidTokenType, sign(allocator, secret, .{ .sub = "u" }, .{ .typ = "JWT\n" }));
    try std.testing.expectError(error.InvalidPayload, sign(allocator, secret, "not-an-object", .{}));

    // Omit typ vs custom typ
    const no_typ_tok = try sign(allocator, secret, .{ .sub = "u" }, .{ .typ = null });
    defer allocator.free(no_typ_tok);
    try std.testing.expectError(error.InvalidTokenType, verify(allocator, secret, no_typ_tok, .{}));
    var no_typ_ok = try verify(allocator, secret, no_typ_tok, .{ .require_type = false });
    no_typ_ok.deinit();

    const custom_typ_tok = try sign(allocator, secret, .{ .sub = "u" }, .{ .typ = "at+jwt" });
    defer allocator.free(custom_typ_tok);
    try std.testing.expectError(error.InvalidTokenType, verify(allocator, secret, custom_typ_tok, .{}));
    var custom_typ_ok = try verify(allocator, secret, custom_typ_tok, .{
        .require_type = true,
        .expected_type = "at+jwt",
    });
    custom_typ_ok.deinit();

    // TokenTooLarge
    try std.testing.expectError(
        error.TokenTooLarge,
        verify(allocator, secret, custom_typ_tok, .{ .max_token_bytes = 10 }),
    );

    // Malformed segment counts / invalid base64url
    for ([_][]const u8{ "", "a", "a.b", "a.b.c.d", ".b.c", "a..c", "a.b.", "!!!.e30.abc" }) |bad| {
        try std.testing.expectError(error.InvalidTokenFormat, verify(allocator, secret, bad, .{}));
    }

    // Wrong secret & tampered payload/signature
    const valid = try sign(allocator, secret, .{ .sub = "u1" }, .{});
    defer allocator.free(valid);
    try std.testing.expectError(error.InvalidSignature, verify(allocator, "wrong-secret", valid, .{}));

    const tampered = try allocator.dupe(u8, valid);
    defer allocator.free(tampered);
    tampered[tampered.len - 1] = if (tampered[tampered.len - 1] == 'A') 'B' else 'A';
    try std.testing.expectError(error.InvalidSignature, verify(allocator, secret, tampered, .{}));

    // Short (truncated) valid-base64url signature
    const last_dot = std.mem.lastIndexOfScalar(u8, valid, '.').?;
    const truncated_sig = try std.fmt.allocPrint(allocator, "{s}.AAAA", .{valid[0..last_dot]});
    defer allocator.free(truncated_sig);
    try std.testing.expectError(error.InvalidSignature, verify(allocator, secret, truncated_sig, .{}));

    // Invalid base64url signature returns InvalidTokenFormat
    const bad_b64_sig = try std.fmt.allocPrint(allocator, "{s}.!!!", .{valid[0..last_dot]});
    defer allocator.free(bad_b64_sig);
    try std.testing.expectError(error.InvalidTokenFormat, verify(allocator, secret, bad_b64_sig, .{}));

    // Algorithm confusion: alg=none and alg=RS256 rejected by hs256.verify
    const alg_none = try makeRawHs256Token(allocator, secret, "{\"alg\":\"none\",\"typ\":\"JWT\"}", "{\"sub\":\"u1\"}");
    defer allocator.free(alg_none);
    try std.testing.expectError(error.UnsupportedAlgorithm, verify(allocator, secret, alg_none, .{}));

    const alg_rs256 = try makeRawHs256Token(allocator, secret, "{\"alg\":\"RS256\",\"typ\":\"JWT\"}", "{\"sub\":\"u1\"}");
    defer allocator.free(alg_rs256);
    try std.testing.expectError(error.UnsupportedAlgorithm, verify(allocator, secret, alg_rs256, .{}));

    // Valid signature over non-object JSON payload rejected as InvalidPayload
    const array_payload = try makeRawHs256Token(allocator, secret, "{\"alg\":\"HS256\",\"typ\":\"JWT\"}", "[1,2,3]");
    defer allocator.free(array_payload);
    try std.testing.expectError(error.InvalidPayload, verify(allocator, secret, array_payload, .{}));

    // Valid signature over non-JSON payload rejected as InvalidPayload
    const raw_payload = try makeRawHs256Token(allocator, secret, "{\"alg\":\"HS256\",\"typ\":\"JWT\"}", "not-json");
    defer allocator.free(raw_payload);
    try std.testing.expectError(error.InvalidPayload, verify(allocator, secret, raw_payload, .{}));

    // RS256 JwksVerifier rejects HS256 token signed by hs256.sign (complete algorithm isolation)
    var verifier = try jwks.JwksVerifier.initWithJwks(allocator, std.testing.io, .{}, jwks.testing.jwks, 2_000_000_000);
    defer verifier.deinit();
    try std.testing.expectError(error.UnsupportedAlgorithm, verifier.verifyWithCurrentKeys(valid, .{}));
}
