const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const jwt_dep = b.dependency("zig_jwt", .{
        .target = target,
    });

    const jwks_oidc = b.addModule("jwks_oidc", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = false,
        .imports = &.{
            .{ .name = "zig-jwt", .module = jwt_dep.module("zig-jwt") },
        },
    });

    const unit_tests = b.addTest(.{
        .root_module = jwks_oidc,
    });

    const integration_tests = b.addTest(.{
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/tests.zig"),
            .target = target,
            .optimize = optimize,
            .link_libc = false,
            .imports = &.{
                .{ .name = "jwks_oidc", .module = jwks_oidc },
            },
        }),
    });

    const test_step = b.step("test", "Run unit and loopback integration tests");
    test_step.dependOn(&b.addRunArtifact(unit_tests).step);
    test_step.dependOn(&b.addRunArtifact(integration_tests).step);
}
