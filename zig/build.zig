const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const mod = b.addModule("ace_id", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
    });

    const lib = b.addLibrary(.{
        .linkage = .static,
        .name = "ace_id",
        .root_module = mod,
    });
    b.installArtifact(lib);

    const unit_tests = b.addTest(.{
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/root.zig"),
            .target = target,
            .optimize = optimize,
        }),
    });
    const run_unit_tests = b.addRunStep();
    run_unit_tests.step.dependOn(&unit_tests.step);
    const test_step = b.step("test", "Run unit and flow tests");
    test_step.dependOn(&run_unit_tests.step);

    const conformance = b.addExecutable(.{
        .name = "conformance",
        .root_module = b.createModule(.{
            .root_source_file = b.path("tests/conformance.zig"),
            .target = target,
            .optimize = optimize,
        }),
    });
    conformance.root_module.addImport("ace_id", mod);
    const run_conformance = b.addRunStep();
    run_conformance.step.dependOn(&conformance.step);
    run_conformance.addFileArg(b.path("../conformance/oidc-vectors.json"));
    const conformance_step = b.step("conformance", "Run shared conformance vectors");
    conformance_step.dependOn(&run_conformance.step);
}
