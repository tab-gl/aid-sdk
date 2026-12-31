const std = @import("std");
const storage_mod = @import("storage.zig");
const types = @import("types.zig");

/// In-memory storage for tests. The caller owns the returned storage and
/// must call `deinit` on it.
pub fn createMockStorage(allocator: std.mem.Allocator) storage_mod.MemoryStorage {
    return storage_mod.MemoryStorage.init(allocator);
}

/// A deterministic demo session for tests. The caller owns the returned
/// session and must call `deinit` on it.
pub fn createMockSession(allocator: std.mem.Allocator) !types.Session {
    var session: types.Session = .{};
    errdefer session.deinit(allocator);
    session.user.sub = try allocator.dupe(u8, "mock-user-1");
    session.user.name = try allocator.dupe(u8, "Mock User");
    session.user.email = try allocator.dupe(u8, "mock@example.test");
    session.tokens.access_token = try allocator.dupe(u8, "mock-access-token");
    session.tokens.token_type = try allocator.dupe(u8, "Bearer");
    session.tokens.id_token = try allocator.dupe(u8, "mock-id-token");
    session.tokens.refresh_token = try allocator.dupe(u8, "mock-refresh-token");
    session.tokens.has_expires_in = true;
    session.tokens.expires_in = 3600;
    session.tokens.has_expires_at = true;
    session.tokens.expires_at = 4_102_444_800_000;
    session.tokens.obtained_at = 1_700_000_000_000;
    session.tokens.scope = try allocator.dupe(u8, types.DEFAULT_SCOPE);
    return session;
}
