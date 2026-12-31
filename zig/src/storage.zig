const std = @import("std");
const errors = @import("errors.zig");

const AidError = errors.AidError;

/// Key-value storage backing sessions and transactions. Implementations
/// dupe what they store; all returned strings are owned by the caller.
pub const Storage = struct {
    get: *const fn (ctx: *anyopaque, allocator: std.mem.Allocator, key: []const u8, detail: *AidError) errors.Failure!?[]const u8,
    set: *const fn (ctx: *anyopaque, allocator: std.mem.Allocator, key: []const u8, value: []const u8, detail: *AidError) errors.Failure!void,
    remove: *const fn (ctx: *anyopaque, allocator: std.mem.Allocator, key: []const u8, detail: *AidError) errors.Failure!void,
    ctx: *anyopaque = undefined,
};

pub const MemoryStorage = struct {
    mutex: std.Thread.Mutex = .{},
    map: std.StringHashMap([]const u8),
    allocator: std.mem.Allocator,

    pub fn init(allocator: std.mem.Allocator) MemoryStorage {
        return .{ .allocator = allocator, .map = .init(allocator) };
    }

    pub fn deinit(self: *MemoryStorage) void {
        var it = self.map.iterator();
        while (it.next()) |entry| {
            self.allocator.free(entry.key_ptr.*);
            self.allocator.free(entry.value_ptr.*);
        }
        self.map.deinit();
    }

    pub fn storage(self: *MemoryStorage) Storage {
        return .{ .get = getFn, .set = setFn, .remove = removeFn, .ctx = self };
    }

    fn getFn(ctx: *anyopaque, allocator: std.mem.Allocator, key: []const u8, detail: *AidError) errors.Failure!?[]const u8 {
        _ = detail;
        const self: *MemoryStorage = @ptrCast(@alignCast(ctx));
        self.mutex.lock();
        defer self.mutex.unlock();
        const duped = self.map.get(key) orelse return null;
        return try allocator.dupe(u8, duped);
    }

    fn setFn(ctx: *anyopaque, allocator: std.mem.Allocator, key: []const u8, value: []const u8, detail: *AidError) errors.Failure!void {
        _ = detail;
        const self: *MemoryStorage = @ptrCast(@alignCast(ctx));
        const new_value = try allocator.dupe(u8, value);
        errdefer allocator.free(new_value);
        self.mutex.lock();
        defer self.mutex.unlock();
        if (self.map.getPtr(key)) |existing| {
            allocator.free(existing.*);
            existing.* = new_value;
            return;
        }
        const new_key = try allocator.dupe(u8, key);
        errdefer allocator.free(new_key);
        try self.map.put(new_key, new_value);
    }

    fn removeFn(ctx: *anyopaque, allocator: std.mem.Allocator, key: []const u8, detail: *AidError) errors.Failure!void {
        const self: *MemoryStorage = @ptrCast(@alignCast(ctx));
        self.mutex.lock();
        defer self.mutex.unlock();
        if (self.map.fetchRemove(key)) |kv| {
            allocator.free(kv.key);
            allocator.free(kv.value);
        }
    }
};

/// File-backed storage: one file per key inside `dir` (named by the
/// SHA-256 hex of the key), written with 0600 permissions.
pub const FileStorage = struct {
    dir: []const u8,
    allocator: std.mem.Allocator,

    pub fn init(allocator: std.mem.Allocator, dir: []const u8) FileStorage {
        return .{ .allocator = allocator, .dir = dir };
    }

    fn pathFor(self: *FileStorage, allocator: std.mem.Allocator, key: []const u8) ![]const u8 {
        var digest: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(key, &digest, .{});
        const hex = try std.fmt.allocPrint(allocator, "{s}.json", .{std.fmt.bytesToHex(digest, .lower)});
        defer allocator.free(hex);
        return std.fs.path.join(allocator, &.{ self.dir, hex });
    }

    pub fn storage(self: *FileStorage) Storage {
        return .{ .get = getFn, .set = setFn, .remove = removeFn, .ctx = self };
    }

    fn getFn(ctx: *anyopaque, allocator: std.mem.Allocator, key: []const u8, detail: *AidError) errors.Failure!?[]const u8 {
        const self: *FileStorage = @ptrCast(@alignCast(ctx));
        const path = try self.pathFor(allocator, key);
        defer allocator.free(path);
        var file = std.fs.openFileAbsolute(path, .{}) catch |e| {
            if (e == error.FileNotFound) return null;
            return detail.setCause(.storage, "Storage read failed", "file access failed");
        };
        defer file.close();
        const contents = file.readToEndAlloc(allocator, 4 * 1024 * 1024) catch |e| {
            if (e == error.OutOfMemory) return error.OutOfMemory;
            return detail.setCause(.storage, "Storage read failed", "file access failed");
        };
        return contents;
    }

    fn setFn(ctx: *anyopaque, allocator: std.mem.Allocator, key: []const u8, value: []const u8, detail: *AidError) errors.Failure!void {
        const self: *FileStorage = @ptrCast(@alignCast(ctx));
        const path = try self.pathFor(allocator, key);
        defer allocator.free(path);
        var file = std.fs.createFileAbsolute(path, .{ .truncate = true, .permissions = .{ .inner = .{ .mode = 0o600 } } }) catch
            return detail.setCause(.storage, "Storage write failed", "file access failed");
        defer file.close();
        file.writeAll(value) catch
            return detail.setCause(.storage, "Storage write failed", "file access failed");
    }

    fn removeFn(ctx: *anyopaque, allocator: std.mem.Allocator, key: []const u8, detail: *AidError) errors.Failure!void {
        const self: *FileStorage = @ptrCast(@alignCast(ctx));
        const path = try self.pathFor(allocator, key);
        defer allocator.free(path);
        std.fs.deleteFileAbsolute(path) catch |e| {
            if (e == error.FileNotFound) return;
            return detail.setCause(.storage, "Storage delete failed", "file access failed");
        };
    }
};


/// Storage adapter that namespaces every key under `prefix:`.
pub const PrefixedStorage = struct {
    inner: Storage,
    prefix: []const u8,

    pub fn init(inner: Storage, prefix: []const u8) PrefixedStorage {
        return .{ .inner = inner, .prefix = prefix };
    }

    pub fn storage(self: *PrefixedStorage) Storage {
        return .{ .get = getFn, .set = setFn, .remove = removeFn, .ctx = self };
    }

    fn prefixedKey(allocator: std.mem.Allocator, prefix: []const u8, key: []const u8) ![]const u8 {
        return std.fmt.allocPrint(allocator, "{s}:{s}", .{ prefix, key });
    }

    fn getFn(ctx: *anyopaque, allocator: std.mem.Allocator, key: []const u8, detail: *AidError) errors.Failure!?[]const u8 {
        const self: *PrefixedStorage = @ptrCast(@alignCast(ctx));
        const pkey = try prefixedKey(allocator, self.prefix, key);
        defer allocator.free(pkey);
        return self.inner.get(self.inner.ctx, allocator, pkey, detail);
    }

    fn setFn(ctx: *anyopaque, allocator: std.mem.Allocator, key: []const u8, value: []const u8, detail: *AidError) errors.Failure!void {
        const self: *PrefixedStorage = @ptrCast(@alignCast(ctx));
        const pkey = try prefixedKey(allocator, self.prefix, key);
        defer allocator.free(pkey);
        try self.inner.set(self.inner.ctx, allocator, pkey, value, detail);
    }

    fn removeFn(ctx: *anyopaque, allocator: std.mem.Allocator, key: []const u8, detail: *AidError) errors.Failure!void {
        const self: *PrefixedStorage = @ptrCast(@alignCast(ctx));
        const pkey = try prefixedKey(allocator, self.prefix, key);
        defer allocator.free(pkey);
        try self.inner.remove(self.inner.ctx, allocator, pkey, detail);
    }
};

test "memory storage roundtrip" {
    const a = std.testing.allocator;
    var detail = AidError.init(a);
    defer detail.deinit();
    var store = MemoryStorage.init(a);
    defer store.deinit();
    const st = store.storage();
    try st.set(st.ctx, a, "k1", "v1", &detail);
    const got = (try st.get(st.ctx, a, "k1", &detail)).?;
    defer a.free(got);
    try std.testing.expectEqualStrings("v1", got);
    try st.set(st.ctx, a, "k1", "v2", &detail);
    const got2 = (try st.get(st.ctx, a, "k1", &detail)).?;
    defer a.free(got2);
    try std.testing.expectEqualStrings("v2", got2);
    try st.remove(st.ctx, a, "k1", &detail);
    try std.testing.expect((try st.get(st.ctx, a, "k1", &detail)) == null);
}
