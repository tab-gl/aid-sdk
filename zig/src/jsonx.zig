const std = @import("std");

pub const Value = std.json.Value;
pub const ObjectMap = std.json.ObjectMap;

/// Parses JSON into a Value owned by `allocator` (typically an arena).
pub fn parse(allocator: std.mem.Allocator, text: []const u8) !Value {
    // parse_numbers=false: numbers stay as owned number_string slices that
    // freeValue releases. With parse_numbers=true the std parser converts
    // the allocated number buffer to integer/float and leaks it
    // (parseFromNumberSlice takes no allocator).
    return std.json.parseFromSliceLeaky(Value, allocator, text, .{
        .allocate = .alloc_always,
        .parse_numbers = false,
    });
}

/// Serializes a Value with the same formatting as the other SDKs' JSON
/// encoders (compact, integral floats without decimal point).
pub fn stringify(allocator: std.mem.Allocator, value: Value) ![]const u8 {
    var aw: std.Io.Writer.Allocating = .init(allocator);
    defer aw.deinit();
    std.json.Stringify.value(value, .{}, &aw.writer) catch return error.OutOfMemory;
    return aw.toOwnedSlice();
}

pub fn clone(allocator: std.mem.Allocator, value: Value) !Value {
    return switch (value) {
        .null => .null,
        .bool => |b| .{ .bool = b },
        .integer => |i| .{ .integer = i },
        .float => |f| .{ .float = f },
        .number_string => |s| .{ .number_string = try allocator.dupe(u8, s) },
        .string => |s| .{ .string = try allocator.dupe(u8, s) },
        .array => |arr| blk: {
            var out: std.json.Array = .init(allocator);
            errdefer out.deinit();
            for (arr.items) |item| try out.append(try clone(allocator, item));
            break :blk .{ .array = out };
        },
        .object => |obj| blk: {
            var out = ObjectMap.init(allocator);
            errdefer out.deinit();
            var it = obj.iterator();
            while (it.next()) |entry| {
                try out.put(try allocator.dupe(u8, entry.key_ptr.*), try clone(allocator, entry.value_ptr.*));
            }
            break :blk .{ .object = out };
        },
    };
}

pub fn newObject(allocator: std.mem.Allocator) Value {
    return .{ .object = ObjectMap.init(allocator) };
}

pub fn newArray(allocator: std.mem.Allocator) Value {
    return .{ .array = std.json.Array.init(allocator) };
}

pub fn objSet(allocator: std.mem.Allocator, obj: *Value, key: []const u8, value: Value) !void {
    std.debug.assert(obj.* == .object);
    try obj.object.put(key, value);
    _ = allocator;
}

pub const objectGet = objGet;

pub fn objGet(value: Value, key: []const u8) ?Value {
    if (value != .object) return null;
    return value.object.get(key);
}

pub fn objGetPtr(value: *Value, key: []const u8) ?*Value {
    if (value.* != .object) return null;
    return value.object.getPtr(key);
}

pub fn getString(value: Value, key: []const u8) ?[]const u8 {
    const v = objGet(value, key) orelse return null;
    if (v != .string) return null;
    return v.string;
}

/// Numeric field as i64 ms/seconds. Accepts integers and integral floats
/// (JSON numbers from other encoders); rejects non-finite floats.
pub fn getInt(value: Value, key: []const u8) ?i64 {
    const v = objGet(value, key) orelse return null;
    return numberToI64(v);
}

pub fn numberToI64(v: Value) ?i64 {
    return switch (v) {
        .integer => |i| i,
        .float => |f| blk: {
            if (!std.math.isFinite(f)) break :blk null;
            if (std.math.floor(f) != f) break :blk null;
            if (f > @as(f64, @floatFromInt(std.math.maxInt(i64))) or f < @as(f64, @floatFromInt(std.math.minInt(i64)))) break :blk null;
            break :blk @intFromFloat(f);
        },
        .number_string => |s| std.fmt.parseInt(i64, s, 10) catch null,
        else => null,
    };
}

pub fn getFloat(value: Value, key: []const u8) ?f64 {
    const v = objGet(value, key) orelse return null;
    return switch (v) {
        .integer => |i| @floatFromInt(i),
        .float => |f| if (std.math.isFinite(f)) f else null,
        .number_string => |s| std.fmt.parseFloat(f64, s) catch null,
        else => null,
    };
}

pub fn getBool(value: Value, key: []const u8) ?bool {
    const v = objGet(value, key) orelse return null;
    if (v != .bool) return null;
    return v.bool;
}

pub fn getArray(value: Value, key: []const u8) ?[]Value {
    const v = objGet(value, key) orelse return null;
    if (v != .array) return null;
    return v.array.items;
}

/// String items of a JSON array; null when missing or any item is not a
/// string. The result slice is allocated from `allocator` (arena-friendly);
/// the strings themselves borrow from the parsed document.
pub fn stringArray(allocator: std.mem.Allocator, value: Value, key: []const u8) ?[][]const u8 {
    const items = getArray(value, key) orelse return null;
    const out = allocator.alloc([]const u8, items.len) catch return null;
    for (items, 0..) |item, idx| {
        if (item != .string) {
            allocator.free(out);
            return null;
        }
        out[idx] = item.string;
    }
    return out;
}

/// Typed accessors over a single Value (non-object fields yield null).
pub fn asString(v: Value) ?[]const u8 {
    return if (v == .string) v.string else null;
}

pub fn asNumber(v: Value) ?f64 {
    return switch (v) {
        .integer => |i| @floatFromInt(i),
        .float => |f| f,
        .number_string => |s| std.fmt.parseFloat(f64, s) catch null,
        else => null,
    };
}

pub fn asBool(v: Value) ?bool {
    return if (v == .bool) v.bool else null;
}

pub fn cloneValue(allocator: std.mem.Allocator, value: Value) !Value {
    return clone(allocator, value);
}

/// Deep-frees a Value produced by `parse` (alloc_always) or `clone`.
pub fn freeValue(allocator: std.mem.Allocator, value: Value) void {
    switch (value) {
        .string, .number_string => |s| allocator.free(s),
        .array => |arr| {
            for (arr.items) |item| freeValue(allocator, item);
            var a = arr;
            a.deinit();
        },
        .object => |obj| {
            var o = obj;
            var it = o.iterator();
            while (it.next()) |entry| {
                allocator.free(entry.key_ptr.*);
                freeValue(allocator, entry.value_ptr.*);
            }
            o.deinit();
        },
        else => {},
    }
}

test "parse and access" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var doc = try parse(a, "{\"sub\":\"user-1\",\"exp\":4102444800,\"ok\":true,\"nested\":{\"arr\":[1,2]}}");
    try std.testing.expectEqualStrings("user-1", getString(doc, "sub").?);
    try std.testing.expectEqual(@as(i64, 4102444800), getInt(doc, "exp").?);
    try std.testing.expectEqual(true, getBool(doc, "ok").?);
    const nested = objGet(doc, "nested").?;
    try std.testing.expectEqual(@as(usize, 2), getArray(nested, "arr").?.len);
    const text = try stringify(a, doc);
    try std.testing.expect(text.len > 0);
    _ = &doc;
}
