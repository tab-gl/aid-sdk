const std = @import("std");

/// Runtime environment hooks: clock, sleep, randomness. Injecting a fixed
/// clock and scripted randomness makes flows deterministic in tests.
pub const Env = struct {
    now_ms: *const fn (ctx: *anyopaque) i64 = defaultNowMs,
    sleep_ms: *const fn (ctx: *anyopaque, ms: i64) void = defaultSleepMs,
    random_bytes: *const fn (ctx: *anyopaque, out: []u8) bool = defaultRandomBytes,
    ctx: *anyopaque = undefined,

    fn defaultNowMs(ctx: *anyopaque) i64 {
        _ = ctx;
        return std.time.milliTimestamp();
    }

    fn defaultSleepMs(ctx: *anyopaque, ms: i64) void {
        _ = ctx;
        if (ms <= 0) return;
        std.Thread.sleep(@intCast(ms * std.time.ns_per_ms));
    }

    fn defaultRandomBytes(ctx: *anyopaque, out: []u8) bool {
        _ = ctx;
        std.posix.getrandom(out) catch return false;
        return true;
    }

    pub fn now(self: *const Env) i64 {
        return self.now_ms(self.ctx);
    }

    pub fn sleep(self: *const Env, ms: i64) void {
        self.sleep_ms(self.ctx, ms);
    }

    pub fn random(self: *const Env, out: []u8) bool {
        return self.random_bytes(self.ctx, out);
    }
};

pub fn envOrDefault(env: ?*const Env) Env {
    if (env) |e| return e.*;
    return .{};
}

/// base64url without padding (RFC 4648 §5), as used by JWS/JWK.
pub fn b64urlEncode(allocator: std.mem.Allocator, data: []const u8) ![]const u8 {
    const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    const out_len = (data.len * 4 + 2) / 3;
    const out = try allocator.alloc(u8, out_len);
    var i: usize = 0;
    var o: usize = 0;
    while (i + 3 <= data.len) : (i += 3) {
        const n: u32 = (@as(u32, data[i]) << 16) | (@as(u32, data[i + 1]) << 8) | @as(u32, data[i + 2]);
        out[o] = alphabet[(n >> 18) & 63];
        out[o + 1] = alphabet[(n >> 12) & 63];
        out[o + 2] = alphabet[(n >> 6) & 63];
        out[o + 3] = alphabet[n & 63];
        o += 4;
    }
    const rem = data.len - i;
    if (rem == 1) {
        const n: u32 = @as(u32, data[i]) << 16;
        out[o] = alphabet[(n >> 18) & 63];
        out[o + 1] = alphabet[(n >> 12) & 63];
    } else if (rem == 2) {
        const n: u32 = (@as(u32, data[i]) << 16) | (@as(u32, data[i + 1]) << 8);
        out[o] = alphabet[(n >> 18) & 63];
        out[o + 1] = alphabet[(n >> 12) & 63];
        out[o + 2] = alphabet[(n >> 6) & 63];
    }
    return out;
}

fn b64urlValue(c: u8) ?u32 {
    return switch (c) {
        'A'...'Z' => @as(u32, c - 'A'),
        'a'...'z' => @as(u32, c - 'a' + 26),
        '0'...'9' => @as(u32, c - '0' + 52),
        '-' => 62,
        '_' => 63,
        else => null,
    };
}

/// Decodes base64url, accepting optional padding. Returns null on invalid
/// input.
pub fn b64urlDecode(allocator: std.mem.Allocator, text: []const u8) ?[]const u8 {
    var end = text.len;
    while (end > 0 and text[end - 1] == '=') end -= 1;
    const body = text[0..end];
    if (body.len % 4 == 1) return null;
    const out_len = (body.len * 3) / 4;
    const out = allocator.alloc(u8, out_len) catch return null;
    var i: usize = 0;
    var o: usize = 0;
    while (i + 4 <= body.len) : (i += 4) {
        const a = b64urlValue(body[i]) orelse { allocator.free(out); return null; };
        const b = b64urlValue(body[i + 1]) orelse { allocator.free(out); return null; };
        const c = b64urlValue(body[i + 2]) orelse { allocator.free(out); return null; };
        const d = b64urlValue(body[i + 3]) orelse { allocator.free(out); return null; };
        const n: u32 = (a << 18) | (b << 12) | (c << 6) | d;
        out[o] = @intCast((n >> 16) & 0xff);
        out[o + 1] = @intCast((n >> 8) & 0xff);
        out[o + 2] = @intCast(n & 0xff);
        o += 3;
    }
    const rem = body.len - i;
    if (rem == 2) {
        const a = b64urlValue(body[i]) orelse { allocator.free(out); return null; };
        const b = b64urlValue(body[i + 1]) orelse { allocator.free(out); return null; };
        const n: u32 = (a << 12) | (b << 6);
        out[o] = @intCast((n >> 10) & 0xff);
    } else if (rem == 3) {
        const a = b64urlValue(body[i]) orelse { allocator.free(out); return null; };
        const b = b64urlValue(body[i + 1]) orelse { allocator.free(out); return null; };
        const c = b64urlValue(body[i + 2]) orelse { allocator.free(out); return null; };
        const n: u32 = (a << 18) | (b << 12) | (c << 6);
        out[o] = @intCast((n >> 16) & 0xff);
        out[o + 1] = @intCast((n >> 8) & 0xff);
    }
    return out;
}

pub fn b64EncodeStd(allocator: std.mem.Allocator, data: []const u8) ![]const u8 {
    const url = try b64urlEncode(allocator, data);
    defer allocator.free(url);
    var out = try allocator.alloc(u8, ((data.len + 2) / 3) * 4);
    var i: usize = 0;
    while (i < url.len) : (i += 1) {
        out[i] = switch (url[i]) {
            '-' => '+',
            '_' => '/',
            else => url[i],
        };
    }
    while (i < out.len) : (i += 1) out[i] = '=';
    return out;
}

pub fn hexEncode(allocator: std.mem.Allocator, data: []const u8) ![]const u8 {
    const digits = "0123456789abcdef";
    const out = try allocator.alloc(u8, data.len * 2);
    for (data, 0..) |b, i| {
        out[i * 2] = digits[b >> 4];
        out[i * 2 + 1] = digits[b & 0xf];
    }
    return out;
}

pub fn hexValue(c: u8) ?u8 {
    return switch (c) {
        '0'...'9' => c - '0',
        'a'...'f' => c - 'a' + 10,
        'A'...'F' => c - 'A' + 10,
        else => null,
    };
}

/// Random base64url string of `num_bytes` entropy bytes (43 chars for 32).
pub fn randomString(allocator: std.mem.Allocator, env: *const Env, num_bytes: usize) ![]const u8 {
    const buf = try allocator.alloc(u8, num_bytes);
    defer allocator.free(buf);
    if (!env.random(buf)) return error.OutOfMemory;
    return b64urlEncode(allocator, buf);
}

pub fn trimSpace(s: []const u8) []const u8 {
    var start: usize = 0;
    var end: usize = s.len;
    while (start < end and std.ascii.isWhitespace(s[start])) start += 1;
    while (end > start and std.ascii.isWhitespace(s[end - 1])) end -= 1;
    return s[start..end];
}

pub fn hasControlChars(s: []const u8) bool {
    for (s) |c| {
        if (c < 0x20 or c == 0x7f) return true;
    }
    return false;
}

pub fn lowerDup(allocator: std.mem.Allocator, s: []const u8) ![]const u8 {
    const out = try allocator.dupe(u8, s);
    for (out) |*c| c.* = std.ascii.toLower(c.*);
    return out;
}

pub fn containsIgnoreCase(haystack: []const u8, needle: []const u8) bool {
    if (needle.len == 0) return true;
    if (needle.len > haystack.len) return false;
    var i: usize = 0;
    while (i + needle.len <= haystack.len) : (i += 1) {
        if (std.ascii.eqlIgnoreCase(haystack[i .. i + needle.len], needle)) return true;
    }
    return false;
}

pub fn splitWhitespace(allocator: std.mem.Allocator, s: []const u8) ![][]const u8 {
    var list: std.ArrayList([]const u8) = .empty;
    errdefer list.deinit(allocator);
    var it = std.mem.tokenizeAny(u8, s, " \t\r\n");
    while (it.next()) |tok| try list.append(allocator, tok);
    return list.toOwnedSlice(allocator);
}

pub fn joinStrings(allocator: std.mem.Allocator, parts: []const []const u8, sep: []const u8) ![]const u8 {
    var total: usize = 0;
    for (parts) |p| total += p.len;
    if (parts.len > 1) total += sep.len * (parts.len - 1);
    const out = try allocator.alloc(u8, total);
    var o: usize = 0;
    for (parts, 0..) |p, idx| {
        if (idx > 0) {
            @memcpy(out[o .. o + sep.len], sep);
            o += sep.len;
        }
        @memcpy(out[o .. o + p.len], p);
        o += p.len;
    }
    return out;
}

pub fn listContains(list: []const []const u8, value: []const u8) bool {
    for (list) |item| {
        if (std.mem.eql(u8, item, value)) return true;
    }
    return false;
}

/// Constant-time string equality (lengths are not hidden, contents are).
pub fn ctEqual(a: []const u8, b: []const u8) bool {
    var diff: u8 = @intCast(a.len ^ b.len);
    const n = @max(a.len, b.len);
    var i: usize = 0;
    while (i < n) : (i += 1) {
        const ca: u8 = if (i < a.len) a[i] else 0;
        const cb: u8 = if (i < b.len) b[i] else 0;
        diff |= ca ^ cb;
    }
    return diff == 0;
}

fn formUnreserved(c: u8) bool {
    return std.ascii.isAlphanumeric(c) or c == '-' or c == '_' or c == '.' or c == '~';
}

/// Go's url.QueryEscape.
pub fn queryEscape(allocator: std.mem.Allocator, s: []const u8) ![]const u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    const hex = "0123456789ABCDEF";
    for (s) |c| {
        if (formUnreserved(c)) {
            try out.append(allocator, c);
        } else if (c == ' ') {
            try out.append(allocator, '+');
        } else {
            try out.append(allocator, '%');
            try out.append(allocator, hex[c >> 4]);
            try out.append(allocator, hex[c & 0xf]);
        }
    }
    return out.toOwnedSlice(allocator);
}

/// Go's url.QueryUnescape ('+' -> space). Returns null on invalid escapes.
pub fn queryUnescape(allocator: std.mem.Allocator, s: []const u8) ?[]const u8 {
    const out = allocator.alloc(u8, s.len) catch return null;
    var o: usize = 0;
    var i: usize = 0;
    while (i < s.len) {
        const c = s[i];
        if (c == '+') {
            out[o] = ' ';
            o += 1;
            i += 1;
        } else if (c == '%') {
            if (i + 2 >= s.len) {
                allocator.free(out);
                return null;
            }
            const hi = hexValue(s[i + 1]) orelse {
                allocator.free(out);
                return null;
            };
            const lo = hexValue(s[i + 2]) orelse {
                allocator.free(out);
                return null;
            };
            out[o] = (hi << 4) | lo;
            o += 1;
            i += 3;
        } else {
            out[o] = c;
            o += 1;
            i += 1;
        }
    }
    return allocator.realloc(out, o) catch out[0..o];
}

/// Percent-decoding without '+' handling (path segments). Null on error.
pub fn percentDecode(allocator: std.mem.Allocator, s: []const u8) ?[]const u8 {
    const out = allocator.alloc(u8, s.len) catch return null;
    var o: usize = 0;
    var i: usize = 0;
    while (i < s.len) {
        const c = s[i];
        if (c == '%') {
            if (i + 2 >= s.len) {
                allocator.free(out);
                return null;
            }
            const hi = hexValue(s[i + 1]) orelse {
                allocator.free(out);
                return null;
            };
            const lo = hexValue(s[i + 2]) orelse {
                allocator.free(out);
                return null;
            };
            out[o] = (hi << 4) | lo;
            o += 1;
            i += 3;
        } else {
            out[o] = c;
            o += 1;
            i += 1;
        }
    }
    return allocator.realloc(out, o) catch out[0..o];
}

const month_names = [_][]const u8{ "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec" };

fn daysFromCivil(y_in: i64, m: u64, d: u64) i64 {
    var y = y_in;
    if (m <= 2) y -= 1;
    const era: i64 = @divFloor(if (y >= 0) y else y - 399, 400);
    const yoe: i64 = y - era * 400;
    const mp: i64 = if (m > 2) @intCast(m - 3) else @intCast(m + 9);
    const doy: i64 = @divFloor(153 * mp + 2, 5) + @as(i64, @intCast(d)) - 1;
    const doe: i64 = yoe * 365 + @divFloor(yoe, 4) - @divFloor(yoe, 100) + doy;
    return era * 146097 + doe - 719468;
}

/// Parses an HTTP-date (IMF-fixdate, RFC 850, or ANSI C asctime) to epoch
/// milliseconds. Returns null when unparseable. Mirrors Go's http.ParseTime.
pub fn parseHttpDate(text: []const u8) ?i64 {
    var month: ?u64 = null;
    var day: ?u64 = null;
    var year4: ?i64 = null;
    var year2: ?i64 = null;
    var hour: u64 = 0;
    var minute: u64 = 0;
    var second: u64 = 0;
    var have_time = false;

    var tok_it = std.mem.tokenizeAny(u8, text, " \t\r\n,");
    while (tok_it.next()) |tok| {
        if (std.mem.indexOfScalar(u8, tok, ':') != null) {
            var parts = std.mem.splitScalar(u8, tok, ':');
            const h = parts.next() orelse continue;
            const m = parts.next() orelse continue;
            const sec = parts.next() orelse continue;
            if (parts.next() != null) return null;
            hour = std.fmt.parseInt(u64, trimSpace(h), 10) catch return null;
            minute = std.fmt.parseInt(u64, trimSpace(m), 10) catch return null;
            second = std.fmt.parseInt(u64, trimSpace(sec), 10) catch return null;
            have_time = true;
            continue;
        }
        // Strip trailing '-' separators for RFC 850 dates like 06-Nov-94:
        // tokens arrive as "06-Nov-94" (single token) — handled below.
        if (std.mem.indexOfScalar(u8, tok, '-') != null and month == null) {
            var parts = std.mem.splitScalar(u8, tok, '-');
            const d = parts.next() orelse continue;
            const mon = parts.next() orelse continue;
            const y = parts.next() orelse continue;
            var matched = false;
            for (month_names, 1..) |name, idx| {
                if (std.ascii.eqlIgnoreCase(mon, name)) {
                    month = idx;
                    matched = true;
                }
            }
            if (!matched) continue;
            day = std.fmt.parseInt(u64, d, 10) catch return null;
            if (y.len == 2) {
                year2 = std.fmt.parseInt(i64, y, 10) catch return null;
            } else {
                year4 = std.fmt.parseInt(i64, y, 10) catch return null;
            }
            continue;
        }
        var matched_month = false;
        for (month_names, 1..) |name, idx| {
            if (std.ascii.eqlIgnoreCase(tok, name)) {
                month = idx;
                matched_month = true;
            }
        }
        if (matched_month) continue;
        if (std.ascii.isDigit(tok[0])) {
            const num = std.fmt.parseInt(i64, tok, 10) catch continue;
            if (tok.len == 4 and num >= 1000) {
                year4 = num;
            } else if (tok.len == 2 and year4 == null and day != null) {
                year2 = num;
            } else if (tok.len <= 2 and day == null) {
                day = @intCast(num);
            }
        }
        // Weekday names and "GMT" are ignored.
    }

    const mon = month orelse return null;
    const d = day orelse return null;
    if (d < 1 or d > 31 or hour > 23 or minute > 59 or second > 60) return null;
    var year: i64 = undefined;
    if (year4) |y| {
        year = y;
    } else if (year2) |y2| {
        year = if (y2 >= 69) 1900 + y2 else 2000 + y2;
    } else return null;
    if (!have_time) return null;
    const days = daysFromCivil(year, mon, d);
    const secs = days * 86400 + @as(i64, @intCast(hour)) * 3600 + @as(i64, @intCast(minute)) * 60 + @as(i64, @intCast(second));
    return secs * 1000;
}

test "b64url round trip" {
    const a = std.testing.allocator;
    const cases = [_][]const u8{ "", "f", "fo", "foo", "foob", "fooba", "foobar", "\xab\xab\xab\xab" };
    for (cases) |c| {
        const enc = try b64urlEncode(a, c);
        defer a.free(enc);
        const dec = b64urlDecode(a, enc) orelse return error.TestUnexpectedResult;
        defer a.free(dec);
        try std.testing.expectEqualSlices(u8, c, dec);
    }
    try std.testing.expect(b64urlDecode(a, "!!!") == null);
    try std.testing.expect(b64urlDecode(a, "a") == null);
}

test "http date parsing" {
    // IMF-fixdate anchor: 1994-11-06 08:49:37 GMT == 784111777000 ms.
    try std.testing.expectEqual(@as(i64, 784111777000), parseHttpDate("Sun, 06 Nov 1994 08:49:37 GMT").?);
    try std.testing.expectEqual(@as(i64, 784111777000), parseHttpDate("Sunday, 06-Nov-94 08:49:37 GMT").?);
    try std.testing.expectEqual(@as(i64, 784111777000), parseHttpDate("Sun Nov  6 08:49:37 1994").?);
    try std.testing.expect(parseHttpDate("not a date") == null);
}

test "query escape/unescape" {
    const a = std.testing.allocator;
    const enc = try queryEscape(a, "a b+c/d~e");
    defer a.free(enc);
    try std.testing.expectEqualStrings("a+b%2Bc%2Fd~e", enc);
    const dec = queryUnescape(a, "a+b%2Bc") orelse return error.TestUnexpectedResult;
    defer a.free(dec);
    try std.testing.expectEqualStrings("a b+c", dec);
    try std.testing.expect(queryUnescape(a, "%zz") == null);
}
