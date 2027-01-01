const std = @import("std");
const errors = @import("errors.zig");
const url = @import("url.zig");
const util = @import("util.zig");

const AidError = errors.AidError;
const Failure = errors.Failure;

pub const Header = struct {
    name: []const u8,
    value: []const u8,
};

pub const Response = struct {
    status: u16 = 0,
    headers: []Header = &.{},
    body: []const u8 = "",

    pub fn deinit(self: *Response, allocator: std.mem.Allocator) void {
        for (self.headers) |h| {
            allocator.free(h.name);
            allocator.free(h.value);
        }
        if (self.headers.len > 0) allocator.free(self.headers);
        allocator.free(self.body);
        self.* = .{};
    }

    pub fn header(self: *const Response, name: []const u8) ?[]const u8 {
        for (self.headers) |h| {
            if (std.ascii.eqlIgnoreCase(h.name, name)) return h.value;
        }
        return null;
    }
};

/// Injectable HTTP transport. Implementations must not follow redirects:
/// a 3xx response is surfaced as the response status.
pub const Transport = struct {
    perform: *const fn (
        ctx: *anyopaque,
        allocator: std.mem.Allocator,
        method: []const u8,
        target: []const u8,
        headers: []const Header,
        body: ?[]const u8,
        timeout_ms: i64,
        max_body_bytes: usize,
        detail: *AidError,
    ) Failure!Response,
    ctx: *anyopaque = undefined,
};

pub const StdTransport = struct {
    client: std.http.Client,
    vtable: Transport,

    pub fn init(allocator: std.mem.Allocator) StdTransport {
        return .{
            .client = .{ .allocator = allocator },
            .vtable = .{ .perform = perform, .ctx = undefined },
        };
    }

    pub fn deinit(self: *StdTransport) void {
        self.client.deinit();
    }

    pub fn transport(self: *StdTransport) Transport {
        return .{ .perform = perform, .ctx = self };
    }

    fn perform(
        ctx: *anyopaque,
        allocator: std.mem.Allocator,
        method: []const u8,
        target: []const u8,
        headers: []const Header,
        body: ?[]const u8,
        timeout_ms: i64,
        max_body_bytes: usize,
        detail: *AidError,
    ) Failure!Response {
        _ = timeout_ms; // std.http.Client has no per-request timeout in 0.15
        const self: *StdTransport = @ptrCast(@alignCast(ctx));
        const uri = std.Uri.parse(target) catch
            return detail.set(.network, "Failed to construct HTTP request");

        const method_enum = std.meta.stringToEnum(std.http.Method, method) orelse
            return detail.set(.network, "Unsupported HTTP method");
        const http_headers = allocator.alloc(std.http.Header, headers.len) catch return error.OutOfMemory;
        defer allocator.free(http_headers);
        for (headers, 0..) |h, i| {
            http_headers[i] = .{ .name = h.name, .value = h.value };
        }

        var req = self.client.request(method_enum, uri, .{
            .redirect_behavior = .unhandled,
            .extra_headers = http_headers,
        }) catch |e| return networkError(detail, e);
        defer req.deinit();

        if (body) |payload| {
            req.transfer_encoding = .{ .content_length = payload.len };
            var bw = req.sendBody(&.{}) catch |e| return networkError(detail, e);
            bw.writer.writeAll(payload) catch |e| return networkError(detail, e);
            bw.end() catch |e| return networkError(detail, e);
        } else {
            req.sendBodiless() catch |e| return networkError(detail, e);
        }

        var response = req.receiveHead(&.{}) catch |e| return networkError(detail, e);
        const status: u16 = @intFromEnum(response.head.status);

        // Copy headers before reader() invalidates head strings.
        var header_list: std.ArrayList(Header) = .empty;
        defer header_list.deinit(allocator);
        var hit = response.head.iterateHeaders();
        while (hit.next()) |h| {
            const name = allocator.dupe(u8, h.name) catch return error.OutOfMemory;
            errdefer allocator.free(name);
            const value = allocator.dupe(u8, h.value) catch return error.OutOfMemory;
            errdefer allocator.free(value);
            header_list.append(allocator, .{ .name = name, .value = value }) catch return error.OutOfMemory;
        }
        const owned_headers = header_list.toOwnedSlice(allocator) catch return error.OutOfMemory;

        var transfer_buffer: [8192]u8 = undefined;
        const reader = response.reader(&transfer_buffer);
        const body_bytes = reader.allocRemaining(allocator, .limited(max_body_bytes + 1)) catch |e| {
            freeHeaders(allocator, owned_headers);
            if (e == error.StreamTooLong) {
                return detail.setf(.network, "Response exceeded maximum allowed size of {d} bytes", .{max_body_bytes});
            }
            return networkError(detail, e);
        };
        if (body_bytes.len > max_body_bytes) {
            allocator.free(body_bytes);
            freeHeaders(allocator, owned_headers);
            return detail.setf(.network, "Response exceeded maximum allowed size of {d} bytes", .{max_body_bytes});
        }
        return .{ .status = status, .headers = owned_headers, .body = body_bytes };
    }

    fn freeHeaders(allocator: std.mem.Allocator, headers: []Header) void {
        for (headers) |h| {
            allocator.free(h.name);
            allocator.free(h.value);
        }
        allocator.free(headers);
    }

    fn networkError(detail: *AidError, e: anyerror) Failure {
        const msg = switch (e) {
            error.ConnectionRefused => "Connection refused",
            error.HostNotFound => "Host not found",
            error.NetworkUnreachable => "Network unreachable",
            error.TlsInitializationFailed, error.TlsHandshakeFailed => "TLS handshake failed",
            error.OutOfMemory => return error.OutOfMemory,
            else => @errorName(e),
        };
        const f = detail.setCause(.network, "HTTP request failed", msg);
        detail.retryable = true;
        return f;
    }
};

pub const DEFAULT_MAX_RESPONSE_BYTES: usize = 256 * 1024;
pub const MAX_TOKEN_RESPONSE_BYTES: usize = 128 * 1024;
pub const DEFAULT_REQUEST_TIMEOUT_MS: i64 = 10_000;

pub fn isRetryableStatus(status: u16) bool {
    if (status == 408 or status == 425 or status == 429) return true;
    if (status >= 500 and status <= 599 and status != 501 and status != 505) return true;
    return false;
}

/// Parses a Retry-After header value (delta-seconds or HTTP-date) into
/// milliseconds. Returns null when unparseable.
pub fn parseRetryAfterMs(raw: []const u8, now_ms: i64) ?i64 {
    const trimmed = util.trimSpace(raw);
    if (trimmed.len == 0) return null;
    if (std.fmt.parseFloat(f64, trimmed)) |seconds| {
        if (!std.math.isFinite(seconds) or seconds < 0) return null;
        const ms = @round(seconds * 1000.0);
        if (ms > @as(f64, @floatFromInt(std.math.maxInt(i64)))) return null;
        return @intFromFloat(ms);
    } else |_| {}
    const date_ms = util.parseHttpDate(trimmed) orelse return null;
    const diff = date_ms - now_ms;
    return if (diff < 0) 0 else diff;
}

fn backoffMs(env: *const util.Env, attempt: usize, retry_after_ms: ?i64) i64 {
    const cap_ms: i64 = 3000;
    if (retry_after_ms) |ra| {
        return @min(ra, cap_ms);
    }
    const shift: i64 = @intCast(@min(attempt, 20));
    var delay: i64 = 250 << @intCast(shift);
    if (delay > cap_ms) delay = cap_ms;
    var rnd_bytes: [2]u8 = undefined;
    _ = env.random(&rnd_bytes);
    const r: f64 = @floatFromInt(@as(u32, rnd_bytes[0]) * 256 + rnd_bytes[1]);
    const factor = 0.5 + (r / 65535.0) * 0.5;
    return @intFromFloat(@as(f64, @floatFromInt(delay)) * factor);
}

/// Performs an HTTP request through the transport with the shared SDK
/// policy: SSRF pre-flight, redirect refusal, response size cap, and
/// bounded retries with backoff honoring Retry-After.
pub fn doHttp(
    allocator: std.mem.Allocator,
    env: *const util.Env,
    transport: ?*const Transport,
    method: []const u8,
    target: []const u8,
    headers: []const Header,
    body: ?[]const u8,
    timeout_ms: i64,
    max_body_bytes: usize,
    max_retries: usize,
    detail: *AidError,
) Failure!Response {
    if (url.hasObfuscatedHostSyntax(target)) {
        return detail.set(.network, "URL contains an obfuscated, non-canonical, or prohibited host");
    }
    const parsed = url.parse(target) orelse return detail.set(.network, "Failed to construct HTTP request");
    const host = parsed.host orelse return detail.set(.network, "Failed to construct HTTP request");
    if (host.len == 0) return detail.set(.network, "Failed to construct HTTP request");
    if (url.hostIsProhibited(host)) {
        return detail.set(.network, "URL host is a prohibited private, link-local, or metadata address");
    }
    if (!parsed.isSecure()) {
        return detail.set(.network, "URL must use HTTPS (or HTTP loopback)");
    }
    const t = transport orelse return detail.set(.network, "No HTTP transport configured; inject a Transport or build with the default std transport");

    var attempt: usize = 0;
    while (true) {
        const result = t.perform(t.ctx, allocator, method, target, headers, body, timeout_ms, max_body_bytes, detail);
        if (result) |response| {
            if (response.status >= 300 and response.status < 400) {
                var resp = response;
                resp.deinit(allocator);
                return detail.set(.network, "HTTP response was a redirect; redirects are disabled to prevent SSRF");
            }
            if (isRetryableStatus(response.status) and attempt < max_retries) {
                const header_value = response.header("Retry-After");
                const ra = if (header_value) |hv| parseRetryAfterMs(hv, env.now()) else null;
                const delay = backoffMs(env, attempt, ra);
                var resp = response;
                resp.deinit(allocator);
                env.sleep(delay);
                attempt += 1;
                continue;
            }
            return response;
        } else |e| {
            if (e == error.OutOfMemory) return e;
            // Transport errors are marked retryable by the transport;
            // oversize responses are not (they set retryable = false).
            if (detail.retryable and attempt < max_retries) {
                env.sleep(backoffMs(env, attempt, null));
                attempt += 1;
                continue;
            }
            return e;
        }
    }
}

pub const Kv = struct {
    name: []const u8,
    value: []const u8,
};

/// Encodes form pairs sorted by name (Go url.Values.Encode ordering).
pub fn formEncodeSorted(allocator: std.mem.Allocator, pairs: []const Kv) ![]const u8 {
    const sorted = try allocator.dupe(Kv, pairs);
    defer allocator.free(sorted);
    std.sort.block(Kv, sorted, {}, struct {
        fn lessThan(_: void, a: Kv, b: Kv) bool {
            return std.mem.order(u8, a.name, b.name) == .lt;
        }
    }.lessThan);
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    for (sorted, 0..) |pair, idx| {
        if (idx > 0) try out.append(allocator, '&');
        const esc_name = try util.queryEscape(allocator, pair.name);
        defer allocator.free(esc_name);
        try out.appendSlice(allocator, esc_name);
        try out.append(allocator, '=');
        const esc_value = try util.queryEscape(allocator, pair.value);
        defer allocator.free(esc_value);
        try out.appendSlice(allocator, esc_value);
    }
    return out.toOwnedSlice(allocator);
}

test "retryable statuses" {
    try std.testing.expect(isRetryableStatus(408));
    try std.testing.expect(isRetryableStatus(425));
    try std.testing.expect(isRetryableStatus(429));
    try std.testing.expect(isRetryableStatus(500));
    try std.testing.expect(isRetryableStatus(503));
    try std.testing.expect(!isRetryableStatus(501));
    try std.testing.expect(!isRetryableStatus(505));
    try std.testing.expect(!isRetryableStatus(404));
    try std.testing.expect(!isRetryableStatus(200));
}

test "retry-after parsing" {
    const now: i64 = 1792567600000;
    try std.testing.expectEqual(@as(?i64, 5000), parseRetryAfterMs("5", now));
    try std.testing.expectEqual(@as(?i64, 1500), parseRetryAfterMs("1.5", now));
    try std.testing.expectEqual(@as(?i64, 12000), parseRetryAfterMs("  12  ", now));
    try std.testing.expectEqual(@as(?i64, 0), parseRetryAfterMs("0", now));
    try std.testing.expect(parseRetryAfterMs("-5", now) == null);
    try std.testing.expect(parseRetryAfterMs("NaN", now) == null);
    try std.testing.expect(parseRetryAfterMs("Infinity", now) == null);
    try std.testing.expect(parseRetryAfterMs("garbage", now) == null);
    try std.testing.expect(parseRetryAfterMs("", now) == null);
    // HTTP-date 80 seconds after the reference instant.
    // 1792567600 == 2026-10-21T07:26:40Z; +80s == 07:28:00Z.
    try std.testing.expectEqual(@as(?i64, 80000), parseRetryAfterMs("Wed, 21 Oct 2026 07:28:00 GMT", now));
    try std.testing.expectEqual(@as(?i64, 0), parseRetryAfterMs("Wed, 21 Oct 2026 07:00:00 GMT", now));
}

test "form encoding sorted" {
    const a = std.testing.allocator;
    const pairs = [_]Kv{
        .{ .name = "b", .value = "2" },
        .{ .name = "a", .value = "x y" },
        .{ .name = "a", .value = "1" },
    };
    const encoded = try formEncodeSorted(a, &pairs);
    defer a.free(encoded);
    try std.testing.expectEqualStrings("a=x+y&a=1&b=2", encoded);
}
