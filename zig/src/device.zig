const std = @import("std");
const errors = @import("errors.zig");
const http = @import("http.zig");
const jsonx = @import("jsonx.zig");
const oidc = @import("oidc.zig");
const types = @import("types.zig");
const util = @import("util.zig");

const AidError = errors.AidError;

pub const GRANT_TYPE = "urn:ietf:params:oauth:grant-type:device_code";

pub const Authorization = struct {
    device_code: []const u8 = "",
    user_code: []const u8 = "",
    formatted_user_code: []const u8 = "",
    verification_uri: []const u8 = "",
    verification_uri_complete: []const u8 = "",
    expires_in_seconds: f64 = 0,
    expires_at_ms: i64 = 0,
    interval_seconds: f64 = 5,

    pub fn deinit(self: *Authorization, allocator: std.mem.Allocator) void {
        const fields = [_]*[]const u8{
            &self.device_code, &self.user_code, &self.formatted_user_code,
            &self.verification_uri, &self.verification_uri_complete,
        };
        for (fields) |f| {
            if (f.*.len > 0) allocator.free(f.*);
            f.* = "";
        }
        self.* = .{};
    }
};

pub fn dupAuthorization(allocator: std.mem.Allocator, src: *const Authorization) !Authorization {
    var out: Authorization = .{};
    errdefer out.deinit(allocator);
    out.device_code = try allocator.dupe(u8, src.device_code);
    out.user_code = try allocator.dupe(u8, src.user_code);
    out.formatted_user_code = try allocator.dupe(u8, src.formatted_user_code);
    out.verification_uri = try allocator.dupe(u8, src.verification_uri);
    out.verification_uri_complete = try allocator.dupe(u8, src.verification_uri_complete);
    out.expires_in_seconds = src.expires_in_seconds;
    out.expires_at_ms = src.expires_at_ms;
    out.interval_seconds = src.interval_seconds;
    return out;
}

/// Groups a user code into 4-character chunks separated by '-', keeping
/// only [A-Z0-9] after upper-casing. Returns the input unchanged when no
/// keepable characters remain.
pub fn formatUserCode(allocator: std.mem.Allocator, user_code: []const u8) ![]const u8 {
    var cleaned: std.ArrayList(u8) = .empty;
    defer cleaned.deinit(allocator);
    for (user_code) |c| {
        if (c >= 'a' and c <= 'z') {
            try cleaned.append(allocator, c - 'a' + 'A');
        } else if ((c >= 'A' and c <= 'Z') or (c >= '0' and c <= '9')) {
            try cleaned.append(allocator, c);
        }
    }
    if (cleaned.items.len == 0) return allocator.dupe(u8, user_code);
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    var i: usize = 0;
    while (i < cleaned.items.len) : (i += 4) {
        if (i > 0) try out.append(allocator, '-');
        const end = @min(i + 4, cleaned.items.len);
        try out.appendSlice(allocator, cleaned.items[i..end]);
    }
    return out.toOwnedSlice(allocator);
}

fn payloadString(value: jsonx.Value, key: []const u8) ?[]const u8 {
    const s = jsonx.getString(value, key) orelse return null;
    return if (s.len > 0) s else null;
}

fn payloadSeconds(value: jsonx.Value, key: []const u8) ?f64 {
    const n = jsonx.getFloat(value, key) orelse return null;
    if (!std.math.isFinite(n)) return null;
    return n;
}

/// Parses and validates a device authorization response (RFC 8628 §3.2).
pub fn parseAuthorization(allocator: std.mem.Allocator, payload: jsonx.Value, now_ms: i64, detail: *AidError) errors.Failure!Authorization {
    var out: Authorization = .{};
    errdefer out.deinit(allocator);
    const device_code = payloadString(payload, "device_code") orelse
        return detail.set(.token, "Device authorization response is missing \"device_code\"");
    const user_code = payloadString(payload, "user_code") orelse
        return detail.set(.token, "Device authorization response is missing \"user_code\"");
    const verification_uri = payloadString(payload, "verification_uri") orelse
        return detail.set(.token, "Device authorization response is missing \"verification_uri\"");
    const verification_uri_complete = payloadString(payload, "verification_uri_complete") orelse
        return detail.set(.token, "Device authorization response is missing \"verification_uri_complete\"");
    const expires_in = payloadSeconds(payload, "expires_in") orelse
        return detail.set(.token, "Device authorization response has an invalid \"expires_in\"");
    if (expires_in <= 0) {
        return detail.set(.token, "Device authorization response has an invalid \"expires_in\"");
    }
    var interval: f64 = 5;
    if (payloadSeconds(payload, "interval")) |iv| {
        if (iv > 0) interval = iv;
    }
    out.device_code = try allocator.dupe(u8, device_code);
    out.user_code = try allocator.dupe(u8, user_code);
    out.formatted_user_code = try formatUserCode(allocator, user_code);
    out.verification_uri = try allocator.dupe(u8, verification_uri);
    out.verification_uri_complete = try allocator.dupe(u8, verification_uri_complete);
    out.expires_in_seconds = expires_in;
    out.expires_at_ms = now_ms + @as(i64, @intFromFloat(@round(expires_in * 1000.0)));
    out.interval_seconds = interval;
    return out;
}

pub const PollStatus = enum {
    pending,
    slow_down,
    approved,
    denied,
    expired,
    cancelled,

    pub fn name(self: PollStatus) []const u8 {
        return switch (self) {
            .pending => "Pending",
            .slow_down => "SlowDown",
            .approved => "ApprovedOnPhone",
            .denied => "Denied",
            .expired => "Expired",
            .cancelled => "Cancelled",
        };
    }
};

pub const PollUpdate = struct {
    status: PollStatus,
    interval_seconds: f64,
    expires_at_ms: i64,
};

pub const PollOptions = struct {
    on_update: ?*const fn (ctx: *anyopaque, update: PollUpdate) void = null,
    on_update_ctx: *anyopaque = undefined,
    /// Interval override in seconds; 0 uses the authorization interval.
    interval_seconds_override: f64 = 0,
    /// Max retries passed to the HTTP layer for each poll request.
    max_retries: usize = 0,
};

/// Cooperative cancellation flag shared across threads.
pub const CancelFlag = struct {
    cancelled: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),

    pub fn cancel(self: *CancelFlag) void {
        self.cancelled.store(true, .seq_cst);
    }

    pub fn isCancelled(self: *const CancelFlag) bool {
        return self.cancelled.load(.seq_cst);
    }

    pub fn reset(self: *CancelFlag) void {
        self.cancelled.store(false, .seq_cst);
    }
};

/// Classifies one token-endpoint poll response. On .approved, `tokens`
/// yields owned tokens (caller deinit). The delay the caller should sleep
/// before the next poll is returned so the state machine stays testable.
pub const PollStep = struct {
    status: PollStatus,
    delay_seconds: f64,
    tokens: ?types.Tokens = null,
};

pub fn classifyPollResponse(
    allocator: std.mem.Allocator,
    detail: *AidError,
    http_status: u16,
    body: []const u8,
    current_interval_seconds: f64,
    now_ms: i64,
) errors.Failure!PollStep {
    if (http_status == 200) {
        const tokens = try oidc.normalizeTokenResponse(allocator, detail, body, now_ms, "");
        return .{ .status = .approved, .delay_seconds = 0, .tokens = tokens };
    }
    const parsed = jsonx.parse(allocator, body) catch
        return detail.set(.token, "Device token poll failed");
    defer jsonx.freeValue(allocator, parsed);
    const code = jsonx.getString(parsed, "error") orelse "";
    if (std.mem.eql(u8, code, "authorization_pending")) {
        return .{ .status = .pending, .delay_seconds = current_interval_seconds };
    }
    if (std.mem.eql(u8, code, "slow_down")) {
        return .{ .status = .slow_down, .delay_seconds = current_interval_seconds + 5 };
    }
    if (std.mem.eql(u8, code, "access_denied")) {
        return detail.setOAuth(.token, "The person denied the device authorization", "access_denied");
    }
    if (std.mem.eql(u8, code, "expired_token")) {
        return detail.setOAuth(.token, "Device code expired before approval", "expired_token");
    }
    const desc = jsonx.getString(parsed, "error_description") orelse "";
    var msg_buf: std.ArrayList(u8) = .empty;
    defer msg_buf.deinit(allocator);
    try msg_buf.appendPrint(allocator, "Device token error (HTTP {d})", .{http_status});
    if (code.len > 0) try msg_buf.appendPrint(allocator, ": {s}", .{code});
    if (desc.len > 0) try msg_buf.appendPrint(allocator, " \u{2014} {s}", .{desc});
    return detail.setOAuth(.token, msg_buf.items, code);
}

/// Polls the token endpoint until approval, denial, expiry, or cancel.
/// On approval returns owned tokens; the returned session adoption is the
/// client's responsibility (device flows verify ID tokens without nonce).
pub fn pollForToken(
    allocator: std.mem.Allocator,
    env: *const util.Env,
    transport: ?*const http.Transport,
    detail: *AidError,
    token_endpoint: []const u8,
    client_id: []const u8,
    authorization: *const Authorization,
    options: PollOptions,
    cancel: ?*CancelFlag,
) errors.Failure!types.Tokens {
    var interval = authorization.interval_seconds;
    if (options.interval_seconds_override > 0) interval = options.interval_seconds_override;
    if (interval <= 0) interval = 5;

    const form_pairs = [_]http.Kv{
        .{ .name = "grant_type", .value = GRANT_TYPE },
        .{ .name = "device_code", .value = authorization.device_code },
        .{ .name = "client_id", .value = client_id },
    };
    const form_body = try http.formEncodeSorted(allocator, &form_pairs);
    defer allocator.free(form_body);

    while (true) {
        if (cancel) |c| {
            if (c.isCancelled()) {
                emit(options, .{ .status = .cancelled, .interval_seconds = interval, .expires_at_ms = authorization.expires_at_ms });
                return detail.setOAuth(.token, "Device authorization polling was cancelled", "cancelled");
            }
        }
        const now_ms = env.now();
        if (authorization.expires_at_ms > 0 and now_ms >= authorization.expires_at_ms) {
            emit(options, .{ .status = .expired, .interval_seconds = interval, .expires_at_ms = authorization.expires_at_ms });
            return detail.setOAuth(.token, "Device code expired before approval", "expired_token");
        }
        var response = http.doHttp(
            allocator, env, transport, "POST", token_endpoint,
            &.{
                .{ .name = "Content-Type", .value = "application/x-www-form-urlencoded" },
                .{ .name = "Accept", .value = "application/json" },
            },
            form_body, http.DEFAULT_REQUEST_TIMEOUT_MS, http.MAX_TOKEN_RESPONSE_BYTES,
            options.max_retries, detail,
        ) catch |e| {
            if (e == error.OutOfMemory) return e;
            const cause = errors.sanitizeMessage(allocator, detail.message) catch return error.OutOfMemory;
            defer allocator.free(cause);
            return detail.setCause(.token, "Device token poll failed", cause);
        };
        defer response.deinit(allocator);
        const step = classifyPollResponse(allocator, detail, response.status, response.body, interval, env.now());
        if (step) |s| {
            switch (s.status) {
                .pending => {
                    emit(options, .{ .status = .pending, .interval_seconds = interval, .expires_at_ms = authorization.expires_at_ms });
                    env.sleep(@intFromFloat(@round(interval * 1000.0)));
                },
                .slow_down => {
                    interval = s.delay_seconds;
                    emit(options, .{ .status = .slow_down, .interval_seconds = interval, .expires_at_ms = authorization.expires_at_ms });
                    env.sleep(@intFromFloat(@round(interval * 1000.0)));
                },
                .approved => {
                    emit(options, .{ .status = .approved, .interval_seconds = interval, .expires_at_ms = authorization.expires_at_ms });
                    return s.tokens.?;
                },
                else => unreachable,
            }
        } else |e| {
            if (e == error.OutOfMemory) return e;
            // Terminal device errors (denied/expired) carry the OAuth code.
            if (detail.oauth_error.len > 0) {
                const st: PollStatus = if (std.mem.eql(u8, detail.oauth_error, "access_denied")) .denied else .expired;
                emit(options, .{ .status = st, .interval_seconds = interval, .expires_at_ms = authorization.expires_at_ms });
            }
            return e;
        }
    }
}

fn emit(options: PollOptions, update: PollUpdate) void {
    if (options.on_update) |f| f(options.on_update_ctx, update);
}

test "format user code" {
    const a = std.testing.allocator;
    const f1 = try formatUserCode(a, "abcd1234");
    defer a.free(f1);
    try std.testing.expectEqualStrings("ABCD-1234", f1);
    const f2 = try formatUserCode(a, "WXYZ-9876");
    defer a.free(f2);
    try std.testing.expectEqualStrings("WXYZ-9876", f2);
    const f3 = try formatUserCode(a, "ab12");
    defer a.free(f3);
    try std.testing.expectEqualStrings("AB12", f3);
}

test "parse device authorization" {
    const a = std.testing.allocator;
    var detail = AidError.init(a);
    defer detail.deinit();
    const payload = try jsonx.parse(a, "{\"device_code\":\"dc-1\",\"user_code\":\"ABCD1234\",\"verification_uri\":\"https://identity.example.test/device\",\"verification_uri_complete\":\"https://identity.example.test/device?user_code=ABCD-1234\",\"expires_in\":600}");
    defer jsonx.freeValue(a, payload);
    var auth = try parseAuthorization(a, payload, 1_700_000_000_000, &detail);
    defer auth.deinit(a);
    try std.testing.expectEqualStrings("ABCD-1234", auth.formatted_user_code);
    try std.testing.expectEqual(@as(f64, 5), auth.interval_seconds);
    try std.testing.expectEqual(@as(i64, 1_700_000_600_000), auth.expires_at_ms);
    const bad = try jsonx.parse(a, "{\"user_code\":\"X\"}");
    defer jsonx.freeValue(a, bad);
    try std.testing.expectError(error.TokenError, parseAuthorization(a, bad, 0, &detail));
}

test "classify poll sequence" {
    const a = std.testing.allocator;
    var detail = AidError.init(a);
    defer detail.deinit();
    const s1 = try classifyPollResponse(a, &detail, 400, "{\"error\":\"authorization_pending\"}", 5, 0);
    try std.testing.expectEqual(PollStatus.pending, s1.status);
    try std.testing.expectEqual(@as(f64, 5), s1.delay_seconds);
    const s2 = try classifyPollResponse(a, &detail, 400, "{\"error\":\"slow_down\"}", s1.delay_seconds, 0);
    try std.testing.expectEqual(PollStatus.slow_down, s2.status);
    try std.testing.expectEqual(@as(f64, 10), s2.delay_seconds);
    const s3 = try classifyPollResponse(a, &detail, 400, "{\"error\":\"authorization_pending\"}", s2.delay_seconds, 0);
    try std.testing.expectEqual(@as(f64, 10), s3.delay_seconds);
    var s4 = try classifyPollResponse(a, &detail, 200, "{\"access_token\":\"device-access-token\",\"token_type\":\"Bearer\",\"expires_in\":3600,\"refresh_token\":\"device-refresh-token\",\"scope\":\"openid profile email\"}", 10, 1000);
    try std.testing.expectEqual(PollStatus.approved, s4.status);
    s4.tokens.?.deinit(a);
    try std.testing.expectError(error.TokenError, classifyPollResponse(a, &detail, 400, "{\"error\":\"access_denied\"}", 5, 0));
    try std.testing.expect(std.mem.eql(u8, detail.oauth_error, "access_denied"));
}
