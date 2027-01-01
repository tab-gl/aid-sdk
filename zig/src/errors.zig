const std = @import("std");

/// Error categories mirror the other Ace ID SDKs: every failure carries one
/// of these codes, and the matching Zig error is part of the error union.
pub const Code = enum {
    ok,
    configuration,
    discovery,
    callback,
    token,
    authentication,
    session,
    profile,
    network,
    storage,

    pub fn name(self: Code) []const u8 {
        return switch (self) {
            .ok => "OK",
            .configuration => "CONFIGURATION_ERROR",
            .discovery => "DISCOVERY_ERROR",
            .callback => "CALLBACK_ERROR",
            .token => "TOKEN_ERROR",
            .authentication => "AUTHENTICATION_ERROR",
            .session => "SESSION_ERROR",
            .profile => "PROFILE_ERROR",
            .network => "NETWORK_ERROR",
            .storage => "STORAGE_ERROR",
        };
    }

    pub fn category(self: Code) []const u8 {
        return switch (self) {
            .ok => "ok",
            .configuration => "configuration",
            .discovery => "discovery",
            .callback => "callback",
            .token => "token",
            .authentication => "authentication",
            .session => "session",
            .profile => "profile",
            .network => "network",
            .storage => "storage",
        };
    }

    pub fn errorFromCode(self: Code) Failure {
        return switch (self) {
            .ok => error.OutOfMemory, // unreachable
            .configuration => error.ConfigurationError,
            .discovery => error.DiscoveryError,
            .callback => error.CallbackError,
            .token => error.TokenError,
            .authentication => error.AuthenticationError,
            .session => error.SessionError,
            .profile => error.ProfileError,
            .network => error.NetworkError,
            .storage => error.StorageError,
        };
    }
};

/// The Zig error union returned by SDK operations. Allocation failures are
/// folded into `OutOfMemory`.
pub const Failure = error{
    ConfigurationError,
    DiscoveryError,
    CallbackError,
    TokenError,
    AuthenticationError,
    SessionError,
    ProfileError,
    NetworkError,
    StorageError,
    OutOfMemory,
};

/// Human-readable recovery guidance per category.
pub fn recoveryHint(code: Code) []const u8 {
    return switch (code) {
        .ok => "",
        .configuration => "Check the SDK configuration (issuer, client_id, redirect_uri).",
        .discovery => "Verify the issuer URL and that the provider serves a valid discovery document.",
        .callback => "Ensure the callback URL matches the registered redirect URI and belongs to an authorization response for this client.",
        .token => "The token endpoint rejected the request; check the OAuth error and the authorization state.",
        .authentication => "The user is not signed in, or the session has ended; start a new authorization flow.",
        .session => "The stored session is missing or invalid; sign in again.",
        .profile => "The UserInfo request failed; check signing-in state and provider availability.",
        .network => "Check network connectivity and provider availability, then retry.",
        .storage => "Check that storage is readable/writable and has capacity.",
    };
}

/// Detailed error information filled through an out-parameter. All strings
/// are owned by the struct and allocated with the allocator given to
/// `init`/`set`.
pub const AidError = struct {
    code: Code = .ok,
    message: []const u8 = "",
    oauth_error: []const u8 = "",
    cause: ?[]const u8 = null,
    retryable: bool = false,

    alloc: std.mem.Allocator = undefined,

    pub fn init(allocator: std.mem.Allocator) AidError {
        return .{ .alloc = allocator };
    }

    pub fn deinit(self: *AidError) void {
        self.alloc.free(self.message);
        self.alloc.free(self.oauth_error);
        if (self.cause) |c| self.alloc.free(c);
        self.* = .{ .alloc = self.alloc };
    }

    pub fn reset(self: *AidError) void {
        self.alloc.free(self.message);
        self.alloc.free(self.oauth_error);
        if (self.cause) |c| self.alloc.free(c);
        self.code = .ok;
        self.message = "";
        self.oauth_error = "";
        self.cause = null;
        self.retryable = false;
    }

    pub fn set(self: *AidError, code: Code, message: []const u8) Failure {
        self.reset();
        self.code = code;
        self.message = self.alloc.dupe(u8, message) catch return error.OutOfMemory;
        return code.errorFromCode();
    }

    pub fn setf(self: *AidError, code: Code, comptime fmt: []const u8, args: anytype) Failure {
        const text = std.fmt.allocPrint(self.alloc, fmt, args) catch return error.OutOfMemory;
        self.reset();
        self.code = code;
        self.message = text;
        return code.errorFromCode();
    }

    pub fn setOAuth(self: *AidError, code: Code, message: []const u8, oauth_error: []const u8) Failure {
        self.reset();
        self.code = code;
        self.message = self.alloc.dupe(u8, message) catch return error.OutOfMemory;
        self.oauth_error = self.alloc.dupe(u8, oauth_error) catch return error.OutOfMemory;
        return code.errorFromCode();
    }

    pub fn setCause(self: *AidError, code: Code, message: []const u8, cause: []const u8) Failure {
        self.reset();
        self.code = code;
        self.message = self.alloc.dupe(u8, message) catch return error.OutOfMemory;
        self.cause = self.alloc.dupe(u8, cause) catch return error.OutOfMemory;
        return code.errorFromCode();
    }

    pub fn copyFrom(self: *AidError, other: *const AidError) Failure {
        self.reset();
        self.code = other.code;
        self.retryable = other.retryable;
        self.message = self.alloc.dupe(u8, other.message) catch return error.OutOfMemory;
        self.oauth_error = self.alloc.dupe(u8, other.oauth_error) catch return error.OutOfMemory;
        if (other.cause) |c| {
            self.cause = self.alloc.dupe(u8, c) catch return error.OutOfMemory;
        }
        return other.code.errorFromCode();
    }
};

fn isJwtChar(c: u8) bool {
    return std.ascii.isAlphanumeric(c) or c == '-' or c == '_';
}

/// Redacts JWT-shaped substrings and credentials from a free-form message.
/// Mirrors the other SDKs' sanitizer.
pub fn sanitizeMessage(allocator: std.mem.Allocator, text: []const u8) ![]const u8 {
    // Whole-string JWT -> placeholder.
    if (looksLikeJwt(text)) return allocator.dupe(u8, "[redacted-token]");

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    var i: usize = 0;
    while (i < text.len) {
        // Bearer/Basic credentials.
        if (matchScheme(text, i, "Bearer ")) |n| {
            try out.appendSlice(allocator, "Bearer [redacted]");
            i += n;
            while (i < text.len and (isJwtChar(text[i]) or text[i] == '.' or text[i] == '+')) i += 1;
            continue;
        }
        if (matchScheme(text, i, "Basic ")) |n| {
            try out.appendSlice(allocator, "Basic [redacted]");
            i += n;
            while (i < text.len and (isJwtChar(text[i]) or text[i] == '=')) i += 1;
            continue;
        }
        // Sensitive query-style parameters: name=value
        if (sensitiveParamAt(text, i)) |advance| {
            try out.appendSlice(allocator, text[i .. i + advance.name_len]);
            try out.appendSlice(allocator, "=[redacted]");
            i += advance.total_len;
            continue;
        }
        // Embedded JWT runs: segment.segment.segment with each >= 10 chars.
        if (jwtRunAt(text, i)) |advance| {
            try out.appendSlice(allocator, "[redacted-token]");
            i += advance;
            continue;
        }
        try out.append(allocator, text[i]);
        i += 1;
    }
    return out.toOwnedSlice(allocator);
}

fn looksLikeJwt(text: []const u8) bool {
    var segments: usize = 1;
    var seg_len: usize = 0;
    for (text) |c| {
        if (c == '.') {
            if (seg_len < 8) return false;
            segments += 1;
            seg_len = 0;
        } else if (isJwtChar(c)) {
            seg_len += 1;
        } else {
            return false;
        }
    }
    return segments == 3 and seg_len >= 8;
}

fn matchScheme(text: []const u8, i: usize, scheme: []const u8) ?usize {
    if (i + scheme.len >= text.len) return null;
    if (!std.ascii.eqlIgnoreCase(text[i .. i + scheme.len], scheme)) return null;
    // Require a non-empty credential after at least 8 chars.
    var n: usize = scheme.len;
    while (i + n < text.len and (isJwtChar(text[i + n]) or text[i + n] == '.' or text[i + n] == '=' or text[i + n] == '+')) n += 1;
    if (n - scheme.len < 8) return null;
    return n;
}

const sensitive_params = [_][]const u8{
    "code",     "state",        "nonce",         "id_token",
    "access_token", "refresh_token", "client_secret", "code_verifier",
    "token",    "assertion",
};

const ParamMatch = struct { name_len: usize, total_len: usize };

fn sensitiveParamAt(text: []const u8, i: usize) ?ParamMatch {
    // Parameter must start at a boundary.
    if (i > 0) {
        const prev = text[i - 1];
        if (std.ascii.isAlphanumeric(prev) or prev == '_' or prev == '-') return null;
    }
    for (sensitive_params) |name| {
        if (text.len < i + name.len + 1) continue;
        if (!std.ascii.eqlIgnoreCase(text[i .. i + name.len], name)) continue;
        if (text[i + name.len] != '=') continue;
        var end = i + name.len + 1;
        while (end < text.len and text[end] != '&' and text[end] != ' ' and text[end] != '"' and text[end] != '\'' and text[end] != ',' and text[end] != ';') end += 1;
        if (end == i + name.len + 1) continue;
        return .{ .name_len = name.len, .total_len = end - i };
    }
    return null;
}

fn jwtRunAt(text: []const u8, i: usize) ?usize {
    if (i > 0 and (isJwtChar(text[i - 1]) or text[i - 1] == '.')) return null;
    var p = i;
    var segments: usize = 0;
    while (segments < 3) {
        const start = p;
        while (p < text.len and isJwtChar(text[p])) p += 1;
        if (p - start < 10) return null;
        segments += 1;
        if (segments < 3) {
            if (p >= text.len or text[p] != '.') return null;
            p += 1;
        }
    }
    return p - i;
}

/// Redacts credentials and sensitive query/fragment parameters from a URL.
pub fn redactUrl(allocator: std.mem.Allocator, raw: []const u8) ![]const u8 {
    const url = @import("url.zig");
    const parsed = url.parse(raw) orelse return sanitizeMessage(allocator, raw);

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    const scheme = parsed.scheme orelse return sanitizeMessage(allocator, raw);
    const host = parsed.host orelse return sanitizeMessage(allocator, raw);
    try out.appendSlice(allocator, scheme);
    try out.appendSlice(allocator, "://");
    if (parsed.hostIsIpv6()) try out.append(allocator, '[');
    try out.appendSlice(allocator, host);
    if (parsed.hostIsIpv6()) try out.append(allocator, ']');
    if (parsed.port) |port| {
        if (!url.isDefaultPort(scheme, port)) {
            var buf: [8]u8 = undefined;
            const port_text = std.fmt.bufPrint(&buf, "{d}", .{port}) catch unreachable;
            try out.append(allocator, ':');
            try out.appendSlice(allocator, port_text);
        }
    }
    try out.appendSlice(allocator, parsed.path);
    if (parsed.query) |q| {
        try out.append(allocator, '?');
        try appendRedactedParams(allocator, &out, q);
    }
    if (parsed.fragment) |f| {
        try out.append(allocator, '#');
        try appendRedactedParams(allocator, &out, f);
    }
    return out.toOwnedSlice(allocator);
}

fn appendRedactedParams(allocator: std.mem.Allocator, out: *std.ArrayList(u8), params: []const u8) !void {
    var it = std.mem.splitScalar(u8, params, '&');
    var first = true;
    while (it.next()) |pair| {
        if (!first) try out.append(allocator, '&');
        first = false;
        if (std.mem.indexOfScalar(u8, pair, '=')) |eq| {
            const key = pair[0..eq];
            try out.appendSlice(allocator, key);
            try out.append(allocator, '=');
            if (isSensitiveKey(key)) {
                try out.appendSlice(allocator, "[redacted]");
            } else {
                try out.appendSlice(allocator, pair[eq + 1 ..]);
            }
        } else {
            try out.appendSlice(allocator, pair);
        }
    }
}

pub fn isSensitiveKey(key: []const u8) bool {
    const sensitive = [_][]const u8{
        "access_token",    "refresh_token", "id_token",
        "client_secret",   "code_verifier", "authorization",
        "nonce",           "state",         "code",
        "jwt",             "assertion",     "token",
    };
    for (sensitive) |s| {
        if (std.ascii.eqlIgnoreCase(key, s)) return true;
    }
    return false;
}

/// Redacts sensitive values in a JSON document (object or array) and
/// re-serializes it. Non-JSON input is sanitized as free text.
pub fn redactJson(allocator: std.mem.Allocator, json_text: []const u8) ![]const u8 {
    const jsonx = @import("jsonx.zig");
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var doc = jsonx.parse(a, json_text) catch return sanitizeMessage(allocator, json_text);
    _ = &doc;
    redactValue(&doc);
    return jsonx.stringify(allocator, doc);
}

fn redactValue(v: *std.json.Value) void {
    switch (v.*) {
        .object => |*obj| {
            var it = obj.iterator();
            while (it.next()) |item| {
                const key = item.key_ptr.*;
                if (isSensitiveKey(key)) {
                    item.value_ptr.* = .{ .string = "[redacted]" };
                } else {
                    redactValue(item.value_ptr);
                }
            }
        },
        .array => |*arr| {
            for (arr.items) |*item| redactValue(item);
        },
        else => {},
    }
}

test "error categories" {
    try std.testing.expectEqualStrings("token", Code.token.category());
    try std.testing.expectEqualStrings("TOKEN_ERROR", Code.token.name());
    try std.testing.expectEqualStrings("configuration", Code.configuration.category());
}

test "sanitizeMessage redacts JWTs and credentials" {
    const a = std.testing.allocator;
    const url = "https://x.test/cb?code=secret-code-99&state=secret-state";
    const cleaned = try sanitizeMessage(a, url);
    defer a.free(cleaned);
    try std.testing.expect(std.mem.indexOf(u8, cleaned, "secret-code-99") == null);
    try std.testing.expect(std.mem.indexOf(u8, cleaned, "secret-state") == null);

    const jwt = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyLTEyMyIsImV4cCI6OTk5OTk5OTk5OX0.c2lnbmF0dXJlX3NlY3JldF9ieXRlcw";
    const msg = try std.fmt.allocPrint(a, "failed with {s} in the message", .{jwt});
    defer a.free(msg);
    const cleaned2 = try sanitizeMessage(a, msg);
    defer a.free(cleaned2);
    try std.testing.expect(std.mem.indexOf(u8, cleaned2, jwt) == null);
}

test "redactUrl strips credentials and secrets" {
    const a = std.testing.allocator;
    const cleaned = try redactUrl(a, "https://user:pass@app.example.com/cb?code=secret-code-99&state=secret-state#id_token=secret-id");
    defer a.free(cleaned);
    try std.testing.expect(std.mem.indexOf(u8, cleaned, "secret-code-99") == null);
    try std.testing.expect(std.mem.indexOf(u8, cleaned, "secret-state") == null);
    try std.testing.expect(std.mem.indexOf(u8, cleaned, "secret-id") == null);
    try std.testing.expect(std.mem.indexOf(u8, cleaned, "user:pass") == null);
}

test "redactJson removes sensitive values" {
    const a = std.testing.allocator;
    const cleaned = try redactJson(a, "{\"access_token\":\"tok-secret-123\",\"sub\":\"user-1\",\"nested\":{\"client_secret\":\"shh-value-456\"}}");
    defer a.free(cleaned);
    try std.testing.expect(std.mem.indexOf(u8, cleaned, "tok-secret-123") == null);
    try std.testing.expect(std.mem.indexOf(u8, cleaned, "shh-value-456") == null);
    try std.testing.expect(std.mem.indexOf(u8, cleaned, "user-1") != null);
}
