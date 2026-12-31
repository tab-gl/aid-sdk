const std = @import("std");
const jsonx = @import("jsonx.zig");
const errors = @import("errors.zig");
const util = @import("util.zig");

const AidError = errors.AidError;

pub const DEFAULT_TOKEN_TYPE: []const u8 = "Bearer";

pub const DEFAULT_STORAGE_KEY_PREFIX = "aid";
pub const DEFAULT_SCOPE = "openid profile email";
pub const DEFAULT_TRANSACTION_TTL_MS: i64 = 10 * 60 * 1000;
pub const DEFAULT_DISCOVERY_TTL_MS: i64 = 60 * 60 * 1000;
pub const DEFAULT_CLOCK_SKEW_SECONDS: i64 = 60;
pub const DEFAULT_REFRESH_AHEAD_SECONDS: i64 = 120;
pub const DEFAULT_MAX_RETRIES: usize = 1;
pub const JWKS_TTL_MS: i64 = 600_000;
pub const DEFAULT_SIGNING_ALGORITHMS = [_][]const u8{
    "RS256", "RS384", "RS512",
    "PS256", "PS384", "PS512",
    "ES256", "ES384", "ES512",
    "EdDSA",
};

pub const User = struct {
    sub: []const u8 = "",
    name: []const u8 = "",
    given_name: []const u8 = "",
    family_name: []const u8 = "",
    middle_name: []const u8 = "",
    nickname: []const u8 = "",
    preferred_username: []const u8 = "",
    username: []const u8 = "",
    email: []const u8 = "",
    has_email_verified: bool = false,
    email_verified: bool = false,
    picture: []const u8 = "",
    locale: []const u8 = "",
    extra_claims: ?jsonx.Value = null,

    pub fn deinit(self: *User, allocator: std.mem.Allocator) void {
        const fields = [_]*[]const u8{
            &self.sub, &self.name, &self.given_name, &self.family_name,
            &self.middle_name, &self.nickname, &self.preferred_username,
            &self.username, &self.email, &self.picture, &self.locale,
        };
        for (fields) |f| {
            if (f.*.len > 0) allocator.free(f.*);
            f.* = "";
        }
        if (self.extra_claims) |*ec| {
            jsonx.freeValue(allocator, ec.*);
            self.extra_claims = null;
        }
        self.has_email_verified = false;
        self.email_verified = false;
    }
};

pub const Tokens = struct {
    access_token: []const u8 = "",
    token_type: []const u8 = DEFAULT_TOKEN_TYPE,
    id_token: []const u8 = "",
    refresh_token: []const u8 = "",
    has_expires_in: bool = false,
    expires_in: f64 = 0,
    has_expires_at: bool = false,
    expires_at: i64 = 0,
    obtained_at: i64 = 0,
    scope: []const u8 = "",

    pub fn deinit(self: *Tokens, allocator: std.mem.Allocator) void {
        const fields = [_]*[]const u8{
            &self.access_token, &self.token_type, &self.id_token,
            &self.refresh_token, &self.scope,
        };
        for (fields) |f| {
            // The default token_type is the static DEFAULT_TOKEN_TYPE literal;
            // freeing it would crash. Every other assignment dupes first.
            if (f.*.len > 0 and f.*.ptr != DEFAULT_TOKEN_TYPE.ptr) allocator.free(f.*);
        }
        self.* = .{};
    }
};

pub fn dupTokens(allocator: std.mem.Allocator, src: *const Tokens) !Tokens {
    var out: Tokens = .{};
    errdefer out.deinit(allocator);
    out.access_token = try allocator.dupe(u8, src.access_token);
    out.token_type = try allocator.dupe(u8, src.token_type);
    out.id_token = try allocator.dupe(u8, src.id_token);
    out.refresh_token = try allocator.dupe(u8, src.refresh_token);
    out.scope = try allocator.dupe(u8, src.scope);
    out.has_expires_in = src.has_expires_in;
    out.expires_in = src.expires_in;
    out.has_expires_at = src.has_expires_at;
    out.expires_at = src.expires_at;
    out.obtained_at = src.obtained_at;
    return out;
}

pub const Session = struct {
    user: User = .{},
    tokens: Tokens = .{},
    tenant_id: []const u8 = "",
    /// `auth_time` claim (Unix seconds) when the ID token carried one.
    auth_time_seconds: i64 = 0,

    pub fn deinit(self: *Session, allocator: std.mem.Allocator) void {
        self.user.deinit(allocator);
        self.tokens.deinit(allocator);
        if (self.tenant_id.len > 0) allocator.free(self.tenant_id);
        self.* = .{};
    }
};

pub fn dupSession(allocator: std.mem.Allocator, src: *const Session) !Session {
    var out: Session = .{};
    errdefer out.deinit(allocator);
    out.user = try dupUser(allocator, &src.user);
    out.tokens = try dupTokens(allocator, &src.tokens);
    out.tenant_id = try allocator.dupe(u8, src.tenant_id);
    out.auth_time_seconds = src.auth_time_seconds;
    return out;
}

pub fn dupUser(allocator: std.mem.Allocator, src: *const User) !User {
    var out: User = .{};
    errdefer out.deinit(allocator);
    out.sub = try allocator.dupe(u8, src.sub);
    out.name = try allocator.dupe(u8, src.name);
    out.given_name = try allocator.dupe(u8, src.given_name);
    out.family_name = try allocator.dupe(u8, src.family_name);
    out.middle_name = try allocator.dupe(u8, src.middle_name);
    out.nickname = try allocator.dupe(u8, src.nickname);
    out.preferred_username = try allocator.dupe(u8, src.preferred_username);
    out.username = try allocator.dupe(u8, src.username);
    out.email = try allocator.dupe(u8, src.email);
    out.picture = try allocator.dupe(u8, src.picture);
    out.locale = try allocator.dupe(u8, src.locale);
    out.has_email_verified = src.has_email_verified;
    out.email_verified = src.email_verified;
    if (src.extra_claims) |ec| {
        out.extra_claims = try jsonx.cloneValue(allocator, ec);
    }
    return out;
}

pub const SessionState = enum {
    unauthenticated,
    expiring,
    expired,
    authenticated,
};

pub const reserved_claims = [_][]const u8{
    "iss", "aud", "exp", "iat", "nbf", "sub", "nonce",
    "at_hash", "c_hash", "auth_time", "azp", "jti",
};

pub fn isReservedClaim(key: []const u8) bool {
    for (reserved_claims) |r| {
        if (std.mem.eql(u8, key, r)) return true;
    }
    return false;
}

fn claimString(claims: jsonx.Value, key: []const u8) ?[]const u8 {
    const v = jsonx.objectGet(claims, key) orelse return null;
    return jsonx.asString(v);
}

/// Maps verified claims JSON to a User. String claims are dupe'd from the
/// claims text buffer; unmapped non-reserved claims go to extra_claims.
pub fn userFromClaims(allocator: std.mem.Allocator, claims: jsonx.Value, detail: *AidError) errors.Failure!User {
    var user: User = .{};
    errdefer user.deinit(allocator);
    const sub = claimString(claims, "sub") orelse
        return detail.set(.session, "ID token is missing the sub claim");
    if (sub.len == 0) return detail.set(.session, "ID token is missing the sub claim");

    user.sub = try allocator.dupe(u8, sub);
    if (claimString(claims, "name")) |v| user.name = try allocator.dupe(u8, v);
    if (claimString(claims, "given_name")) |v| user.given_name = try allocator.dupe(u8, v);
    if (claimString(claims, "family_name")) |v| user.family_name = try allocator.dupe(u8, v);
    if (claimString(claims, "middle_name")) |v| user.middle_name = try allocator.dupe(u8, v);
    if (claimString(claims, "nickname")) |v| user.nickname = try allocator.dupe(u8, v);
    if (claimString(claims, "preferred_username")) |v| user.preferred_username = try allocator.dupe(u8, v);
    if (claimString(claims, "username")) |v| user.username = try allocator.dupe(u8, v);
    if (claimString(claims, "email")) |v| user.email = try allocator.dupe(u8, v);
    if (jsonx.objectGet(claims, "email_verified")) |v| {
        if (jsonx.asBool(v)) |b| {
            user.has_email_verified = true;
            user.email_verified = b;
        }
    }
    if (claimString(claims, "picture")) |v| user.picture = try allocator.dupe(u8, v);
    if (claimString(claims, "locale")) |v| user.locale = try allocator.dupe(u8, v);

    var extra = jsonx.ObjectMap.init(allocator);
    errdefer {
        var it2 = extra.iterator();
        while (it2.next()) |entry| {
            allocator.free(entry.key_ptr.*);
            jsonx.freeValue(allocator, entry.value_ptr.*);
        }
        extra.deinit();
    }
    if (claims == .object) {
        var it = claims.object.iterator();
        while (it.next()) |entry| {
            if (isReservedClaim(entry.key_ptr.*)) continue;
            const known_key = std.mem.eql(u8, entry.key_ptr.*, "name") or
                std.mem.eql(u8, entry.key_ptr.*, "given_name") or
                std.mem.eql(u8, entry.key_ptr.*, "family_name") or
                std.mem.eql(u8, entry.key_ptr.*, "middle_name") or
                std.mem.eql(u8, entry.key_ptr.*, "nickname") or
                std.mem.eql(u8, entry.key_ptr.*, "preferred_username") or
                std.mem.eql(u8, entry.key_ptr.*, "username") or
                std.mem.eql(u8, entry.key_ptr.*, "email") or
                std.mem.eql(u8, entry.key_ptr.*, "picture") or
                std.mem.eql(u8, entry.key_ptr.*, "locale") or
                std.mem.eql(u8, entry.key_ptr.*, "email_verified");
            if (known_key) continue;
            const cloned = try jsonx.cloneValue(allocator, entry.value_ptr.*);
            errdefer jsonx.freeValue(allocator, cloned);
            const key_dup = try allocator.dupe(u8, entry.key_ptr.*);
            errdefer allocator.free(key_dup);
            try extra.put(key_dup, cloned);
        }
    }
    if (extra.count() > 0) {
        user.extra_claims = .{ .object = extra };
    }
    return user;
}

/// Session state derivation with leeway-aware boundaries.
pub fn deriveSessionState(session: ?*const Session, clock_skew_seconds: i64, now_ms: i64) SessionState {
    const s = session orelse return .unauthenticated;
    if (!s.tokens.has_expires_at) return .authenticated;
    const leeway_ms = clock_skew_seconds * 1000;
    if (now_ms >= s.tokens.expires_at) return .expired;
    if (now_ms >= s.tokens.expires_at - leeway_ms) return .expiring;
    return .authenticated;
}

pub fn sessionStateName(state: SessionState) []const u8 {
    return switch (state) {
        .unauthenticated => "unauthenticated",
        .expiring => "expiring",
        .expired => "expired",
        .authenticated => "authenticated",
    };
}

pub const SessionInfo = struct {
    /// Frees the owned `subject`/`scopes` strings.
    pub fn deinit(self: *SessionInfo, allocator: std.mem.Allocator) void {
        if (self.subject.len > 0) allocator.free(self.subject);
        if (self.scopes.len > 0) allocator.free(self.scopes);
        self.* = .{};
    }

    status: SessionState = .unauthenticated,
    healthy: bool = false,
    subject: []const u8 = "",
    scopes: []const u8 = "",
    expires_in_seconds: i64 = 0,
    can_refresh: bool = false,
    expiring_soon: bool = false,
    is_expired: bool = false,
    has_refresh_token: bool = false,
    has_id_token: bool = false,
    auth_time: i64 = 0,
    session_age_seconds: i64 = 0,
};

pub fn introspectSession(
    allocator: std.mem.Allocator,
    detail: *AidError,
    session: ?*Session,
    clock_skew_seconds: i64,
    refresh_ahead_seconds: i64,
    interval_seconds: i64,
    now_ms: i64,
) errors.Failure!SessionInfo {
    _ = detail;
    const s = session orelse return .{};
    var info: SessionInfo = .{
        .status = deriveSessionState(session, clock_skew_seconds, now_ms),
        .subject = try allocator.dupe(u8, s.user.sub),
        .scopes = try allocator.dupe(u8, s.tokens.scope),
        .has_refresh_token = s.tokens.refresh_token.len > 0,
        .has_id_token = s.tokens.id_token.len > 0,
    };
    errdefer info.deinit(allocator);
    info.healthy = info.status == .authenticated or info.status == .expiring;
    info.can_refresh = info.has_refresh_token;
    if (s.tokens.has_expires_at) {
        const remaining = @divTrunc(s.tokens.expires_at - now_ms, 1000);
        info.expires_in_seconds = if (remaining < 0) 0 else remaining;
        info.expiring_soon = now_ms >= s.tokens.expires_at - refresh_ahead_seconds * 1000;
        info.is_expired = now_ms >= s.tokens.expires_at;
    } else {
        info.expiring_soon = now_ms >= s.tokens.obtained_at + interval_seconds * 1000;
        info.is_expired = false;
    }
    info.session_age_seconds = @divTrunc(now_ms - s.tokens.obtained_at, 1000);
    info.auth_time = s.auth_time_seconds;
    return info;
}

pub const SessionRefreshPolicy = struct {
    interval_seconds: i64 = 300,

    pub fn shouldRefresh(self: SessionRefreshPolicy, tokens: *const Tokens, clock_skew_seconds: i64, now_ms: i64) bool {
        const leeway_ms = clock_skew_seconds * 1000;
        if (tokens.has_expires_at) {
            return now_ms >= tokens.expires_at - leeway_ms;
        }
        var interval = self.interval_seconds;
        if (interval <= 0) interval = 300;
        return now_ms >= tokens.obtained_at + interval * 1000;
    }
};

/// Origin+path key shared by storage layout (session/transaction keys).
pub fn prefixedKey(allocator: std.mem.Allocator, prefix: []const u8, key: []const u8) ![]const u8 {
    return std.fmt.allocPrint(allocator, "{s}:{s}", .{ prefix, key });
}

test "user from claims" {
    const a = std.testing.allocator;
    var detail = AidError.init(a);
    defer detail.deinit();
    const claims = try jsonx.parse(a,
        \\{"sub":"user-1","name":"Ada Lovelace","email":"ada@example.com","email_verified":true,"custom":42,"iss":"https://id.example.test"}
    );
    defer jsonx.freeValue(a, claims);
    var user = try userFromClaims(a, claims, &detail);
    defer user.deinit(a);
    try std.testing.expectEqualStrings("user-1", user.sub);
    try std.testing.expectEqualStrings("Ada Lovelace", user.name);
    try std.testing.expect(user.has_email_verified and user.email_verified);
    try std.testing.expect(user.extra_claims != null);
    const custom = jsonx.objectGet(user.extra_claims.?, "custom") orelse unreachable;
    try std.testing.expectEqual(@as(f64, 42), jsonx.asNumber(custom).?);
}

test "session state derivation" {
    var s: Session = .{};
    const now: i64 = 1_700_000_000_000;
    try std.testing.expectEqual(SessionState.unauthenticated, deriveSessionState(null, 60, now));
    try std.testing.expectEqual(SessionState.authenticated, deriveSessionState(&s, 60, now));
    s.tokens.has_expires_at = true;
    s.tokens.expires_at = now + 300_000;
    try std.testing.expectEqual(SessionState.authenticated, deriveSessionState(&s, 60, now));
    try std.testing.expectEqual(SessionState.expiring, deriveSessionState(&s, 60, now + 250_000));
    try std.testing.expectEqual(SessionState.expired, deriveSessionState(&s, 60, now + 300_000));
}
