const std = @import("std");
const errors = @import("errors.zig");
const jsonx = @import("jsonx.zig");
const types = @import("types.zig");
const crypto = @import("crypto.zig");
const http = @import("http.zig");
const urlm = @import("url.zig");
const util = @import("util.zig");

const AidError = errors.AidError;
const Failure = errors.Failure;

pub const Discovery = struct {
    issuer: []const u8 = "",
    authorization_endpoint: []const u8 = "",
    token_endpoint: []const u8 = "",
    userinfo_endpoint: []const u8 = "",
    jwks_uri: []const u8 = "",
    revocation_endpoint: []const u8 = "",
    end_session_endpoint: []const u8 = "",
    device_authorization_endpoint: []const u8 = "",
    pushed_authorization_request_endpoint: []const u8 = "",
    /// `id_token_signing_alg_values_supported` as advertised (owned).
    signing_algs: [][]const u8 = &.{},
    raw_json: ?[]const u8 = null,

    pub fn deinit(self: *Discovery, allocator: std.mem.Allocator) void {
        const fields = [_]*[]const u8{
            &self.issuer, &self.authorization_endpoint, &self.token_endpoint,
            &self.userinfo_endpoint, &self.jwks_uri, &self.revocation_endpoint,
            &self.end_session_endpoint, &self.device_authorization_endpoint,
            &self.pushed_authorization_request_endpoint,
        };
        for (fields) |f| {
            if (f.*.len > 0) allocator.free(f.*);
            f.* = "";
        }
        for (self.signing_algs) |alg| allocator.free(alg);
        if (self.signing_algs.len > 0) allocator.free(self.signing_algs);
        self.signing_algs = &.{};
        if (self.raw_json) |r| allocator.free(r);
        self.raw_json = null;
        self.* = .{};
    }
};

pub fn dupeStringList(allocator: std.mem.Allocator, items: []const []const u8) ![][]const u8 {
    const out = try allocator.alloc([]const u8, items.len);
    errdefer allocator.free(out);
    var filled: usize = 0;
    errdefer for (out[0..filled]) |item| allocator.free(item);
    for (items, 0..) |item, idx| {
        out[idx] = try allocator.dupe(u8, item);
        filled += 1;
    }
    return out;
}

pub fn freeStringList(allocator: std.mem.Allocator, items: []const []const u8) void {
    for (items) |item| allocator.free(item);
    if (items.len > 0) allocator.free(items);
}

/// Intersects provider-advertised algorithms with the configured allowlist
/// (mirrors the other SDKs' ResolveSigningAlgorithms).
pub fn resolveSigningAlgorithms(
    allocator: std.mem.Allocator,
    detail: *AidError,
    advertised: []const []const u8,
    allowed: []const []const u8,
) Failure![][]const u8 {
    const allow: []const []const u8 = if (allowed.len == 0) &types.DEFAULT_SIGNING_ALGORITHMS else allowed;
    for (allow) |a| {
        var known = false;
        for (types.DEFAULT_SIGNING_ALGORITHMS) |d| {
            if (std.mem.eql(u8, a, d)) known = true;
        }
        if (!known) {
            return detail.setf(.configuration, "Unsupported or non-asymmetric signing algorithm \"{s}\"", .{a});
        }
    }
    if (advertised.len == 0) {
        return dupeStringList(allocator, allow);
    }
    var list: std.ArrayList([]const u8) = .empty;
    errdefer list.deinit(allocator);
    outer: for (advertised) |alg| {
        var allowed_match = false;
        for (allow) |a| {
            if (std.mem.eql(u8, a, alg)) {
                allowed_match = true;
                break;
            }
        }
        if (!allowed_match) continue;
        for (list.items) |seen| {
            if (std.mem.eql(u8, seen, alg)) continue :outer;
        }
        try list.append(allocator, alg);
    }
    if (list.items.len == 0) {
        // errdefer above releases the list on this error return.
        return detail.set(.token, "Identity provider does not advertise any accepted asymmetric ID token signing algorithm");
    }
    // Borrowed slices: re-dupe so the result is independently owned.
    var out: std.ArrayList([]const u8) = .empty;
    errdefer {
        for (out.items) |item| allocator.free(item);
        out.deinit(allocator);
    }
    for (list.items) |alg| try out.append(allocator, try allocator.dupe(u8, alg));
    list.deinit(allocator);
    return out.toOwnedSlice(allocator);
}

fn endpointOrEmpty(allocator: std.mem.Allocator, claims: jsonx.Value, key: []const u8, detail: *AidError) Failure!?[]const u8 {
    const v = jsonx.objectGet(claims, key) orelse return null;
    const s = jsonx.asString(v) orelse return detail.set(.discovery, "Discovery endpoint is not a string");
    if (s.len == 0) return null;
    return try allocator.dupe(u8, s);
}

fn validateEndpoint(raw: []const u8, detail: *AidError) Failure!void {
    if (urlm.hasObfuscatedHostSyntax(raw)) {
        return detail.set(.discovery, "Discovery endpoint contains an obfuscated, non-canonical, or prohibited host");
    }
    const parsed = urlm.parse(raw) orelse return detail.set(.discovery, "Discovery endpoint is not a valid URL");
    _ = parsed.scheme orelse return detail.set(.discovery, "Discovery endpoint is not a valid URL");
    const host = parsed.host orelse return detail.set(.discovery, "Discovery endpoint is not a valid URL");
    if (host.len == 0) return detail.set(.discovery, "Discovery endpoint is not a valid URL");
    if (urlm.hostIsProhibited(host)) {
        return detail.set(.discovery, "Discovery endpoint points to a prohibited private, link-local, or metadata host");
    }
    if (!parsed.isSecure()) {
        return detail.set(.discovery, "Discovery endpoint must use HTTPS (or HTTP loopback)");
    }
}

pub fn fetchDiscovery(
    allocator: std.mem.Allocator,
    env: *const util.Env,
    transport: ?*const http.Transport,
    issuer: []const u8,
    timeout_ms: i64,
    max_retries: usize,
    default_ttl_ms: i64,
    ttl_out: *i64,
    detail: *AidError,
) Failure!Discovery {
    const issuer_url = try urlm.normalizeIssuer(allocator, issuer, detail);
    defer allocator.free(issuer_url);
    var doc_url_buf: std.ArrayList(u8) = .empty;
    defer doc_url_buf.deinit(allocator);
    try doc_url_buf.appendSlice(allocator, issuer_url);
    try doc_url_buf.appendSlice(allocator, "/.well-known/openid-configuration");

    var response = try http.doHttp(allocator, env, transport, "GET", doc_url_buf.items, &.{
        .{ .name = "Accept", .value = "application/json" },
    }, null, timeout_ms, http.DEFAULT_MAX_RESPONSE_BYTES, max_retries, detail);
    defer response.deinit(allocator);
    if (response.status != 200) {
        return detail.setf(.discovery, "Discovery request failed with HTTP {d}", .{response.status});
    }
    ttl_out.* = discoveryTtlFromHeaders(response.headers, env.now(), default_ttl_ms);
    const doc = jsonx.parse(allocator, response.body) catch
        return detail.set(.discovery, "Discovery document is not valid JSON");
    defer jsonx.freeValue(allocator, doc);

    var out: Discovery = .{};
    errdefer out.deinit(allocator);
    out.raw_json = try allocator.dupe(u8, response.body);
    const doc_issuer = jsonx.objectGet(doc, "issuer") orelse
        return detail.set(.discovery, "Discovery document is missing issuer");
    const doc_issuer_str = jsonx.asString(doc_issuer) orelse
        return detail.set(.discovery, "Discovery document issuer is not a string");
    const normalized_doc_issuer = try urlm.normalizeIssuer(allocator, doc_issuer_str, detail);
    defer allocator.free(normalized_doc_issuer);
    if (!std.mem.eql(u8, normalized_doc_issuer, issuer_url)) {
        return detail.set(.discovery, "Discovery document issuer does not match configured issuer");
    }
    out.authorization_endpoint = try endpointOrEmpty(allocator, doc, "authorization_endpoint", detail) orelse
        return detail.set(.discovery, "Discovery document is missing authorization_endpoint");
    out.token_endpoint = try endpointOrEmpty(allocator, doc, "token_endpoint", detail) orelse
        return detail.set(.discovery, "Discovery document is missing token_endpoint");
    out.jwks_uri = try endpointOrEmpty(allocator, doc, "jwks_uri", detail) orelse
        return detail.set(.discovery, "Discovery document is missing jwks_uri");
    out.userinfo_endpoint = try endpointOrEmpty(allocator, doc, "userinfo_endpoint", detail) orelse "";
    out.revocation_endpoint = try endpointOrEmpty(allocator, doc, "revocation_endpoint", detail) orelse "";
    out.end_session_endpoint = try endpointOrEmpty(allocator, doc, "end_session_endpoint", detail) orelse "";
    out.device_authorization_endpoint = try endpointOrEmpty(allocator, doc, "device_authorization_endpoint", detail) orelse "";
    out.pushed_authorization_request_endpoint = try endpointOrEmpty(allocator, doc, "pushed_authorization_request_endpoint", detail) orelse "";
    out.issuer = try allocator.dupe(u8, issuer_url);
    if (jsonx.getArray(doc, "id_token_signing_alg_values_supported")) |items| {
        var algs: std.ArrayList([]const u8) = .empty;
        errdefer {
            for (algs.items) |alg| allocator.free(alg);
            algs.deinit(allocator);
        }
        for (items) |item| {
            if (jsonx.asString(item)) |alg| try algs.append(allocator, try allocator.dupe(u8, alg));
        }
        out.signing_algs = try algs.toOwnedSlice(allocator);
    }

    const endpoints = [_][]const u8{
        out.authorization_endpoint, out.token_endpoint, out.jwks_uri,
        out.userinfo_endpoint, out.revocation_endpoint, out.end_session_endpoint,
        out.device_authorization_endpoint, out.pushed_authorization_request_endpoint,
    };
    for (endpoints) |ep| {
        if (ep.len > 0) try validateEndpoint(ep, detail);
    }
    return out;
}

/// Cache for discovery documents keyed by normalized issuer.
pub const DiscoveryCache = struct {
    mutex: std.Thread.Mutex = .{},
    map: std.StringHashMap(Entry) = undefined,
    allocator: std.mem.Allocator,

    pub const Entry = struct {
        doc: Discovery,
        expires_at_ms: i64,
    };

    pub fn init(allocator: std.mem.Allocator) DiscoveryCache {
        return .{ .allocator = allocator, .map = .init(allocator) };
    }

    pub fn deinit(self: *DiscoveryCache) void {
        self.mutex.lock();
        defer self.mutex.unlock();
        var it = self.map.iterator();
        while (it.next()) |entry| {
            self.allocator.free(entry.key_ptr.*);
            var doc = entry.value_ptr.doc;
            doc.deinit(self.allocator);
        }
        self.map.deinit();
    }

    pub fn get(self: *DiscoveryCache, allocator: std.mem.Allocator, issuer: []const u8, now_ms: i64) !?Discovery {
        _ = allocator;
        self.mutex.lock();
        defer self.mutex.unlock();
        const entry = self.map.getPtr(issuer) orelse return null;
        if (now_ms >= entry.expires_at_ms) return null;
        var copy: Discovery = .{};
        errdefer copy.deinit(self.allocator);
        copy.issuer = try self.allocator.dupe(u8, entry.doc.issuer);
        copy.authorization_endpoint = try self.allocator.dupe(u8, entry.doc.authorization_endpoint);
        copy.token_endpoint = try self.allocator.dupe(u8, entry.doc.token_endpoint);
        copy.userinfo_endpoint = try self.allocator.dupe(u8, entry.doc.userinfo_endpoint);
        copy.jwks_uri = try self.allocator.dupe(u8, entry.doc.jwks_uri);
        copy.revocation_endpoint = try self.allocator.dupe(u8, entry.doc.revocation_endpoint);
        copy.end_session_endpoint = try self.allocator.dupe(u8, entry.doc.end_session_endpoint);
        copy.device_authorization_endpoint = try self.allocator.dupe(u8, entry.doc.device_authorization_endpoint);
        copy.pushed_authorization_request_endpoint = try self.allocator.dupe(u8, entry.doc.pushed_authorization_request_endpoint);
        if (entry.doc.raw_json) |r| copy.raw_json = try self.allocator.dupe(u8, r);
        if (entry.doc.signing_algs.len > 0) copy.signing_algs = try dupeStringList(self.allocator, entry.doc.signing_algs);
        return copy;
    }

    pub fn put(self: *DiscoveryCache, key: []const u8, doc: Discovery, expires_at_ms: i64) !void {
        self.mutex.lock();
        defer self.mutex.unlock();
        if (self.map.getPtr(key)) |existing| {
            var old = existing.doc;
            old.deinit(self.allocator);
            existing.doc = doc;
            existing.expires_at_ms = expires_at_ms;
            return;
        }
        const duped = try self.allocator.dupe(u8, key);
        errdefer self.allocator.free(duped);
        try self.map.put(duped, .{ .doc = doc, .expires_at_ms = expires_at_ms });
    }
};

pub fn discoveryTtlFromHeaders(headers: []const http.Header, now_ms: i64, default_ttl_ms: i64) i64 {
    if (default_ttl_ms <= 0) return 0;
    var cache_control: ?[]const u8 = null;
    for (headers) |h| {
        if (std.ascii.eqlIgnoreCase(h.name, "Cache-Control")) cache_control = h.value;
    }
    const cc = cache_control orelse return default_ttl_ms;
    if (std.mem.indexOf(u8, cc, "no-store") != null or std.mem.indexOf(u8, cc, "no-cache") != null) return 0;
    var max_age_ms: ?i64 = null;
    var it = std.mem.splitScalar(u8, cc, ',');
    while (it.next()) |part| {
        const trimmed = util.trimSpace(part);
        if (std.mem.startsWith(u8, trimmed, "max-age=")) {
            const v = trimmed["max-age=".len..];
            if (std.fmt.parseInt(i64, util.trimSpace(v), 10)) |secs| {
                if (secs >= 0) max_age_ms = secs * 1000;
            } else |_| {}
        }
    }
    _ = now_ms;
    if (max_age_ms) |m| return @min(default_ttl_ms, m);
    return default_ttl_ms;
}

// ---------------------------------------------------------------------
// JWKS + JWT verification
// ---------------------------------------------------------------------

pub const JwkKey = struct {
    kty: []const u8 = "",
    alg: ?[]const u8 = null,
    kid: ?[]const u8 = null,
    use_: ?[]const u8 = null,
    // RSA
    n: []const u8 = "",
    e: []const u8 = "",
    // EC
    crv: ?[]const u8 = null,
    x: []const u8 = "",
    y: []const u8 = "",
    // OKP
    x_only: []const u8 = "",
};

pub const JwksCache = struct {
    mutex: std.Thread.Mutex = .{},
    map: std.StringHashMap(Entry) = undefined,
    allocator: std.mem.Allocator,

    pub const Entry = struct {
        body: []const u8 = "",
        fetched_at_ms: i64 = 0,
    };

    pub fn init(allocator: std.mem.Allocator) JwksCache {
        return .{ .allocator = allocator, .map = .init(allocator) };
    }

    pub fn deinit(self: *JwksCache) void {
        self.mutex.lock();
        defer self.mutex.unlock();
        var it = self.map.iterator();
        while (it.next()) |entry| {
            self.allocator.free(entry.key_ptr.*);
            self.allocator.free(entry.value_ptr.body);
        }
        self.map.deinit();
    }

    pub fn get(self: *JwksCache, jwks_uri: []const u8) !?[]const u8 {
        self.mutex.lock();
        defer self.mutex.unlock();
        const entry = self.map.get(jwks_uri) orelse return null;
        return try self.allocator.dupe(u8, entry.body);
    }

    pub fn put(self: *JwksCache, jwks_uri: []const u8, body: []const u8, now_ms: i64) !void {
        self.mutex.lock();
        defer self.mutex.unlock();
        const duped_body = try self.allocator.dupe(u8, body);
        errdefer self.allocator.free(duped_body);
        if (self.map.getPtr(jwks_uri)) |existing| {
            self.allocator.free(existing.body);
            existing.body = duped_body;
            existing.fetched_at_ms = now_ms;
            return;
        }
        const duped_key = try self.allocator.dupe(u8, jwks_uri);
        errdefer self.allocator.free(duped_key);
        try self.map.put(duped_key, .{ .body = duped_body, .fetched_at_ms = now_ms });
    }

    pub fn fetchedAt(self: *JwksCache, jwks_uri: []const u8) ?i64 {
        self.mutex.lock();
        defer self.mutex.unlock();
        const entry = self.map.get(jwks_uri) orelse return null;
        return entry.fetched_at_ms;
    }
};

fn findKeys(jwks: jsonx.Value, allocator: std.mem.Allocator, kid: []const u8) ![]JwkKey {
    var list: std.ArrayList(JwkKey) = .empty;
    errdefer {
        for (list.items) |k| freeJwk(allocator, &k);
        list.deinit(allocator);
    }
    const keys = jsonx.objectGet(jwks, "keys") orelse return &.{};
    if (keys != .array) return &.{};
    for (keys.array.items) |entry| {
        if (entry != .object) continue;
        const entry_kid = jsonx.objectGet(entry, "kid") orelse continue;
        const entry_kid_str = jsonx.asString(entry_kid) orelse continue;
        if (!std.mem.eql(u8, entry_kid_str, kid)) continue;
        var key: JwkKey = .{};
        const kty = jsonx.objectGet(entry, "kty") orelse continue;
        key.kty = jsonx.asString(kty) orelse continue;
        if (jsonx.objectGet(entry, "alg")) |a| key.alg = jsonx.asString(a);
        if (jsonx.objectGet(entry, "use")) |u| key.use_ = jsonx.asString(u);
        key.kid = entry_kid_str;
        if (jsonx.objectGet(entry, "n")) |n| key.n = jsonx.asString(n) orelse "";
        if (jsonx.objectGet(entry, "e")) |ev| key.e = jsonx.asString(ev) orelse "";
        if (jsonx.objectGet(entry, "crv")) |c| key.crv = jsonx.asString(c);
        if (jsonx.objectGet(entry, "x")) |x| key.x = jsonx.asString(x) orelse "";
        if (jsonx.objectGet(entry, "y")) |y| key.y = jsonx.asString(y) orelse "";
        const kty_str = key.kty;
        if (std.mem.eql(u8, kty_str, "RSA")) {
            if (key.n.len == 0 or key.e.len == 0) continue;
        } else if (std.mem.eql(u8, kty_str, "EC")) {
            if (key.x.len == 0 or key.y.len == 0) continue;
        } else if (std.mem.eql(u8, kty_str, "OKP")) {
            if (key.x.len == 0) continue;
            key.x_only = key.x;
        } else {
            continue;
        }
        try list.append(allocator, key);
    }
    return list.toOwnedSlice(allocator) catch return error.OutOfMemory;
}

fn freeJwk(allocator: std.mem.Allocator, key: *const JwkKey) void {
    _ = allocator;
    _ = key;
}

fn algAllowed(allowed: []const []const u8, alg: []const u8) bool {
    if (std.mem.eql(u8, alg, "none")) return false;
    if (std.mem.startsWith(u8, alg, "HS")) return false;
    for (allowed) |a| {
        if (std.mem.eql(u8, a, alg)) return true;
    }
    return false;
}

fn b64urlDecodeAlloc(allocator: std.mem.Allocator, text: []const u8) ?[]const u8 {
    if (std.mem.indexOfScalar(u8, text, '=') != null) return null;
    return util.b64urlDecode(allocator, text);
}

fn forbiddenHeaderPresent(header_json: jsonx.Value) bool {
    const forbidden = [_][]const u8{ "jwk", "jku", "x5u", "x5c", "crit" };
    for (forbidden) |k| {
        if (jsonx.objectGet(header_json, k) != null) return true;
    }
    return false;
}

pub const ClaimsOptions = struct {
    issuer: []const u8,
    audience: []const u8,
    nonce: []const u8 = "",
    nonce_required: bool = false,
    max_age_seconds: i64 = -1,
    clock_skew_seconds: i64 = 60,
};

pub fn validateIdTokenClaims(
    allocator: std.mem.Allocator,
    detail: *AidError,
    claims: jsonx.Value,
    opts: ClaimsOptions,
    now_ms: i64,
) Failure!void {
    var scratch = AidError.init(allocator);
    defer scratch.deinit();
    const iss = jsonx.objectGet(claims, "iss") orelse
        return detail.set(.authentication, "ID token is missing the iss claim");
    const iss_str = jsonx.asString(iss) orelse
        return detail.set(.authentication, "ID token iss claim is not a string");
    const normalized = urlm.normalizeIssuer(allocator, iss_str, &scratch) catch {
        return detail.set(.authentication, "ID token issuer does not match configured issuer");
    };
    defer allocator.free(normalized);
    const expected = urlm.normalizeIssuer(allocator, opts.issuer, &scratch) catch {
        return detail.set(.authentication, "ID token issuer does not match configured issuer");
    };
    defer allocator.free(expected);
    if (!std.mem.eql(u8, normalized, expected)) {
        return detail.set(.authentication, "ID token issuer does not match configured issuer");
    }

    const sub = jsonx.objectGet(claims, "sub") orelse
        return detail.set(.authentication, "ID token is missing the sub claim");
    const sub_str = jsonx.asString(sub) orelse
        return detail.set(.authentication, "ID token is missing the sub claim");
    if (sub_str.len == 0) {
        return detail.set(.authentication, "ID token is missing the sub claim");
    }

    const aud = jsonx.objectGet(claims, "aud") orelse
        return detail.set(.authentication, "ID token is missing the aud claim");
    var aud_match = false;
    var aud_count: usize = 0;
    switch (aud) {
        .string => {
            aud_count = 1;
            aud_match = std.mem.eql(u8, aud.string, opts.audience);
        },
        .array => {
            aud_count = aud.array.items.len;
            for (aud.array.items) |item| {
                if (jsonx.asString(item)) |s| {
                    if (std.mem.eql(u8, s, opts.audience)) aud_match = true;
                }
            }
        },
        else => return detail.set(.authentication, "ID token aud claim is invalid"),
    }
    if (!aud_match) {
        return detail.set(.authentication, "ID token audience does not match client ID");
    }
    if (aud_count > 1) {
        const azp = jsonx.objectGet(claims, "azp") orelse
            return detail.set(.authentication, "ID token azp claim is required when aud has multiple values");
        const azp_str = jsonx.asString(azp) orelse
            return detail.set(.authentication, "ID token azp claim does not match subject");
        if (!std.mem.eql(u8, azp_str, opts.audience)) {
            return detail.set(.authentication, "ID token azp claim does not match client ID");
        }
    }
    // Whenever azp is present it must name this client (mirrors Go jwt.go).
    if (jsonx.objectGet(claims, "azp")) |azp_any| {
        const azp_str = jsonx.asString(azp_any) orelse
            return detail.set(.authentication, "ID token azp claim does not match client ID");
        if (!std.mem.eql(u8, azp_str, opts.audience)) {
            return detail.set(.authentication, "ID token azp claim does not match client ID");
        }
    }

    const exp = jsonx.objectGet(claims, "exp") orelse
        return detail.set(.authentication, "ID token is missing the exp claim");
    const exp_secs = jsonx.asNumber(exp) orelse
        return detail.set(.authentication, "ID token is missing the exp claim");
    if (!std.math.isFinite(exp_secs)) {
        return detail.set(.authentication, "ID token is missing the exp claim");
    }
    const iat = jsonx.objectGet(claims, "iat") orelse
        return detail.set(.authentication, "ID token is missing the iat claim");
    const iat_secs = jsonx.asNumber(iat) orelse
        return detail.set(.authentication, "ID token is missing the iat claim");
    if (!std.math.isFinite(iat_secs)) {
        return detail.set(.authentication, "ID token is missing the iat claim");
    }

    const now_s = @as(f64, @floatFromInt(@divTrunc(now_ms, 1000)));
    const skew = @as(f64, @floatFromInt(opts.clock_skew_seconds));
    if (now_s > exp_secs + skew) {
        return detail.set(.authentication, "ID token has expired");
    }
    if (iat_secs > now_s + skew) {
        return detail.set(.authentication, "ID token iat is in the future");
    }
    if (jsonx.objectGet(claims, "nbf")) |nbf| {
        const nbf_secs = jsonx.asNumber(nbf) orelse
            return detail.set(.authentication, "ID token nbf claim is invalid");
        if (nbf_secs > now_s + skew) {
            return detail.set(.authentication, "ID token is not yet valid");
        }
    }

    if (opts.nonce_required) {
        const nonce_claim = jsonx.objectGet(claims, "nonce") orelse
            return detail.set(.authentication, "ID token is missing the nonce claim");
        const nonce_str = jsonx.asString(nonce_claim) orelse
            return detail.set(.authentication, "ID token is missing the nonce claim");
        if (!util.ctEqual(nonce_str, opts.nonce)) {
            return detail.set(.authentication, "ID token nonce does not match");
        }
    }

    if (opts.max_age_seconds >= 0) {
        const auth_time = jsonx.objectGet(claims, "auth_time") orelse
            return detail.set(.authentication, "ID token is missing the auth_time claim");
        const auth_secs = jsonx.asNumber(auth_time) orelse
            return detail.set(.authentication, "ID token is missing the auth_time claim");
        const age = now_s - auth_secs;
        if (age > @as(f64, @floatFromInt(opts.max_age_seconds)) + skew) {
            return detail.setf(.authentication, "ID token auth_time exceeds max_age ({d}s)", .{opts.max_age_seconds});
        }
    }
}

fn verifySignatureWithJwks(
    allocator: std.mem.Allocator,
    detail: *AidError,
    jwks_body: []const u8,
    kid: []const u8,
    alg: []const u8,
    signing_input: []const u8,
    signature_b64: []const u8,
    allowed_algs: []const []const u8,
) Failure!bool {
    if (!algAllowed(allowed_algs, alg)) {
        return detail.setf(.authentication, "ID token signing algorithm {s} is not allowed", .{alg});
    }
    const jwks = jsonx.parse(allocator, jwks_body) catch
        return detail.set(.authentication, "JWKS document is not valid JSON");
    defer jsonx.freeValue(allocator, jwks);
    const candidates = try findKeys(jwks, allocator, kid);
    defer if (candidates.len > 0) allocator.free(candidates);
    if (candidates.len == 0) return false;

    const signature = b64urlDecodeAlloc(allocator, signature_b64) orelse
        return detail.set(.authentication, "ID token signature is not valid base64url");
    defer allocator.free(signature);

    for (candidates) |key| {
        if (key.use_) |u| {
            if (!std.mem.eql(u8, u, "sig")) continue;
        }
        if (key.alg) |kalg| {
            if (!std.mem.eql(u8, kalg, alg)) continue;
        }
        const verified = try verifyWithKey(allocator, detail, key, alg, signing_input, signature);
        if (verified) return true;
    }
    return false;
}

fn verifyWithKey(
    allocator: std.mem.Allocator,
    detail: *AidError,
    key: JwkKey,
    alg: []const u8,
    signing_input: []const u8,
    signature: []const u8,
) Failure!bool {
    _ = detail;
    if (std.mem.eql(u8, key.kty, "RSA")) {
        if (key.n.len == 0 or key.e.len == 0) return false;
        const n_bytes = b64urlDecodeAlloc(allocator, key.n) orelse return false;
        defer allocator.free(n_bytes);
        const e_bytes = b64urlDecodeAlloc(allocator, key.e) orelse return false;
        defer allocator.free(e_bytes);
        if (n_bytes.len < 256) return false;
        if (e_bytes.len == 0) return false;
        var e_value: usize = 0;
        for (e_bytes) |b| {
            e_value = (e_value << 8) | b;
            if (e_value > (1 << 62)) return false;
        }
        if (e_value < 3 or e_value % 2 == 0) return false;
        if (signature.len != n_bytes.len) return false;
        const hash_alg = crypto.HashAlg.fromAlgName(alg) orelse return false;
        const ok = if (std.mem.startsWith(u8, alg, "RS")) blk: {
            if (!std.mem.eql(u8, alg, "RS256") and !std.mem.eql(u8, alg, "RS384") and !std.mem.eql(u8, alg, "RS512")) break :blk false;
            break :blk crypto.rsaVerifyPkcs1(allocator, n_bytes, e_bytes, signature, hash_alg, signing_input) catch false;
        } else if (std.mem.startsWith(u8, alg, "PS")) blk: {
            if (!std.mem.eql(u8, alg, "PS256") and !std.mem.eql(u8, alg, "PS384") and !std.mem.eql(u8, alg, "PS512")) break :blk false;
            break :blk crypto.rsaVerifyPss(allocator, n_bytes, e_bytes, signature, hash_alg, signing_input) catch false;
        } else false;
        return ok;
    }
    if (std.mem.eql(u8, key.kty, "EC")) {
        if (key.x.len == 0 or key.y.len == 0) return false;
        const x_bytes = b64urlDecodeAlloc(allocator, key.x) orelse return false;
        defer allocator.free(x_bytes);
        const y_bytes = b64urlDecodeAlloc(allocator, key.y) orelse return false;
        defer allocator.free(y_bytes);
        const crv_ok = switch (std.mem.eql(u8, alg, "ES256")) {
            true => key.crv != null and std.mem.eql(u8, key.crv.?, "P-256"),
            false => switch (std.mem.eql(u8, alg, "ES384")) {
                true => key.crv != null and std.mem.eql(u8, key.crv.?, "P-384"),
                false => switch (std.mem.eql(u8, alg, "ES512")) {
                    true => key.crv != null and std.mem.eql(u8, key.crv.?, "P-521"),
                    else => false,
                },
            },
        };
        if (!crv_ok) return false;
        const coord_len: usize = if (std.mem.eql(u8, alg, "ES256")) 32 else if (std.mem.eql(u8, alg, "ES384")) 48 else 66;
        if (x_bytes.len > coord_len or y_bytes.len > coord_len) return false;
        if (signature.len != coord_len * 2) return false;
        return crypto.ecdsaVerify(allocator, alg, x_bytes, y_bytes, signature, signing_input) catch false;
    }
    if (std.mem.eql(u8, key.kty, "OKP")) {
        if (key.crv == null or !std.mem.eql(u8, key.crv.?, "Ed25519")) return false;
        if (!std.mem.eql(u8, alg, "EdDSA")) return false;
        const pk = b64urlDecodeAlloc(allocator, key.x_only) orelse return false;
        defer allocator.free(pk);
        if (pk.len != 32) return false;
        return crypto.ed25519Verify(signature, signing_input, pk);
    }
    return false;
}

/// Verifies an ID token: structure, header policy, signature via JWKS,
/// and claims validation. On success returns the parsed claims value
/// (caller owns it).
pub fn verifyIdToken(
    allocator: std.mem.Allocator,
    env: *const util.Env,
    transport: ?*const http.Transport,
    detail: *AidError,
    jwks_cache: *JwksCache,
    jwks_uri: []const u8,
    token: []const u8,
    allowed_algs: []const []const u8,
    claims_opts: ClaimsOptions,
    timeout_ms: i64,
    max_retries: usize,
) Failure!jsonx.Value {
    const parts = try splitJwt(token, detail);
    const header_decoded = b64urlDecodeAlloc(allocator, parts.header) orelse
        return detail.set(.authentication, "ID token header is not valid base64url");
    defer allocator.free(header_decoded);
    const header_json = jsonx.parse(allocator, header_decoded) catch
        return detail.set(.authentication, "ID token header is not valid JSON");
    defer jsonx.freeValue(allocator, header_json);
    if (forbiddenHeaderPresent(header_json)) {
        return detail.set(.authentication, "ID token header contains a forbidden parameter");
    }
    const alg = jsonx.objectGet(header_json, "alg") orelse
        return detail.set(.authentication, "ID token header is missing the alg parameter");
    const alg_str = jsonx.asString(alg) orelse
        return detail.set(.authentication, "ID token header is missing the alg parameter");
    const kid = jsonx.objectGet(header_json, "kid") orelse
        return detail.set(.authentication, "ID token header is missing the kid parameter");
    const kid_str = jsonx.asString(kid) orelse
        return detail.set(.authentication, "ID token header is missing the kid parameter");

    const signing_input_owner = try std.fmt.allocPrint(allocator, "{s}.{s}", .{ parts.header, parts.payload });
    defer allocator.free(signing_input_owner);

    // Cached JWKS first; refetch on miss (unknown kid) subject to a
    // 5s rotation cooldown.
    const jwks_body = try jwks_cache.get(jwks_uri);
    if (jwks_body) |body| {
        defer allocator.free(body);
        const cached_ok = try verifySignatureWithJwks(allocator, detail, body, kid_str, alg_str, signing_input_owner, parts.signature, allowed_algs);
        if (cached_ok) return try finishVerified(allocator, detail, token, claims_opts, env.now());
        detail.reset();
    }
    const last_fetch = jwks_cache.fetchedAt(jwks_uri);
    const now_ms = env.now();
    const cooldown_ok = if (last_fetch) |lf| now_ms - lf >= 5000 else true;
    if (cooldown_ok) {
        var resp = http.doHttp(allocator, env, transport, "GET", jwks_uri, &.{
            .{ .name = "Accept", .value = "application/json" },
        }, null, timeout_ms, http.DEFAULT_MAX_RESPONSE_BYTES, max_retries, detail) catch |e| {
            if (e == error.OutOfMemory) return e;
            const cause = errors.sanitizeMessage(allocator, detail.message) catch return error.OutOfMemory;
            defer allocator.free(cause);
            return detail.setCause(.authentication, "Failed to fetch signing keys", cause);
        };
        defer resp.deinit(allocator);
        if (resp.status != 200) {
            return detail.setf(.authentication, "JWKS request failed with HTTP {d}", .{resp.status});
        }
        try jwks_cache.put(jwks_uri, resp.body, now_ms);
        const fresh_ok = try verifySignatureWithJwks(allocator, detail, resp.body, kid_str, alg_str, signing_input_owner, parts.signature, allowed_algs);
        if (fresh_ok) return try finishVerified(allocator, detail, token, claims_opts, now_ms);
    }
    return detail.set(.authentication, "ID token signature verification failed");
}

const JwtParts = struct {
    header: []const u8,
    payload: []const u8,
    signature: []const u8,
};

fn splitJwt(token: []const u8, detail: *AidError) Failure!JwtParts {
    var count: usize = 0;
    for (token) |c| {
        if (c == '.') count += 1;
    }
    if (count != 2) {
        return detail.set(.authentication, "ID token is not a valid JWT");
    }
    const first = std.mem.indexOfScalar(u8, token, '.').?;
    const second = first + 1 + (std.mem.indexOfScalar(u8, token[first + 1 ..], '.') orelse unreachable);
    if (first == 0 or second == first + 1 or second + 1 >= token.len) {
        return detail.set(.authentication, "ID token is not a valid JWT");
    }
    return .{
        .header = token[0..first],
        .payload = token[first + 1 .. second],
        .signature = token[second + 1 ..],
    };
}

fn finishVerified(
    allocator: std.mem.Allocator,
    detail: *AidError,
    token: []const u8,
    claims_opts: ClaimsOptions,
    now_ms: i64,
) Failure!jsonx.Value {
    const parts = try splitJwt(token, detail);
    const payload_decoded = b64urlDecodeAlloc(allocator, parts.payload) orelse
        return detail.set(.authentication, "ID token payload is not valid base64url");
    defer allocator.free(payload_decoded);
    const claims = jsonx.parse(allocator, payload_decoded) catch
        return detail.set(.authentication, "ID token payload is not valid JSON");
    errdefer jsonx.freeValue(allocator, claims);
    try validateIdTokenClaims(allocator, detail, claims, claims_opts, now_ms);
    return claims;
}

/// Verifies an ID token against previously-fetched JWKS JSON without a
/// network fetch (used by the conformance runner against fixtures).
pub fn verifyIdTokenWithJwksJson(
    allocator: std.mem.Allocator,
    detail: *AidError,
    jwks_body: []const u8,
    token: []const u8,
    allowed_algs: []const []const u8,
    claims_opts: ClaimsOptions,
    now_ms: i64,
) Failure!jsonx.Value {
    const parts = try splitJwt(token, detail);
    const header_decoded = b64urlDecodeAlloc(allocator, parts.header) orelse
        return detail.set(.authentication, "ID token header is not valid base64url");
    defer allocator.free(header_decoded);
    const header_json = jsonx.parse(allocator, header_decoded) catch
        return detail.set(.authentication, "ID token header is not valid JSON");
    defer jsonx.freeValue(allocator, header_json);
    if (forbiddenHeaderPresent(header_json)) {
        return detail.set(.authentication, "ID token header contains a forbidden parameter");
    }
    const alg = jsonx.objectGet(header_json, "alg") orelse
        return detail.set(.authentication, "ID token header is missing the alg parameter");
    const alg_str = jsonx.asString(alg) orelse
        return detail.set(.authentication, "ID token header is missing the alg parameter");
    const kid = jsonx.objectGet(header_json, "kid") orelse
        return detail.set(.authentication, "ID token header is missing the kid parameter");
    const kid_str = jsonx.asString(kid) orelse
        return detail.set(.authentication, "ID token header is missing the kid parameter");
    const signing_input_owner = try std.fmt.allocPrint(allocator, "{s}.{s}", .{ parts.header, parts.payload });
    defer allocator.free(signing_input_owner);
    const ok = try verifySignatureWithJwks(allocator, detail, jwks_body, kid_str, alg_str, signing_input_owner, parts.signature, allowed_algs);
    if (!ok) {
        return detail.set(.authentication, "ID token signature verification failed");
    }
    return try finishVerified(allocator, detail, token, claims_opts, now_ms);
}

// ---------------------------------------------------------------------
// PKCE, seal/open, token-response normalization
// ---------------------------------------------------------------------

/// Creates a PKCE code verifier (43-char base64url from 32 random bytes).
pub fn createCodeVerifier(allocator: std.mem.Allocator, env: *const util.Env) ![]const u8 {
    return randomString(allocator, env, 32);
}

pub fn pkceChallenge(allocator: std.mem.Allocator, verifier_text: []const u8) ![]const u8 {
    const digest = try crypto.hashAlloc(allocator, .sha256, verifier_text);
    defer allocator.free(digest);
    return util.b64urlEncode(allocator, digest);
}

pub fn randomString(allocator: std.mem.Allocator, env: *const util.Env, length: usize) ![]const u8 {
    const bytes = try allocator.alloc(u8, length);
    errdefer allocator.free(bytes);
    _ = env.random(bytes);
    return util.b64urlEncode(allocator, bytes);
}

pub fn sealPayload(
    allocator: std.mem.Allocator,
    secret: []const u8,
    payload_json: []const u8,
    expires_at_ms: i64,
) ![]const u8 {
    const key = try crypto.hashAlloc(allocator, .sha256, secret);
    defer allocator.free(key);
    var nonce: [12]u8 = undefined;
    std.crypto.random.bytes(&nonce);
    // Envelope: {"exp":<ms>,"data":<payload>}
    var env_buf: std.ArrayList(u8) = .empty;
    defer env_buf.deinit(allocator);
    try env_buf.appendSlice(allocator, "{\"exp\":");
    var exp_buf: [24]u8 = undefined;
    const exp_text = std.fmt.bufPrint(&exp_buf, "{d}", .{expires_at_ms}) catch unreachable;
    try env_buf.appendSlice(allocator, exp_text);
    try env_buf.appendSlice(allocator, ",\"data\":");
    try env_buf.appendSlice(allocator, payload_json);
    try env_buf.append(allocator, '}');
    const ciphertext = try allocator.alloc(u8, env_buf.items.len);
    defer allocator.free(ciphertext);
    var tag: [16]u8 = undefined;
    std.crypto.aead.aes_gcm.Aes256Gcm.encrypt(ciphertext, &tag, env_buf.items, "", nonce, key[0..32].*);
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    const nonce_enc = try util.b64urlEncode(allocator, &nonce);
    defer allocator.free(nonce_enc);
    try out.appendSlice(allocator, nonce_enc);
    try out.append(allocator, '.');
    const ct_enc = try util.b64urlEncode(allocator, ciphertext);
    defer allocator.free(ct_enc);
    try out.appendSlice(allocator, ct_enc);
    try out.append(allocator, '.');
    const tag_enc = try util.b64urlEncode(allocator, &tag);
    defer allocator.free(tag_enc);
    try out.appendSlice(allocator, tag_enc);
    return out.toOwnedSlice(allocator);
}

pub fn openPayload(
    allocator: std.mem.Allocator,
    secret: []const u8,
    sealed: []const u8,
    now_ms: i64,
) !?[]const u8 {
    var parts: [3][]const u8 = undefined;
    var count: usize = 0;
    var it = std.mem.splitScalar(u8, sealed, '.');
    while (it.next()) |piece| {
        if (count >= 3) return null;
        parts[count] = piece;
        count += 1;
    }
    if (count != 3) return null;
    const nonce = b64urlDecodeAlloc(allocator, parts[0]) orelse return null;
    defer allocator.free(nonce);
    if (nonce.len != 12) return null;
    const ciphertext = b64urlDecodeAlloc(allocator, parts[1]) orelse return null;
    defer allocator.free(ciphertext);
    const tag = b64urlDecodeAlloc(allocator, parts[2]) orelse return null;
    defer allocator.free(tag);
    if (tag.len != 16) return null;
    const key = try crypto.hashAlloc(allocator, .sha256, secret);
    defer allocator.free(key);
    var nonce_arr: [12]u8 = undefined;
    @memcpy(&nonce_arr, nonce);
    var tag_arr: [16]u8 = undefined;
    @memcpy(&tag_arr, tag);
    const plaintext = try allocator.alloc(u8, ciphertext.len);
    errdefer allocator.free(plaintext);
    std.crypto.aead.aes_gcm.Aes256Gcm.decrypt(plaintext, ciphertext, tag_arr, "", nonce_arr, key[0..32].*) catch {
        allocator.free(plaintext);
        return null;
    };
    const env = jsonx.parse(allocator, plaintext) catch {
        allocator.free(plaintext);
        return null;
    };
    defer jsonx.freeValue(allocator, env);
    const exp = jsonx.objectGet(env, "exp") orelse {
        allocator.free(plaintext);
        return null;
    };
    const exp_ms = jsonx.asNumber(exp) orelse {
        allocator.free(plaintext);
        return null;
    };
    if (@as(f64, @floatFromInt(now_ms)) >= exp_ms) {
        allocator.free(plaintext);
        return null;
    }
    const data = jsonx.objectGet(env, "data") orelse {
        allocator.free(plaintext);
        return null;
    };
    const payload = try jsonx.stringify(allocator, data);
    allocator.free(plaintext);
    return payload;
}

pub fn normalizeTokenResponse(
    allocator: std.mem.Allocator,
    detail: *AidError,
    body: []const u8,
    now_ms: i64,
    previous_refresh_token: []const u8,
) Failure!types.Tokens {
    const parsed = jsonx.parse(allocator, body) catch
        return detail.set(.authentication, "Token response is not valid JSON");
    defer jsonx.freeValue(allocator, parsed);
    if (parsed != .object) {
        return detail.set(.authentication, "Token response is not valid JSON");
    }
    var tokens: types.Tokens = .{};
    errdefer tokens.deinit(allocator);

    const at = jsonx.objectGet(parsed, "access_token") orelse
        return detail.set(.authentication, "Token response is missing access_token");
    const at_str = jsonx.asString(at) orelse
        return detail.set(.authentication, "Token response is missing access_token");
    if (at_str.len == 0) {
        return detail.set(.authentication, "Token response is missing access_token");
    }
    tokens.access_token = try allocator.dupe(u8, at_str);
    if (jsonx.objectGet(parsed, "token_type")) |tt| {
        if (jsonx.asString(tt)) |s| {
            if (s.len > 0) tokens.token_type = try allocator.dupe(u8, s);
        }
    }
    if (jsonx.objectGet(parsed, "id_token")) |it| {
        if (jsonx.asString(it)) |s| tokens.id_token = try allocator.dupe(u8, s);
    }
    if (jsonx.objectGet(parsed, "refresh_token")) |rt| {
        if (jsonx.asString(rt)) |s| {
            if (s.len > 0) tokens.refresh_token = try allocator.dupe(u8, s);
        }
    }
    if (tokens.refresh_token.len == 0 and previous_refresh_token.len > 0) {
        tokens.refresh_token = try allocator.dupe(u8, previous_refresh_token);
    }
    if (jsonx.objectGet(parsed, "scope")) |sc| {
        if (jsonx.asString(sc)) |s| tokens.scope = try allocator.dupe(u8, s);
    }
    if (jsonx.objectGet(parsed, "expires_in")) |ei| {
        if (jsonx.asNumber(ei)) |n| {
            tokens.has_expires_in = true;
            tokens.expires_in = n;
            tokens.has_expires_at = true;
            tokens.expires_at = now_ms + @as(i64, @intFromFloat(@round(n * 1000.0)));
        }
    }
    tokens.obtained_at = now_ms;
    return tokens;
}

pub fn intFromClaims(value: jsonx.Value, key: []const u8) ?i64 {
    const v = jsonx.objectGet(value, key) orelse return null;
    const n = jsonx.asNumber(v) orelse return null;
    if (!std.math.isFinite(n)) return null;
    return @intFromFloat(@round(n));
}

test "pkce rfc7636 vector" {
    const a = std.testing.allocator;
    const challenge = try pkceChallenge(a, "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk");
    defer a.free(challenge);
    try std.testing.expectEqualStrings("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", challenge);
}

test "seal and open payload" {
    const a = std.testing.allocator;
    const sealed = try sealPayload(a, "test-secret-key-1234", "{\"hello\":\"world\"}", 1_800_000_000_000);
    defer a.free(sealed);
    const opened = (try openPayload(a, "test-secret-key-1234", sealed, 1_700_000_000_000)).?;
    defer a.free(opened);
    try std.testing.expectEqualStrings("{\"hello\":\"world\"}", opened);
    // Tampered envelope fails closed.
    var tampered = try a.dupe(u8, sealed);
    defer a.free(tampered);
    tampered[tampered.len / 2] = if (tampered[tampered.len / 2] == 'A') 'B' else 'A';
    try std.testing.expect((try openPayload(a, "test-secret-key-1234", tampered, 1_700_000_000_000)) == null);
    // Expired fails closed.
    try std.testing.expect((try openPayload(a, "test-secret-key-1234", sealed, 1_900_000_000_000)) == null);
}

test "token response normalization" {
    const a = std.testing.allocator;
    var detail = AidError.init(a);
    defer detail.deinit();
    var tokens = try normalizeTokenResponse(a, &detail, "{\"access_token\":\"at1\",\"expires_in\":3600,\"token_type\":\"Bearer\"}", 1_700_000_000_000, "rt-prev");
    defer tokens.deinit(a);
    try std.testing.expectEqualStrings("at1", tokens.access_token);
    try std.testing.expectEqualStrings("rt-prev", tokens.refresh_token);
    try std.testing.expectEqual(@as(i64, 1_700_003_600_000), tokens.expires_at);
    try std.testing.expectError(error.AuthenticationError, normalizeTokenResponse(a, &detail, "{\"token_type\":\"Bearer\"}", 0, ""));
}
