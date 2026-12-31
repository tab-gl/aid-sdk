const std = @import("std");
const crypto = @import("crypto.zig");
const device = @import("device.zig");
const dpop = @import("dpop.zig");
const errors = @import("errors.zig");
const http = @import("http.zig");
const jsonx = @import("jsonx.zig");
const oidc = @import("oidc.zig");
const storage_mod = @import("storage.zig");
const types = @import("types.zig");
const urlm = @import("url.zig");
const util = @import("util.zig");

const AidError = errors.AidError;
const Failure = errors.Failure;

pub const VERSION = "0.2.8";

const reserved_auth_params = [_][]const u8{
    "client_id", "redirect_uri", "response_type", "scope", "state", "nonce",
    "code_challenge", "code_challenge_method", "code_verifier", "grant_type",
    "request", "request_uri", "prompt", "login_hint", "max_age", "acr_values",
    "ui_locales",
};

fn isReservedAuthParam(key: []const u8) bool {
    for (reserved_auth_params) |r| {
        if (std.ascii.eqlIgnoreCase(key, r)) return true;
    }
    return false;
}

fn validParamKey(key: []const u8) bool {
    if (key.len == 0 or !std.ascii.isAlpha(key[0])) return false;
    for (key[1..]) |c| {
        if (!(std.ascii.isAlphanumeric(c) or c == '_' or c == '.' or c == ':' or c == '-')) return false;
    }
    return true;
}

fn validateAdditionalParams(detail: *AidError, additional: []const http.Kv) Failure!void {
    for (additional) |kv| {
        if (!validParamKey(kv.name)) {
            return detail.setf(.configuration, "Invalid additional authorization parameter name \"{s}\"", .{kv.name});
        }
        if (isReservedAuthParam(kv.name)) {
            return detail.setf(.configuration, "Additional authorization parameter \"{s}\" is reserved", .{kv.name});
        }
    }
}

fn validStorageKeyPrefix(prefix: []const u8) bool {
    if (prefix.len < 1 or prefix.len > 32) return false;
    for (prefix) |c| {
        if (!(std.ascii.isAlphanumeric(c) or c == '.' or c == '_' or c == ':' or c == '-')) return false;
    }
    return true;
}

// ---------------------------------------------------------------------
// Session (de)serialization — Go-compatible storage JSON shape
// ---------------------------------------------------------------------

fn userToJsonValue(allocator: std.mem.Allocator, user: *const types.User) !jsonx.Value {
    var map = jsonx.ObjectMap.init(allocator);
    errdefer map.deinit();
    try map.put("sub", .{ .string = user.sub });
    if (user.name.len > 0) try map.put("name", .{ .string = user.name });
    if (user.given_name.len > 0) try map.put("given_name", .{ .string = user.given_name });
    if (user.family_name.len > 0) try map.put("family_name", .{ .string = user.family_name });
    if (user.middle_name.len > 0) try map.put("middle_name", .{ .string = user.middle_name });
    if (user.nickname.len > 0) try map.put("nickname", .{ .string = user.nickname });
    if (user.preferred_username.len > 0) try map.put("preferred_username", .{ .string = user.preferred_username });
    if (user.username.len > 0) try map.put("username", .{ .string = user.username });
    if (user.email.len > 0) try map.put("email", .{ .string = user.email });
    if (user.has_email_verified) try map.put("email_verified", .{ .bool = user.email_verified });
    if (user.picture.len > 0) try map.put("picture", .{ .string = user.picture });
    if (user.locale.len > 0) try map.put("locale", .{ .string = user.locale });
    if (user.extra_claims) |ec| try map.put("extraClaims", ec);
    return .{ .object = map };
}

fn tokensToJsonValue(allocator: std.mem.Allocator, tokens: *const types.Tokens) !jsonx.Value {
    var map = jsonx.ObjectMap.init(allocator);
    errdefer map.deinit();
    try map.put("accessToken", .{ .string = tokens.access_token });
    try map.put("tokenType", .{ .string = tokens.token_type });
    if (tokens.id_token.len > 0) try map.put("idToken", .{ .string = tokens.id_token });
    if (tokens.refresh_token.len > 0) try map.put("refreshToken", .{ .string = tokens.refresh_token });
    if (tokens.has_expires_in) try map.put("expiresIn", .{ .float = tokens.expires_in });
    if (tokens.has_expires_at) try map.put("expiresAt", .{ .integer = tokens.expires_at });
    try map.put("obtainedAt", .{ .integer = tokens.obtained_at });
    if (tokens.scope.len > 0) try map.put("scope", .{ .string = tokens.scope });
    return .{ .object = map };
}

fn serializeSession(allocator: std.mem.Allocator, session: *const types.Session) ![]const u8 {
    var user_value = try userToJsonValue(allocator, &session.user);
    errdefer user_value.object.deinit();
    var tokens_value = try tokensToJsonValue(allocator, &session.tokens);
    errdefer tokens_value.object.deinit();
    var map = jsonx.ObjectMap.init(allocator);
    errdefer map.deinit();
    try map.put("user", user_value);
    try map.put("tokens", tokens_value);
    if (session.tenant_id.len > 0) try map.put("tenantId", .{ .string = session.tenant_id });
    if (session.auth_time_seconds != 0) try map.put("authTime", .{ .integer = session.auth_time_seconds });
    const text = try jsonx.stringify(allocator, .{ .object = map });
    // Release only the containers we built; string payloads borrow from
    // the session (extraClaims was embedded by reference).
    map.deinit();
    var u_obj = user_value.object;
    u_obj.deinit();
    var t_obj = tokens_value.object;
    t_obj.deinit();
    return text;
}

fn sessionFromJson(allocator: std.mem.Allocator, text: []const u8) ?types.Session {
    const root = jsonx.parse(allocator, text) catch return null;
    defer jsonx.freeValue(allocator, root);
    const user_json = jsonx.objectGet(root, "user") orelse return null;
    const tokens_json = jsonx.objectGet(root, "tokens") orelse return null;
    var session: types.Session = .{};
    errdefer session.deinit(allocator);

    const sub = jsonx.getString(user_json, "sub") orelse return null;
    if (sub.len == 0) return null;
    session.user.sub = allocator.dupe(u8, sub) catch return null;
    session.user.name = allocator.dupe(u8, jsonx.getString(user_json, "name") orelse "") catch return null;
    session.user.given_name = allocator.dupe(u8, jsonx.getString(user_json, "given_name") orelse "") catch return null;
    session.user.family_name = allocator.dupe(u8, jsonx.getString(user_json, "family_name") orelse "") catch return null;
    session.user.middle_name = allocator.dupe(u8, jsonx.getString(user_json, "middle_name") orelse "") catch return null;
    session.user.nickname = allocator.dupe(u8, jsonx.getString(user_json, "nickname") orelse "") catch return null;
    session.user.preferred_username = allocator.dupe(u8, jsonx.getString(user_json, "preferred_username") orelse "") catch return null;
    session.user.username = allocator.dupe(u8, jsonx.getString(user_json, "username") orelse "") catch return null;
    session.user.email = allocator.dupe(u8, jsonx.getString(user_json, "email") orelse "") catch return null;
    if (jsonx.getBool(user_json, "email_verified")) |b| {
        session.user.has_email_verified = true;
        session.user.email_verified = b;
    }
    session.user.picture = allocator.dupe(u8, jsonx.getString(user_json, "picture") orelse "") catch return null;
    session.user.locale = allocator.dupe(u8, jsonx.getString(user_json, "locale") orelse "") catch return null;
    if (jsonx.objectGet(user_json, "extraClaims")) |ec| {
        session.user.extra_claims = jsonx.cloneValue(allocator, ec) catch return null;
    }

    const at = jsonx.getString(tokens_json, "accessToken") orelse return null;
    if (at.len == 0) return null;
    session.tokens.access_token = allocator.dupe(u8, at) catch return null;
    session.tokens.token_type = allocator.dupe(u8, jsonx.getString(tokens_json, "tokenType") orelse "Bearer") catch return null;
    session.tokens.id_token = allocator.dupe(u8, jsonx.getString(tokens_json, "idToken") orelse "") catch return null;
    session.tokens.refresh_token = allocator.dupe(u8, jsonx.getString(tokens_json, "refreshToken") orelse "") catch return null;
    if (jsonx.getFloat(tokens_json, "expiresIn")) |n| {
        session.tokens.has_expires_in = true;
        session.tokens.expires_in = n;
    }
    if (jsonx.getInt(tokens_json, "expiresAt")) |v| {
        session.tokens.has_expires_at = true;
        session.tokens.expires_at = v;
    }
    session.tokens.obtained_at = jsonx.getInt(tokens_json, "obtainedAt") orelse 0;
    session.tokens.scope = allocator.dupe(u8, jsonx.getString(tokens_json, "scope") orelse "") catch return null;

    session.tenant_id = allocator.dupe(u8, jsonx.getString(root, "tenantId") orelse "") catch return null;
    session.auth_time_seconds = jsonx.getInt(root, "authTime") orelse 0;
    return session;
}

// ---------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------

pub const Config = struct {
    issuer: []const u8,
    client_id: []const u8,
    redirect_uri: []const u8,
    scope: []const u8 = "",
    tenant_id: []const u8 = "",
    storage: ?storage_mod.Storage = null,
    storage_key_prefix: []const u8 = "",
    storage_secret: []const u8 = "",
    env: ?*const util.Env = null,
    transport: ?*const http.Transport = null,
    additional_redirect_origins: []const []const u8 = &.{},
    signing_algorithms: []const []const u8 = &.{},
    clock_skew_seconds: i64 = 0,
    max_retries: i64 = 0,
    refresh_ahead_seconds: i64 = 0,
    discovery_ttl_ms: i64 = 0,
    transaction_ttl_ms: i64 = 0,
    request_timeout_ms: i64 = 0,
    session_refresh_interval_seconds: i64 = 0,
    dpop: bool = false,
};

pub const ConfigReport = struct {
    issuer_present: bool = false,
    issuer_valid: bool = false,
    client_id_present: bool = false,
    redirect_uri_valid: bool = false,
    storage_key_prefix_valid: bool = false,
    max_retries_valid: bool = false,
    refresh_ahead_valid: bool = false,
    clock_skew_valid: bool = false,
    clock_skew_within_recommended: bool = true,
    signing_algorithms_valid: bool = false,
    discovery_ok: bool = false,
    pkce_s256_ok: bool = true,
    jwks_ok: bool = false,
};

fn resolveDefaults(cfg: *Config) void {
    if (cfg.scope.len == 0) cfg.scope = types.DEFAULT_SCOPE;
    if (cfg.storage_key_prefix.len == 0) cfg.storage_key_prefix = types.DEFAULT_STORAGE_KEY_PREFIX;
    if (cfg.clock_skew_seconds == 0) cfg.clock_skew_seconds = types.DEFAULT_CLOCK_SKEW_SECONDS;
    if (cfg.max_retries == 0) cfg.max_retries = types.DEFAULT_MAX_RETRIES;
    if (cfg.refresh_ahead_seconds == 0) cfg.refresh_ahead_seconds = types.DEFAULT_REFRESH_AHEAD_SECONDS;
    if (cfg.discovery_ttl_ms == 0) cfg.discovery_ttl_ms = types.DEFAULT_DISCOVERY_TTL_MS;
    if (cfg.transaction_ttl_ms == 0) cfg.transaction_ttl_ms = types.DEFAULT_TRANSACTION_TTL_MS;
    if (cfg.request_timeout_ms == 0) cfg.request_timeout_ms = http.DEFAULT_REQUEST_TIMEOUT_MS;
    if (cfg.session_refresh_interval_seconds == 0) cfg.session_refresh_interval_seconds = 300;
}

fn checkConfig(allocator: std.mem.Allocator, cfg: *const Config, detail: *AidError) Failure!void {
    if (util.trimSpace(cfg.issuer).len == 0) {
        return detail.set(.configuration, "Issuer URL is required (configuration check: issuer-present)");
    }
    var scratch = AidError.init(allocator);
    defer scratch.deinit();
    _ = urlm.normalizeIssuer(allocator, cfg.issuer, &scratch) catch
        return detail.set(.configuration, "Issuer URL is invalid (configuration check: issuer-valid)");
    if (util.trimSpace(cfg.client_id).len == 0) {
        return detail.set(.configuration, "Client ID is required (configuration check: client-id)");
    }
    const redirect = urlm.parse(cfg.redirect_uri) orelse
        return detail.set(.configuration, "Redirect URI is invalid (configuration check: redirect-uri)");
    if (!redirect.isSecure() or redirect.host == null) {
        return detail.set(.configuration, "Redirect URI must be a valid HTTPS (or loopback) URL (configuration check: redirect-uri)");
    }
    if (!validStorageKeyPrefix(cfg.storage_key_prefix)) {
        return detail.set(.configuration, "Storage key prefix must be 1-32 characters of [A-Za-z0-9._:-] (configuration check: storage-key-prefix)");
    }
    if (cfg.max_retries < 0 or cfg.max_retries > 5) {
        return detail.set(.configuration, "Max retries must be between 0 and 5 (configuration check: max-retries)");
    }
    if (cfg.refresh_ahead_seconds < 0) {
        return detail.set(.configuration, "Refresh ahead seconds must be >= 0 (configuration check: refresh-ahead-seconds)");
    }
    if (cfg.clock_skew_seconds < 0) {
        return detail.set(.configuration, "Clock skew seconds must be >= 0 (configuration check: clock-skew-seconds)");
    }
    // Signing algorithms must be a subset of the asymmetric defaults.
    const resolved = try oidc.resolveSigningAlgorithms(allocator, detail, &.{}, cfg.signing_algorithms);
    oidc.freeStringList(allocator, resolved);
}

// ---------------------------------------------------------------------
// Transaction
// ---------------------------------------------------------------------

const Transaction = struct {
    state: []const u8 = "",
    nonce: []const u8 = "",
    code_verifier: []const u8 = "",
    redirect_uri: []const u8 = "",
    created_at_ms: i64 = 0,
    expires_at_ms: i64 = 0,
    max_age_seconds: i64 = -1,

    fn deinit(self: *Transaction, allocator: std.mem.Allocator) void {
        const fields = [_]*[]const u8{ &self.state, &self.nonce, &self.code_verifier, &self.redirect_uri };
        for (fields) |f| {
            if (f.*.len > 0) allocator.free(f.*);
            f.* = "";
        }
        self.* = .{};
    }
};

fn serializeTransaction(allocator: std.mem.Allocator, tx: *const Transaction) ![]const u8 {
    var map = jsonx.ObjectMap.init(allocator);
    errdefer map.deinit();
    try map.put("state", .{ .string = tx.state });
    try map.put("nonce", .{ .string = tx.nonce });
    try map.put("code_verifier", .{ .string = tx.code_verifier });
    try map.put("redirect_uri", .{ .string = tx.redirect_uri });
    try map.put("created_at", .{ .integer = tx.created_at_ms });
    try map.put("expires_at", .{ .integer = tx.expires_at_ms });
    if (tx.max_age_seconds >= 0) try map.put("max_age", .{ .integer = tx.max_age_seconds });
    const text = try jsonx.stringify(allocator, .{ .object = map });
    map.deinit();
    return text;
}

fn transactionFromJson(allocator: std.mem.Allocator, text: []const u8) ?Transaction {
    const root = jsonx.parse(allocator, text) catch return null;
    defer jsonx.freeValue(allocator, root);
    var tx: Transaction = .{};
    errdefer tx.deinit(allocator);
    tx.state = allocator.dupe(u8, jsonx.getString(root, "state") orelse "") catch return null;
    tx.nonce = allocator.dupe(u8, jsonx.getString(root, "nonce") orelse "") catch return null;
    tx.code_verifier = allocator.dupe(u8, jsonx.getString(root, "code_verifier") orelse "") catch return null;
    tx.redirect_uri = allocator.dupe(u8, jsonx.getString(root, "redirect_uri") orelse "") catch return null;
    tx.created_at_ms = jsonx.getInt(root, "created_at") orelse 0;
    tx.expires_at_ms = jsonx.getInt(root, "expires_at") orelse 0;
    tx.max_age_seconds = jsonx.getInt(root, "max_age") orelse -1;
    if (tx.state.len == 0) return null;
    return tx;
}

// ---------------------------------------------------------------------
// Client
// ---------------------------------------------------------------------

pub const AuthStateListener = struct {
    id: usize = 0,
    func: *const fn (ctx: *anyopaque, state: types.SessionState, session: ?*const types.Session) void,
    ctx: *anyopaque = undefined,
};

pub const AuthorizationRequestOptions = struct {
    prompt: []const u8 = "",
    login_hint: []const u8 = "",
    max_age_seconds: i64 = -1,
    additional_parameters: []const http.Kv = &.{},
    state: []const u8 = "",
    nonce: []const u8 = "",
};

pub const SignOutOptions = struct {
    redirect_to: []const u8 = "",
    revoke: bool = true,
};

pub const Client = struct {
    allocator: std.mem.Allocator,
    config: Config,
    env: util.Env,
    issuer_normalized: []const u8 = "",

    owned_transport: ?http.StdTransport = null,
    transport_vtable: http.Transport = undefined,
    owned_storage: ?storage_mod.MemoryStorage = null,
    storage_vtable: storage_mod.Storage = undefined,

    mutex: std.Thread.Mutex = .{},
    refresh_mutex: std.Thread.Mutex = .{},
    dpop_mutex: std.Thread.Mutex = .{},
    dpop_key: ?dpop.KeyPair = null,
    dpop_attempted: bool = false,

    cached_session: ?types.Session = null,
    session_loaded: bool = false,
    epoch: u64 = 0,

    discovery_cache: oidc.DiscoveryCache,
    jwks_cache: oidc.JwksCache,

    listeners: std.ArrayList(AuthStateListener) = .empty,
    next_listener_id: usize = 1,

    device_cancel: device.CancelFlag = .{},
    device_polling: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    device_auth: ?device.Authorization = null,
    last_sign_out_revoked: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),

    pub fn init(allocator: std.mem.Allocator, cfg_in: Config, detail: *AidError) Failure!Client {
        var cfg = cfg_in;
        resolveDefaults(&cfg);
        try checkConfig(allocator, &cfg, detail);

        var self: Client = .{
            .allocator = allocator,
            .config = cfg,
            .env = util.envOrDefault(cfg.env),
            .discovery_cache = oidc.DiscoveryCache.init(allocator),
            .jwks_cache = oidc.JwksCache.init(allocator),
        };
        // errdefer deinit must only free memory we own: drop the borrowed
        // caller slices until their dupes are installed below.
        self.config.issuer = "";
        self.config.client_id = "";
        self.config.redirect_uri = "";
        self.config.scope = "";
        self.config.tenant_id = "";
        self.config.storage_key_prefix = "";
        self.config.storage_secret = "";
        self.config.additional_redirect_origins = &.{};
        self.config.signing_algorithms = &.{};
        self.config.issuer = "";
        self.config.client_id = "";
        self.config.client_secret = "";
        self.config.scope = "";
        self.config.signing_algorithms = &.{};
        errdefer self.deinit();
        self.issuer_normalized = try urlm.normalizeIssuer(allocator, cfg.issuer, detail);
        // Own copies of caller strings.
        self.config.issuer = try allocator.dupe(u8, cfg.issuer);
        self.config.client_id = try allocator.dupe(u8, cfg.client_id);
        self.config.redirect_uri = try allocator.dupe(u8, cfg.redirect_uri);
        self.config.scope = try allocator.dupe(u8, cfg.scope);
        self.config.tenant_id = try allocator.dupe(u8, cfg.tenant_id);
        self.config.storage_key_prefix = try allocator.dupe(u8, cfg.storage_key_prefix);
        self.config.storage_secret = try allocator.dupe(u8, cfg.storage_secret);
        if (cfg.additional_redirect_origins.len > 0) {
            self.config.additional_redirect_origins = try oidc.dupeStringList(allocator, cfg.additional_redirect_origins);
        }
        if (cfg.signing_algorithms.len > 0) {
            self.config.signing_algorithms = try oidc.dupeStringList(allocator, cfg.signing_algorithms);
        }
        if (cfg.storage) |st| {
            self.storage_vtable = st;
        } else {
            self.owned_storage = storage_mod.MemoryStorage.init(allocator);
            self.storage_vtable = self.owned_storage.?.storage();
        }
        if (cfg.transport) |t| {
            self.transport_vtable = t.*;
        } else {
            self.owned_transport = http.StdTransport.init(allocator);
            self.transport_vtable = self.owned_transport.?.transport();
        }
        return self;
    }

    pub fn deinit(self: *Client) void {
        self.device_cancel.cancel();
        self.mutex.lock();
        if (self.cached_session) |*s| s.deinit(self.allocator);
        self.cached_session = null;
        self.mutex.unlock();
        if (self.device_auth) |*a| a.deinit(self.allocator);
        self.device_auth = null;
        self.discovery_cache.deinit();
        self.jwks_cache.deinit();
        self.listeners.deinit(self.allocator);
        if (self.owned_storage) |*s| s.deinit();
        if (self.owned_transport) |*t| t.deinit();
        const a = self.allocator;
        if (self.issuer_normalized.len > 0) a.free(self.issuer_normalized);
        if (self.config.issuer.len > 0) a.free(self.config.issuer);
        if (self.config.client_id.len > 0) a.free(self.config.client_id);
        if (self.config.redirect_uri.len > 0) a.free(self.config.redirect_uri);
        if (self.config.scope.len > 0) a.free(self.config.scope);
        if (self.config.tenant_id.len > 0) a.free(self.config.tenant_id);
        if (self.config.storage_key_prefix.len > 0) a.free(self.config.storage_key_prefix);
        if (self.config.storage_secret.len > 0) a.free(self.config.storage_secret);
        oidc.freeStringList(a, self.config.additional_redirect_origins);
        oidc.freeStringList(a, self.config.signing_algorithms);
    }

    fn transport(self: *Client) *http.Transport {
        return &self.transport_vtable;
    }

    fn sessionKey(self: *Client) ![]const u8 {
        return types.prefixedKey(self.allocator, self.config.storage_key_prefix, "session");
    }

    fn transactionKey(self: *Client) ![]const u8 {
        return types.prefixedKey(self.allocator, self.config.storage_key_prefix, "transaction");
    }

    /// Validates the configuration and probes discovery + JWKS reachability.
    pub fn validateConfiguration(self: *Client, detail: *AidError) Failure!ConfigReport {
        var report: ConfigReport = .{};
        var scratch = AidError.init(self.allocator);
        defer scratch.deinit();
        const cfg = &self.config;
        report.issuer_present = util.trimSpace(cfg.issuer).len > 0;
        if (report.issuer_present) {
            const n = urlm.normalizeIssuer(self.allocator, cfg.issuer, &scratch) catch null;
            if (n) |owned| {
                report.issuer_valid = true;
                self.allocator.free(owned);
            }
        }
        report.client_id_present = util.trimSpace(cfg.client_id).len > 0;
        if (urlm.parse(cfg.redirect_uri)) |r| report.redirect_uri_valid = r.isSecure();
        report.storage_key_prefix_valid = validStorageKeyPrefix(cfg.storage_key_prefix);
        report.max_retries_valid = cfg.max_retries >= 0 and cfg.max_retries <= 5;
        report.refresh_ahead_valid = cfg.refresh_ahead_seconds >= 0;
        report.clock_skew_valid = cfg.clock_skew_seconds >= 0;
        report.clock_skew_within_recommended = cfg.clock_skew_seconds <= 300;
        const algs = oidc.resolveSigningAlgorithms(self.allocator, &scratch, &.{}, cfg.signing_algorithms) catch null;
        if (algs) |owned| {
            report.signing_algorithms_valid = true;
            oidc.freeStringList(self.allocator, owned);
        }
        // Network probes (best effort; failures only clear the flags).
        const doc = self.discovery(&scratch) catch null;
        if (doc) |d| {
            var dd = d;
            defer dd.deinit(self.allocator);
            report.discovery_ok = true;
            report.jwks_ok = dd.jwks_uri.len > 0;
        }
        return report;
    }

    fn discoveryTtl(self: *Client) i64 {
        if (self.config.discovery_ttl_ms < 0) return 0;
        return self.config.discovery_ttl_ms;
    }

    fn discovery(self: *Client, detail: *AidError) Failure!oidc.Discovery {
        const now_ms = self.env.now();
        if (try self.discovery_cache.get(self.allocator, self.issuer_normalized, now_ms)) |cached| {
            return cached;
        }
        var ttl: i64 = 0;
        var doc = try oidc.fetchDiscovery(
            self.allocator, &self.env, self.transport(), self.config.issuer,
            self.config.request_timeout_ms, @intCast(self.config.max_retries),
            self.discoveryTtl(), &ttl, detail,
        );
        const expires = now_ms + ttl;
        if (ttl > 0) {
            // Cache a deep copy; the caller owns `doc`.
            var copy: oidc.Discovery = .{};
            errdefer copy.deinit(self.allocator);
            copy.issuer = try self.allocator.dupe(u8, doc.issuer);
            copy.authorization_endpoint = try self.allocator.dupe(u8, doc.authorization_endpoint);
            copy.token_endpoint = try self.allocator.dupe(u8, doc.token_endpoint);
            copy.userinfo_endpoint = try self.allocator.dupe(u8, doc.userinfo_endpoint);
            copy.jwks_uri = try self.allocator.dupe(u8, doc.jwks_uri);
            copy.revocation_endpoint = try self.allocator.dupe(u8, doc.revocation_endpoint);
            copy.end_session_endpoint = try self.allocator.dupe(u8, doc.end_session_endpoint);
            copy.device_authorization_endpoint = try self.allocator.dupe(u8, doc.device_authorization_endpoint);
            copy.pushed_authorization_request_endpoint = try self.allocator.dupe(u8, doc.pushed_authorization_request_endpoint);
            if (doc.signing_algs.len > 0) copy.signing_algs = try oidc.dupeStringList(self.allocator, doc.signing_algs);
            if (doc.raw_json) |r| copy.raw_json = try self.allocator.dupe(u8, r);
            self.discovery_cache.put(self.issuer_normalized, copy, expires) catch copy.deinit(self.allocator);
        }
        return doc;
    }

    pub fn invalidateDiscovery(self: *Client) void {
        // Cache entries expire by TTL; dropping the whole cache is the
        // invalidation primitive (JWKS rotation has its own cooldown).
        self.discovery_cache.deinit();
        self.discovery_cache = oidc.DiscoveryCache.init(self.allocator);
    }

    fn resolveAlgs(self: *Client, detail: *AidError, doc: *const oidc.Discovery) Failure![][]const u8 {
        return oidc.resolveSigningAlgorithms(self.allocator, detail, doc.signing_algs, self.config.signing_algorithms);
    }

    fn dpopProof(self: *Client, detail: *AidError, method: []const u8, target: []const u8, access_token: []const u8) Failure!?[]const u8 {
        if (!self.config.dpop) return null;
        self.dpop_mutex.lock();
        defer self.dpop_mutex.unlock();
        if (self.dpop_key == null and !self.dpop_attempted) {
            self.dpop_attempted = true;
            self.dpop_key = dpop.KeyPair.generate();
        }
        const kp = self.dpop_key orelse return null;
        return kp.createProof(self.allocator, &self.env, method, target, access_token, self.env.now(), detail);
    }

    fn ensureSessionLoaded(self: *Client, detail: *AidError) Failure!void {
        self.mutex.lock();
        defer self.mutex.unlock();
        if (self.session_loaded) return;
        self.session_loaded = true;
        const key = self.sessionKey() catch return error.OutOfMemory;
        defer self.allocator.free(key);
        const stored = self.storage_vtable.get(self.storage_vtable.ctx, self.allocator, key, detail) catch |e| {
            if (e == error.OutOfMemory) return e;
            detail.reset();
            return;
        };
        const text = stored orelse return;
        defer self.allocator.free(text);
        if (sessionFromJson(self.allocator, text)) |session| {
            self.cached_session = session;
        } else {
            self.logWarn("session.corrupt", "Stored session was corrupt and has been discarded");
            _ = self.storage_vtable.remove(self.storage_vtable.ctx, self.allocator, key, detail) catch {};
        }
    }

    fn logWarn(self: *Client, event: []const u8, message: []const u8) void {
        _ = self;
        _ = event;
        _ = message;
        // Logging hook intentionally minimal: SDKs emit structured logs
        // through the host. Corrupt-session recovery is silent here.
    }

    fn currentStateLocked(self: *Client) types.SessionState {
        const s = &(self.cached_session orelse return .unauthenticated);
        if (!std.mem.eql(u8, s.tenant_id, self.config.tenant_id)) return .unauthenticated;
        return types.deriveSessionState(&s.*, self.config.clock_skew_seconds, self.env.now());
    }

    fn emitState(self: *Client) void {
        self.mutex.lock();
        if (self.listeners.items.len == 0) {
            self.mutex.unlock();
            return;
        }
        const listeners = self.allocator.dupe(AuthStateListener, self.listeners.items) catch {
            self.mutex.unlock();
            return;
        };
        defer self.allocator.free(listeners);
        const state = self.currentStateLocked();
        var session_copy: ?types.Session = null;
        if (self.cached_session) |*s| session_copy = types.dupSession(self.allocator, s) catch null;
        self.mutex.unlock();
        defer if (session_copy) |*s| s.deinit(self.allocator);
        const session_ptr: ?*const types.Session = if (session_copy) |*s| s else null;
        for (listeners) |l| l.func(l.ctx, state, session_ptr);
    }

    fn saveSessionLocked(self: *Client, session: *const types.Session, force: bool, detail: *AidError) Failure!bool {
        // Caller holds self.mutex.
        if (!force) {
            if (self.cached_session) |*existing| {
                if (std.mem.eql(u8, existing.user.sub, session.user.sub) and
                    existing.tokens.obtained_at > session.tokens.obtained_at)
                {
                    return false;
                }
            }
        }
        const key = try self.sessionKey();
        defer self.allocator.free(key);
        const text = try serializeSession(self.allocator, session);
        defer self.allocator.free(text);
        try self.storage_vtable.set(self.storage_vtable.ctx, self.allocator, key, text, detail);
        if (self.cached_session) |*old| old.deinit(self.allocator);
        self.cached_session = try types.dupSession(self.allocator, session);
        self.session_loaded = true;
        return true;
    }

    fn saveSession(self: *Client, session: *const types.Session, force: bool, detail: *AidError) Failure!bool {
        self.mutex.lock();
        defer self.mutex.unlock();
        return self.saveSessionLocked(session, force, detail);
    }

    fn clearSession(self: *Client, detail: *AidError) void {
        self.mutex.lock();
        self.epoch += 1;
        if (self.cached_session) |*s| s.deinit(self.allocator);
        self.cached_session = null;
        self.session_loaded = true;
        const key = self.sessionKey() catch {
            self.mutex.unlock();
            self.emitState();
            return;
        };
        defer self.allocator.free(key);
        _ = self.storage_vtable.remove(self.storage_vtable.ctx, self.allocator, key, detail) catch {};
        self.mutex.unlock();
        self.emitState();
    }

    pub fn getSession(self: *Client, detail: *AidError) Failure!?types.Session {
        try self.ensureSessionLoaded(detail);
        self.mutex.lock();
        defer self.mutex.unlock();
        if (self.cached_session) |*s| {
            if (!std.mem.eql(u8, s.tenant_id, self.config.tenant_id)) return null;
            return types.dupSession(self.allocator, s);
        }
        return null;
    }

    pub fn getSessionState(self: *Client, detail: *AidError) Failure!types.SessionState {
        try self.ensureSessionLoaded(detail);
        self.mutex.lock();
        defer self.mutex.unlock();
        return self.currentStateLocked();
    }

    pub fn introspectSession(self: *Client, detail: *AidError) Failure!types.SessionInfo {
        try self.ensureSessionLoaded(detail);
        self.mutex.lock();
        defer self.mutex.unlock();
        var copy: ?types.Session = null;
        if (self.cached_session) |*s| {
            if (std.mem.eql(u8, s.tenant_id, self.config.tenant_id)) {
                copy = try types.dupSession(self.allocator, s);
            }
        }
        defer if (copy) |*s| s.deinit(self.allocator);
        return types.introspectSession(self.allocator, detail, if (copy) |*s| s else null, self.config.clock_skew_seconds, self.config.refresh_ahead_seconds, self.config.session_refresh_interval_seconds, self.env.now());
    }

    pub fn onAuthStateChange(self: *Client, listener: AuthStateListener, detail: *AidError) Failure!usize {
        try self.ensureSessionLoaded(detail);
        self.mutex.lock();
        const id = self.next_listener_id;
        self.next_listener_id += 1;
        var entry = listener;
        entry.id = id;
        self.listeners.append(self.allocator, entry) catch {
            self.mutex.unlock();
            return error.OutOfMemory;
        };
        const state = self.currentStateLocked();
        var session_copy: ?types.Session = null;
        if (self.cached_session) |*s| session_copy = types.dupSession(self.allocator, s) catch null;
        self.mutex.unlock();
        defer if (session_copy) |*s| s.deinit(self.allocator);
        listener.func(listener.ctx, state, if (session_copy) |*s| s else null);
        return id;
    }

    pub fn removeAuthStateListener(self: *Client, id: usize) void {
        self.mutex.lock();
        defer self.mutex.unlock();
        for (self.listeners.items, 0..) |l, idx| {
            if (l.id == id) {
                _ = self.listeners.swapRemove(idx);
                return;
            }
        }
    }

    // -- Authorization flow -------------------------------------------

    fn saveTransaction(self: *Client, tx: *const Transaction, detail: *AidError) Failure!void {
        const key = try self.transactionKey();
        defer self.allocator.free(key);
        const text = try serializeTransaction(self.allocator, tx);
        defer self.allocator.free(text);
        if (self.config.storage_secret.len >= 16) {
            const sealed = try oidc.sealPayload(self.allocator, self.config.storage_secret, text, tx.expires_at_ms);
            defer self.allocator.free(sealed);
            try self.storage_vtable.set(self.storage_vtable.ctx, self.allocator, key, sealed, detail);
        } else {
            try self.storage_vtable.set(self.storage_vtable.ctx, self.allocator, key, text, detail);
        }
    }

    fn loadTransaction(self: *Client, detail: *AidError) Failure!?Transaction {
        const key = try self.transactionKey();
        defer self.allocator.free(key);
        const stored = try self.storage_vtable.get(self.storage_vtable.ctx, self.allocator, key, detail);
        const text = stored orelse return null;
        defer self.allocator.free(text);
        if (self.config.storage_secret.len >= 16) {
            if (try oidc.openPayload(self.allocator, self.config.storage_secret, text, self.env.now())) |opened| {
                defer self.allocator.free(opened);
                return transactionFromJson(self.allocator, opened);
            }
        }
        return transactionFromJson(self.allocator, text);
    }

    fn removeTransaction(self: *Client, detail: *AidError) void {
        const key = self.transactionKey() catch return;
        defer self.allocator.free(key);
        _ = self.storage_vtable.remove(self.storage_vtable.ctx, self.allocator, key, detail) catch {};
    }

    fn tokenPost(
        self: *Client,
        detail: *AidError,
        endpoint: []const u8,
        form_pairs: []const http.Kv,
        extra_headers: []const http.Header,
        max_retries: usize,
    ) Failure!http.Response {
        const form_body = try http.formEncodeSorted(self.allocator, form_pairs);
        defer self.allocator.free(form_body);
        var headers: std.ArrayList(http.Header) = .empty;
        defer headers.deinit(self.allocator);
        try headers.appendSlice(self.allocator, &.{
            .{ .name = "Content-Type", .value = "application/x-www-form-urlencoded" },
            .{ .name = "Accept", .value = "application/json" },
        });
        try headers.appendSlice(self.allocator, extra_headers);
        var response = try http.doHttp(
            self.allocator, &self.env, self.transport(), "POST", endpoint,
            headers.items, form_body, self.config.request_timeout_ms,
            http.MAX_TOKEN_RESPONSE_BYTES, max_retries, detail,
        );
        if (response.status < 200 or response.status >= 300) {
            const status = response.status;
            const oauth = oauthErrorFromBody(self.allocator, response.body);
            defer if (oauth) |o| {
                self.allocator.free(o.code);
                self.allocator.free(o.description);
            };
            response.deinit(self.allocator);
            if (oauth) |o| {
                const msg: []const u8 = if (o.description.len > 0) o.description else "Token request failed";
                return detail.setOAuth(.token, msg, o.code);
            }
            return detail.setf(.token, "Token request failed with HTTP {d}", .{status});
        }
        return response;
    }

    pub fn createAuthorizationRequest(self: *Client, detail: *AidError, options: AuthorizationRequestOptions) Failure![]const u8 {
        try validateAdditionalParams(detail, options.additional_parameters);
        var doc = try self.discovery(detail);
        defer doc.deinit(self.allocator);

        const state = if (options.state.len > 0) try self.allocator.dupe(u8, options.state) else try oidc.randomString(self.allocator, &self.env, 32);
        defer self.allocator.free(state);
        const nonce = if (options.nonce.len > 0) try self.allocator.dupe(u8, options.nonce) else try oidc.randomString(self.allocator, &self.env, 32);
        defer self.allocator.free(nonce);
        const verifier = try oidc.randomString(self.allocator, &self.env, 32);
        defer self.allocator.free(verifier);
        const challenge = try oidc.pkceChallenge(self.allocator, verifier);
        defer self.allocator.free(challenge);

        const now_ms = self.env.now();
        var tx: Transaction = .{
            .state = try self.allocator.dupe(u8, state),
            .nonce = try self.allocator.dupe(u8, nonce),
            .code_verifier = try self.allocator.dupe(u8, verifier),
            .redirect_uri = try self.allocator.dupe(u8, self.config.redirect_uri),
            .created_at_ms = now_ms,
            .expires_at_ms = now_ms + self.config.transaction_ttl_ms,
            .max_age_seconds = options.max_age_seconds,
        };
        defer tx.deinit(self.allocator);
        try self.saveTransaction(&tx, detail);

        var params: std.ArrayList(http.Kv) = .empty;
        defer params.deinit(self.allocator);
        try params.appendSlice(self.allocator, &.{
            .{ .name = "response_type", .value = "code" },
            .{ .name = "client_id", .value = self.config.client_id },
            .{ .name = "redirect_uri", .value = self.config.redirect_uri },
            .{ .name = "scope", .value = self.config.scope },
            .{ .name = "state", .value = state },
            .{ .name = "nonce", .value = nonce },
            .{ .name = "code_challenge", .value = challenge },
            .{ .name = "code_challenge_method", .value = "S256" },
        });
        if (options.prompt.len > 0) try params.append(self.allocator, .{ .name = "prompt", .value = options.prompt });
        if (options.login_hint.len > 0) try params.append(self.allocator, .{ .name = "login_hint", .value = options.login_hint });
        var max_age_buf: [24]u8 = undefined;
        if (options.max_age_seconds >= 0) {
            const text = std.fmt.bufPrint(&max_age_buf, "{d}", .{options.max_age_seconds}) catch unreachable;
            try params.append(self.allocator, .{ .name = "max_age", .value = text });
        }
        try params.appendSlice(self.allocator, options.additional_parameters);

        const separator: []const u8 = if (std.mem.indexOfScalar(u8, doc.authorization_endpoint, '?') != null) "&" else "?";
        if (doc.pushed_authorization_request_endpoint.len > 0) {
            var resp = self.tokenPost(detail, doc.pushed_authorization_request_endpoint, params.items, &.{}, 0) catch |e| {
                if (e == error.OutOfMemory) return e;
                // PAR failures surface as token errors already.
                return e;
            };
            defer resp.deinit(self.allocator);
            const parsed = jsonx.parse(self.allocator, resp.body) catch
                return detail.set(.token, "PAR response is not valid JSON");
            defer jsonx.freeValue(self.allocator, parsed);
            const request_uri = jsonx.getString(parsed, "request_uri") orelse
                return detail.set(.token, "PAR response is missing request_uri");
            const query_pairs = [_]http.Kv{
                .{ .name = "client_id", .value = self.config.client_id },
                .{ .name = "request_uri", .value = request_uri },
            };
            const query = try http.formEncodeSorted(self.allocator, &query_pairs);
            defer self.allocator.free(query);
            return std.fmt.allocPrint(self.allocator, "{s}{s}{s}", .{ doc.authorization_endpoint, separator, query });
        }
        const query = try http.formEncodeSorted(self.allocator, params.items);
        defer self.allocator.free(query);
        return std.fmt.allocPrint(self.allocator, "{s}{s}{s}", .{ doc.authorization_endpoint, separator, query });
    }

    pub fn handleCallback(self: *Client, detail: *AidError, callback_url: []const u8) Failure!types.Session {
        try urlm.assertCallbackUrl(self.allocator, callback_url, self.config.redirect_uri, self.config.additional_redirect_origins, detail);
        const params = try urlm.parseCallback(self.allocator, callback_url, detail);
        defer {
            if (params.code.len > 0) self.allocator.free(params.code);
            if (params.state.len > 0) self.allocator.free(params.state);
            if (params.oauth_error.len > 0) self.allocator.free(params.oauth_error);
            if (params.error_description.len > 0) self.allocator.free(params.error_description);
            if (params.error_uri.len > 0) self.allocator.free(params.error_uri);
            if (params.iss.len > 0) self.allocator.free(params.iss);
        }
        if (params.oauth_error.len > 0) {
            const msg: []const u8 = if (params.error_description.len > 0) params.error_description else "Authorization failed";
            return detail.setOAuth(.callback, msg, params.oauth_error);
        }
        if (params.code.len == 0) {
            return detail.set(.callback, "Callback URL is missing the authorization code");
        }
        if (params.iss.len > 0) {
            var scratch = AidError.init(self.allocator);
            defer scratch.deinit();
            const got = urlm.normalizeIssuer(self.allocator, params.iss, &scratch) catch
                return detail.set(.callback, "Callback iss parameter does not match the configured issuer");
            defer self.allocator.free(got);
            if (!std.mem.eql(u8, got, self.issuer_normalized)) {
                return detail.set(.callback, "Callback iss parameter does not match the configured issuer");
            }
        }
        var tx = (try self.loadTransaction(detail)) orelse
            return detail.set(.callback, "No pending authorization transaction found");
        defer tx.deinit(self.allocator);
        if (!util.ctEqual(tx.state, params.state)) {
            return detail.set(.callback, "Callback state does not match the authorization transaction");
        }
        if (self.env.now() >= tx.expires_at_ms) {
            self.removeTransaction(detail);
            return detail.set(.callback, "Authorization transaction has expired");
        }
        self.removeTransaction(detail);

        self.mutex.lock();
        const epoch_at_start = self.epoch;
        self.mutex.unlock();

        var doc = try self.discovery(detail);
        defer doc.deinit(self.allocator);
        if (doc.jwks_uri.len == 0) {
            return detail.set(.discovery, "Discovery document is missing jwks_uri");
        }
        const proof = try self.dpopProof(detail, "POST", doc.token_endpoint, "");
        defer if (proof) |p| self.allocator.free(p);
        const extra: []const http.Header = if (proof) |p| &.{.{ .name = "DPoP", .value = p }} else &.{};
        const form_pairs = [_]http.Kv{
            .{ .name = "grant_type", .value = "authorization_code" },
            .{ .name = "code", .value = params.code },
            .{ .name = "redirect_uri", .value = tx.redirect_uri },
            .{ .name = "client_id", .value = self.config.client_id },
            .{ .name = "code_verifier", .value = tx.code_verifier },
        };
        var response = try self.tokenPost(detail, doc.token_endpoint, &form_pairs, extra, @intCast(self.config.max_retries));
        defer response.deinit(self.allocator);
        var tokens = try oidc.normalizeTokenResponse(self.allocator, detail, response.body, self.env.now(), "");
        errdefer tokens.deinit(self.allocator);
        if (tokens.id_token.len == 0) {
            return detail.set(.token, "Token response is missing \"id_token\"");
        }
        const algs = try self.resolveAlgs(detail, &doc);
        defer oidc.freeStringList(self.allocator, algs);
        const claims = try oidc.verifyIdToken(
            self.allocator, &self.env, self.transport(), detail, &self.jwks_cache,
            doc.jwks_uri, tokens.id_token, algs,
            .{
                .issuer = self.config.issuer,
                .audience = self.config.client_id,
                .nonce = tx.nonce,
                .nonce_required = true,
                .max_age_seconds = tx.max_age_seconds,
                .clock_skew_seconds = self.config.clock_skew_seconds,
            },
            self.config.request_timeout_ms, @intCast(self.config.max_retries),
        );
        defer jsonx.freeValue(self.allocator, claims);
        var user = try types.userFromClaims(self.allocator, claims, detail);
        errdefer user.deinit(self.allocator);

        self.mutex.lock();
        const epoch_now = self.epoch;
        self.mutex.unlock();
        if (epoch_now != epoch_at_start) {
            return detail.set(.session, "Session changed while authorization was in progress");
        }

        var session: types.Session = .{
            .user = user,
            .tokens = tokens,
            .tenant_id = try self.allocator.dupe(u8, self.config.tenant_id),
            .auth_time_seconds = oidc.intFromClaims(claims, "auth_time") orelse 0,
        };
        errdefer session.deinit(self.allocator);
        user = .{};
        tokens = .{};
        _ = try self.saveSession(&session, true, detail);
        const out = try types.dupSession(self.allocator, &session);
        session.deinit(self.allocator);
        self.emitState();
        return out;
    }

    // -- Refresh / profile --------------------------------------------

    pub fn refreshSession(self: *Client, detail: *AidError) Failure!types.Session {
        self.refresh_mutex.lock();
        defer self.refresh_mutex.unlock();
        var current = (try self.getSession(detail)) orelse
            return detail.set(.session, "No active session to refresh");
        errdefer current.deinit(self.allocator);
        if (current.tokens.refresh_token.len == 0) {
            current.deinit(self.allocator);
            return detail.set(.session, "Session has no refresh token");
        }
        const policy = types.SessionRefreshPolicy{ .interval_seconds = self.config.session_refresh_interval_seconds };
        if (!policy.shouldRefresh(&current.tokens, self.config.clock_skew_seconds, self.env.now())) {
            return current;
        }
        const attempted_rt = try self.allocator.dupe(u8, current.tokens.refresh_token);
        defer self.allocator.free(attempted_rt);
        const old_sub = try self.allocator.dupe(u8, current.user.sub);
        defer self.allocator.free(old_sub);

        var doc = try self.discovery(detail);
        defer doc.deinit(self.allocator);
        const proof = try self.dpopProof(detail, "POST", doc.token_endpoint, "");
        defer if (proof) |p| self.allocator.free(p);
        const extra: []const http.Header = if (proof) |p| &.{.{ .name = "DPoP", .value = p }} else &.{};
        const form_pairs = [_]http.Kv{
            .{ .name = "grant_type", .value = "refresh_token" },
            .{ .name = "refresh_token", .value = attempted_rt },
            .{ .name = "client_id", .value = self.config.client_id },
        };
        const response = self.tokenPost(detail, doc.token_endpoint, &form_pairs, extra, @intCast(self.config.max_retries)) catch |e| {
            if (e == error.OutOfMemory) return e;
            if (std.mem.eql(u8, detail.oauth_error, "invalid_grant")) {
                // Another tab may have rotated the refresh token: adopt the
                // stored session when its token differs from what we sent.
                var stored: ?types.Session = null;
                self.mutex.lock();
                if (self.cached_session) |*s| stored = types.dupSession(self.allocator, s) catch null;
                self.mutex.unlock();
                if (stored) |*st| {
                    if (!std.mem.eql(u8, st.tokens.refresh_token, attempted_rt)) {
                        current.deinit(self.allocator);
                        return st.*;
                    }
                    st.deinit(self.allocator);
                }
                current.deinit(self.allocator);
                self.clearSession(detail);
                return e;
            }
            return e;
        };
        var resp = response;
        defer resp.deinit(self.allocator);
        var tokens = try oidc.normalizeTokenResponse(self.allocator, detail, resp.body, self.env.now(), attempted_rt);
        errdefer tokens.deinit(self.allocator);

        var user: types.User = try types.dupUser(self.allocator, &current.user);
        errdefer user.deinit(self.allocator);
        var auth_time = current.auth_time_seconds;
        if (tokens.id_token.len > 0) {
            if (doc.jwks_uri.len == 0) {
                return detail.set(.discovery, "Discovery document is missing jwks_uri");
            }
            const algs = try self.resolveAlgs(detail, &doc);
            defer oidc.freeStringList(self.allocator, algs);
            const claims = try oidc.verifyIdToken(
                self.allocator, &self.env, self.transport(), detail, &self.jwks_cache,
                doc.jwks_uri, tokens.id_token, algs,
                .{
                    .issuer = self.config.issuer,
                    .audience = self.config.client_id,
                    .nonce_required = false,
                    .clock_skew_seconds = self.config.clock_skew_seconds,
                },
                self.config.request_timeout_ms, @intCast(self.config.max_retries),
            );
            defer jsonx.freeValue(self.allocator, claims);
            var fresh_user = try types.userFromClaims(self.allocator, claims, detail);
            errdefer fresh_user.deinit(self.allocator);
            if (!std.mem.eql(u8, fresh_user.sub, old_sub)) {
                return detail.set(.authentication, "Refreshed ID token subject does not match the current session");
            }
            user.deinit(self.allocator);
            user = fresh_user;
            fresh_user = .{};
            if (oidc.intFromClaims(claims, "auth_time")) |at| auth_time = at;
        }

        var session: types.Session = .{
            .user = user,
            .tokens = tokens,
            .tenant_id = try self.allocator.dupe(u8, current.tenant_id),
            .auth_time_seconds = auth_time,
        };
        errdefer session.deinit(self.allocator);
        user = .{};
        tokens = .{};
        const saved = try self.saveSession(&session, false, detail);
        if (!saved) {
            // A newer session landed concurrently; surface it instead.
            session.deinit(self.allocator);
            current.deinit(self.allocator);
            self.emitState();
            return (try self.getSession(detail)) orelse
                return detail.set(.session, "Session was replaced during refresh");
        }
        const out = try types.dupSession(self.allocator, &session);
        session.deinit(self.allocator);
        current.deinit(self.allocator);
        self.emitState();
        return out;
    }

    pub fn getValidAccessToken(self: *Client, detail: *AidError) Failure![]const u8 {
        var session = (try self.getSession(detail)) orelse
            return detail.set(.session, "No active session");
        defer session.deinit(self.allocator);
        const policy = types.SessionRefreshPolicy{ .interval_seconds = self.config.session_refresh_interval_seconds };
        const state = types.deriveSessionState(&session, self.config.clock_skew_seconds, self.env.now());
        if (policy.shouldRefresh(&session.tokens, self.config.clock_skew_seconds, self.env.now())) {
            if (session.tokens.refresh_token.len > 0) {
                var refreshed = try self.refreshSession(detail);
                defer refreshed.deinit(self.allocator);
                return self.allocator.dupe(u8, refreshed.tokens.access_token);
            }
            if (state == .expired) {
                return detail.set(.session, "Access token expired and no refresh token is available");
            }
        }
        return self.allocator.dupe(u8, session.tokens.access_token);
    }

    pub fn recoverSession(self: *Client, detail: *AidError) Failure!types.SessionState {
        const state = try self.getSessionState(detail);
        if ((state == .expired or state == .expiring)) {
            if (try self.getSession(detail)) |*s| {
                var session = s.*;
                defer session.deinit(self.allocator);
                if (session.tokens.refresh_token.len > 0) {
                    _ = self.refreshSession(detail) catch {};
                }
            }
        }
        return self.getSessionState(detail);
    }

    pub fn fetchUserProfile(self: *Client, detail: *AidError) Failure!types.User {
        var session = (try self.getSession(detail)) orelse
            return detail.set(.session, "No active session");
        defer session.deinit(self.allocator);
        if (session.tokens.access_token.len == 0) {
            return detail.set(.session, "Session has no access token");
        }
        var doc = try self.discovery(detail);
        defer doc.deinit(self.allocator);
        if (doc.userinfo_endpoint.len == 0) {
            return detail.set(.profile, "Discovery document is missing userinfo_endpoint");
        }
        const scheme = dpop.authorizationScheme(session.tokens.token_type);
        const auth_value = try std.fmt.allocPrint(self.allocator, "{s} {s}", .{ scheme, session.tokens.access_token });
        defer self.allocator.free(auth_value);
        const proof = if (self.config.dpop and dpop.isBoundToken(session.tokens.token_type))
            try self.dpopProof(detail, "GET", doc.userinfo_endpoint, session.tokens.access_token)
        else
            null;
        defer if (proof) |p| self.allocator.free(p);
        var headers = std.ArrayList(http.Header).empty;
        defer headers.deinit(self.allocator);
        try headers.append(self.allocator, .{ .name = "Authorization", .value = auth_value });
        try headers.append(self.allocator, .{ .name = "Accept", .value = "application/json" });
        if (proof) |p| try headers.append(self.allocator, .{ .name = "DPoP", .value = p });
        var response = try http.doHttp(
            self.allocator, &self.env, self.transport(), "GET", doc.userinfo_endpoint,
            headers.items, null, self.config.request_timeout_ms,
            http.DEFAULT_MAX_RESPONSE_BYTES, @intCast(self.config.max_retries), detail,
        );
        defer response.deinit(self.allocator);
        if (response.status == 401 or response.status == 403) {
            return detail.set(.authentication, "UserInfo request was rejected (access token invalid)");
        }
        if (response.status != 200) {
            return detail.setf(.profile, "UserInfo request failed with HTTP {d}", .{response.status});
        }
        const claims = jsonx.parse(self.allocator, response.body) catch
            return detail.set(.profile, "UserInfo response is not valid JSON");
        defer jsonx.freeValue(self.allocator, claims);
        return types.userFromClaims(self.allocator, claims, detail);
    }

    /// Performs a request with the session's access token attached
    /// (DPoP proof when the token is bound and DPoP is enabled). On HTTP
    /// 401 the session is refreshed once and the request retried when the
    /// access token changed.
    pub fn authorizedRequest(self: *Client, detail: *AidError, method: []const u8, target: []const u8, headers_in: []const http.Header, body: ?[]const u8) Failure!http.Response {
        var session = (try self.getSession(detail)) orelse
            return detail.set(.session, "No active session");
        defer session.deinit(self.allocator);
        var response = try self.authorizedRequestWithToken(detail, method, target, headers_in, body, &session.tokens);
        if (response.status != 401) return response;
        const old_at = try self.allocator.dupe(u8, session.tokens.access_token);
        defer self.allocator.free(old_at);
        var refreshed = self.refreshSession(detail) catch {
            detail.reset();
            return response;
        };
        defer refreshed.deinit(self.allocator);
        if (std.mem.eql(u8, refreshed.tokens.access_token, old_at)) {
            detail.reset();
            return response;
        }
        response.deinit(self.allocator);
        return self.authorizedRequestWithToken(detail, method, target, headers_in, body, &refreshed.tokens);
    }

    fn authorizedRequestWithToken(self: *Client, detail: *AidError, method: []const u8, target: []const u8, headers_in: []const http.Header, body: ?[]const u8, tokens: *const types.Tokens) Failure!http.Response {
        const scheme = dpop.authorizationScheme(tokens.token_type);
        const auth_value = try std.fmt.allocPrint(self.allocator, "{s} {s}", .{ scheme, tokens.access_token });
        defer self.allocator.free(auth_value);
        const proof = if (self.config.dpop and dpop.isBoundToken(tokens.token_type))
            try self.dpopProof(detail, method, target, tokens.access_token)
        else
            null;
        defer if (proof) |p| self.allocator.free(p);
        var headers: std.ArrayList(http.Header) = .empty;
        defer headers.deinit(self.allocator);
        try headers.appendSlice(self.allocator, headers_in);
        try headers.append(self.allocator, .{ .name = "Authorization", .value = auth_value });
        if (proof) |p| try headers.append(self.allocator, .{ .name = "DPoP", .value = p });
        return http.doHttp(
            self.allocator, &self.env, self.transport(), method, target,
            headers.items, body, self.config.request_timeout_ms,
            http.DEFAULT_MAX_RESPONSE_BYTES, @intCast(self.config.max_retries), detail,
        );
    }

    // -- Import / device / sign-out -----------------------------------

    pub fn importSession(self: *Client, detail: *AidError, tokens_in: *const types.Tokens, expected_subject: []const u8) Failure!types.Session {
        if (tokens_in.access_token.len == 0 or tokens_in.id_token.len == 0) {
            return detail.set(.configuration, "Import requires both an access token and an ID token");
        }
        var doc = try self.discovery(detail);
        defer doc.deinit(self.allocator);
        if (doc.jwks_uri.len == 0) {
            return detail.set(.discovery, "Discovery document is missing jwks_uri");
        }
        const algs = try self.resolveAlgs(detail, &doc);
        defer oidc.freeStringList(self.allocator, algs);
        const claims = try oidc.verifyIdToken(
            self.allocator, &self.env, self.transport(), detail, &self.jwks_cache,
            doc.jwks_uri, tokens_in.id_token, algs,
            .{
                .issuer = self.config.issuer,
                .audience = self.config.client_id,
                .nonce_required = false,
                .clock_skew_seconds = self.config.clock_skew_seconds,
            },
            self.config.request_timeout_ms, @intCast(self.config.max_retries),
        );
        defer jsonx.freeValue(self.allocator, claims);
        var user = try types.userFromClaims(self.allocator, claims, detail);
        errdefer user.deinit(self.allocator);
        if (expected_subject.len > 0 and !std.mem.eql(u8, expected_subject, user.sub)) {
            return detail.set(.token, "Imported user subject does not match the ID token");
        }
        var tokens = try types.dupTokens(self.allocator, tokens_in);
        errdefer tokens.deinit(self.allocator);
        if (tokens.token_type.len == 0) {
            if (tokens.token_type.len > 0) self.allocator.free(tokens.token_type);
            tokens.token_type = try self.allocator.dupe(u8, "Bearer");
        }
        if (!tokens.has_expires_at) {
            if (oidc.intFromClaims(claims, "exp")) |exp_s| {
                tokens.has_expires_at = true;
                tokens.expires_at = exp_s * 1000;
                tokens.has_expires_in = true;
                tokens.expires_in = @floatFromInt(exp_s);
            }
        }
        if (tokens.obtained_at == 0) tokens.obtained_at = self.env.now();
        var session: types.Session = .{
            .user = user,
            .tokens = tokens,
            .tenant_id = try self.allocator.dupe(u8, self.config.tenant_id),
            .auth_time_seconds = oidc.intFromClaims(claims, "auth_time") orelse 0,
        };
        errdefer session.deinit(self.allocator);
        user = .{};
        tokens = .{};
        _ = try self.saveSession(&session, true, detail);
        const out = try types.dupSession(self.allocator, &session);
        session.deinit(self.allocator);
        self.emitState();
        return out;
    }

    pub fn requestDeviceAuthorization(self: *Client, detail: *AidError) Failure!device.Authorization {
        var doc = try self.discovery(detail);
        defer doc.deinit(self.allocator);
        if (doc.device_authorization_endpoint.len == 0) {
            return detail.set(.discovery, "Discovery document is missing device_authorization_endpoint");
        }
        const form_pairs = [_]http.Kv{
            .{ .name = "client_id", .value = self.config.client_id },
            .{ .name = "scope", .value = self.config.scope },
        };
        var response = try self.tokenPost(detail, doc.device_authorization_endpoint, &form_pairs, &.{}, @intCast(self.config.max_retries));
        defer response.deinit(self.allocator);
        const payload = jsonx.parse(self.allocator, response.body) catch
            return detail.set(.token, "Device authorization response is not valid JSON");
        defer jsonx.freeValue(self.allocator, payload);
        const auth = try device.parseAuthorization(self.allocator, payload, self.env.now(), detail);
        self.device_cancel.reset();
        self.mutex.lock();
        if (self.device_auth) |*old| old.deinit(self.allocator);
        self.device_auth = try device.dupAuthorization(self.allocator, &auth);
        self.mutex.unlock();
        return auth;
    }

    pub fn pollDeviceToken(self: *Client, detail: *AidError, authorization: *const device.Authorization, options: device.PollOptions) Failure!types.Session {
        var doc = try self.discovery(detail);
        defer doc.deinit(self.allocator);
        if (doc.token_endpoint.len == 0) {
            return detail.set(.discovery, "Discovery document is missing token_endpoint");
        }
        self.device_cancel.reset();
        self.device_polling.store(true, .seq_cst);
        defer self.device_polling.store(false, .seq_cst);
        var tokens = try device.pollForToken(
            self.allocator, &self.env, self.transport(), detail,
            doc.token_endpoint, self.config.client_id, authorization, options, &self.device_cancel,
        );
        errdefer tokens.deinit(self.allocator);
        if (tokens.id_token.len == 0) {
            return detail.set(.token, "Token response is missing \"id_token\"");
        }
        if (doc.jwks_uri.len == 0) {
            return detail.set(.discovery, "Discovery document is missing jwks_uri");
        }
        const algs = try self.resolveAlgs(detail, &doc);
        defer oidc.freeStringList(self.allocator, algs);
        const claims = try oidc.verifyIdToken(
            self.allocator, &self.env, self.transport(), detail, &self.jwks_cache,
            doc.jwks_uri, tokens.id_token, algs,
            .{
                .issuer = self.config.issuer,
                .audience = self.config.client_id,
                .nonce_required = false,
                .clock_skew_seconds = self.config.clock_skew_seconds,
            },
            self.config.request_timeout_ms, @intCast(self.config.max_retries),
        );
        defer jsonx.freeValue(self.allocator, claims);
        if (self.device_cancel.isCancelled()) {
            return detail.set(.authentication, "Device poll was cancelled before approval completed");
        }
        var user = try types.userFromClaims(self.allocator, claims, detail);
        errdefer user.deinit(self.allocator);
        var session: types.Session = .{
            .user = user,
            .tokens = tokens,
            .tenant_id = try self.allocator.dupe(u8, self.config.tenant_id),
            .auth_time_seconds = oidc.intFromClaims(claims, "auth_time") orelse 0,
        };
        errdefer session.deinit(self.allocator);
        user = .{};
        tokens = .{};
        _ = try self.saveSession(&session, true, detail);
        const out = try types.dupSession(self.allocator, &session);
        session.deinit(self.allocator);
        self.emitState();
        return out;
    }

    pub fn cancelDeviceAuthorization(self: *Client) bool {
        const was_polling = self.device_polling.load(.seq_cst);
        self.device_cancel.cancel();
        return was_polling;
    }

    pub fn lastSignOutRevoked(self: *Client) bool {
        return self.last_sign_out_revoked.load(.seq_cst);
    }

    pub fn signOut(self: *Client, detail: *AidError, options: SignOutOptions) Failure![]const u8 {
        _ = self.cancelDeviceAuthorization();
        var session = try self.getSession(detail);
        defer if (session) |*s| s.deinit(self.allocator);
        self.clearSession(detail);
        self.removeTransaction(detail);

        var safe_redirect: ?[]const u8 = null;
        defer if (safe_redirect) |r| self.allocator.free(r);
        if (options.redirect_to.len > 0) {
            safe_redirect = try urlm.validatePostLogoutRedirect(self.allocator, options.redirect_to, self.config.redirect_uri, self.config.additional_redirect_origins, detail);
        }

        self.last_sign_out_revoked.store(false, .seq_cst);
        var scratch = AidError.init(self.allocator);
        defer scratch.deinit();
        var end_session_url: ?[]const u8 = null;
        defer if (end_session_url) |u| self.allocator.free(u);
        if (self.discovery(detail)) |doc_in| {
            var doc = doc_in;
            defer doc.deinit(self.allocator);
            if (options.revoke and doc.revocation_endpoint.len > 0 and session != null and session.?.tokens.refresh_token.len > 0) {
                const proof = self.dpopProof(&scratch, "POST", doc.revocation_endpoint, "") catch null;
                defer if (proof) |p| self.allocator.free(p);
                const extra: []const http.Header = if (proof) |p| &.{.{ .name = "DPoP", .value = p }} else &.{};
                const form_pairs = [_]http.Kv{
                    .{ .name = "token", .value = session.?.tokens.refresh_token },
                    .{ .name = "client_id", .value = self.config.client_id },
                    .{ .name = "token_type_hint", .value = "refresh_token" },
                };
                if (self.tokenPost(&scratch, doc.revocation_endpoint, &form_pairs, extra, 0)) |*resp| {
                    var r = resp.*;
                    r.deinit(self.allocator);
                    self.last_sign_out_revoked.store(true, .seq_cst);
                } else |_| {}
            }
            if (doc.end_session_endpoint.len > 0) {
                end_session_url = buildEndSessionUrl(self.allocator, doc.end_session_endpoint, session, safe_redirect) catch null;
            }
        } else |_| {
            detail.reset();
        }
        return self.allocator.dupe(u8, end_session_url orelse "");
    }
};

fn buildEndSessionUrl(allocator: std.mem.Allocator, endpoint: []const u8, session: ?types.Session, post_logout_redirect: ?[]const u8) ![]const u8 {
    var params: std.ArrayList(http.Kv) = .empty;
    defer params.deinit(allocator);
    if (session) |*s| {
        if (s.tokens.id_token.len > 0) try params.append(allocator, .{ .name = "id_token_hint", .value = s.tokens.id_token });
    }
    if (post_logout_redirect) |r| {
        if (r.len > 0) try params.append(allocator, .{ .name = "post_logout_redirect_uri", .value = r });
    }
    if (params.items.len == 0) return allocator.dupe(u8, endpoint);
    const query = try http.formEncodeSorted(allocator, params.items);
    defer allocator.free(query);
    const separator: []const u8 = if (std.mem.indexOfScalar(u8, endpoint, '?') != null) "&" else "?";
    return std.fmt.allocPrint(allocator, "{s}{s}{s}", .{ endpoint, separator, query });
}

const OAuthErrorBody = struct {
    code: []const u8,
    description: []const u8,
};

fn oauthErrorFromBody(allocator: std.mem.Allocator, body: []const u8) ?OAuthErrorBody {
    const parsed = jsonx.parse(allocator, body) catch return null;
    defer jsonx.freeValue(allocator, parsed);
    const code = jsonx.getString(parsed, "error") orelse return null;
    return .{
        .code = allocator.dupe(u8, code) catch return null,
        .description = allocator.dupe(u8, jsonx.getString(parsed, "error_description") orelse "") catch return null,
    };
}

// ---------------------------------------------------------------------
// Server (confidential) client
// ---------------------------------------------------------------------

pub const ServerConfig = struct {
    issuer: []const u8,
    client_id: []const u8,
    client_secret: []const u8,
    scope: []const u8 = "",
    env: ?*const util.Env = null,
    transport: ?*const http.Transport = null,
    signing_algorithms: []const []const u8 = &.{},
    clock_skew_seconds: i64 = 0,
    max_retries: i64 = 0,
    request_timeout_ms: i64 = 0,
    discovery_ttl_ms: i64 = 0,
    dpop: bool = false,
};

pub const ServerClient = struct {
    allocator: std.mem.Allocator,
    config: ServerConfig,
    env: util.Env,
    issuer_normalized: []const u8 = "",

    owned_transport: ?http.StdTransport = null,
    transport_vtable: http.Transport = undefined,
    discovery_cache: oidc.DiscoveryCache,
    jwks_cache: oidc.JwksCache,

    dpop_mutex: std.Thread.Mutex = .{},
    dpop_key: ?dpop.KeyPair = null,
    dpop_attempted: bool = false,

    pub fn init(allocator: std.mem.Allocator, cfg_in: ServerConfig, detail: *AidError) Failure!ServerClient {
        var cfg = cfg_in;
        if (cfg.scope.len == 0) cfg.scope = types.DEFAULT_SCOPE;
        if (cfg.clock_skew_seconds == 0) cfg.clock_skew_seconds = types.DEFAULT_CLOCK_SKEW_SECONDS;
        if (cfg.max_retries == 0) cfg.max_retries = 1;
        if (cfg.discovery_ttl_ms == 0) cfg.discovery_ttl_ms = types.DEFAULT_DISCOVERY_TTL_MS;
        if (cfg.request_timeout_ms == 0) cfg.request_timeout_ms = http.DEFAULT_REQUEST_TIMEOUT_MS;
        if (cfg.client_id.len == 0 or cfg.client_secret.len == 0) {
            return detail.set(.configuration, "Server client requires a client ID and client secret");
        }
        if (cfg.max_retries < 0 or cfg.max_retries > 5) {
            return detail.set(.configuration, "Max retries must be between 0 and 5");
        }
        const resolved = try oidc.resolveSigningAlgorithms(allocator, detail, &.{}, cfg.signing_algorithms);
        oidc.freeStringList(allocator, resolved);

        var self: ServerClient = .{
            .allocator = allocator,
            .config = cfg,
            .env = util.envOrDefault(cfg.env),
            .discovery_cache = oidc.DiscoveryCache.init(allocator),
            .jwks_cache = oidc.JwksCache.init(allocator),
        };
        errdefer self.deinit();
        self.issuer_normalized = try urlm.normalizeIssuer(allocator, cfg.issuer, detail);
        self.config.issuer = try allocator.dupe(u8, cfg.issuer);
        self.config.client_id = try allocator.dupe(u8, cfg.client_id);
        self.config.client_secret = try allocator.dupe(u8, cfg.client_secret);
        self.config.scope = try allocator.dupe(u8, cfg.scope);
        if (cfg.signing_algorithms.len > 0) {
            self.config.signing_algorithms = try oidc.dupeStringList(allocator, cfg.signing_algorithms);
        }
        if (cfg.transport) |t| {
            self.transport_vtable = t.*;
        } else {
            self.owned_transport = http.StdTransport.init(allocator);
            self.transport_vtable = self.owned_transport.?.transport();
        }
        return self;
    }

    pub fn deinit(self: *ServerClient) void {
        self.discovery_cache.deinit();
        self.jwks_cache.deinit();
        if (self.owned_transport) |*t| t.deinit();
        const a = self.allocator;
        if (self.issuer_normalized.len > 0) a.free(self.issuer_normalized);
        if (self.config.issuer.len > 0) a.free(self.config.issuer);
        if (self.config.client_id.len > 0) a.free(self.config.client_id);
        if (self.config.client_secret.len > 0) a.free(self.config.client_secret);
        if (self.config.scope.len > 0) a.free(self.config.scope);
        oidc.freeStringList(a, self.config.signing_algorithms);
    }

    fn transport(self: *ServerClient) *http.Transport {
        return &self.transport_vtable;
    }

    fn discovery(self: *ServerClient, detail: *AidError) Failure!oidc.Discovery {
        const now_ms = self.env.now();
        if (try self.discovery_cache.get(self.allocator, self.issuer_normalized, now_ms)) |cached| {
            return cached;
        }
        var ttl: i64 = 0;
        const default_ttl: i64 = if (self.config.discovery_ttl_ms < 0) 0 else self.config.discovery_ttl_ms;
        var doc = try oidc.fetchDiscovery(
            self.allocator, &self.env, self.transport(), self.config.issuer,
            self.config.request_timeout_ms, @intCast(self.config.max_retries),
            default_ttl, &ttl, detail,
        );
        if (ttl > 0) {
            var copy: oidc.Discovery = .{};
            errdefer copy.deinit(self.allocator);
            copy.issuer = try self.allocator.dupe(u8, doc.issuer);
            copy.authorization_endpoint = try self.allocator.dupe(u8, doc.authorization_endpoint);
            copy.token_endpoint = try self.allocator.dupe(u8, doc.token_endpoint);
            copy.userinfo_endpoint = try self.allocator.dupe(u8, doc.userinfo_endpoint);
            copy.jwks_uri = try self.allocator.dupe(u8, doc.jwks_uri);
            copy.revocation_endpoint = try self.allocator.dupe(u8, doc.revocation_endpoint);
            copy.end_session_endpoint = try self.allocator.dupe(u8, doc.end_session_endpoint);
            copy.device_authorization_endpoint = try self.allocator.dupe(u8, doc.device_authorization_endpoint);
            copy.pushed_authorization_request_endpoint = try self.allocator.dupe(u8, doc.pushed_authorization_request_endpoint);
            if (doc.signing_algs.len > 0) copy.signing_algs = try oidc.dupeStringList(self.allocator, doc.signing_algs);
            if (doc.raw_json) |r| copy.raw_json = try self.allocator.dupe(u8, r);
            self.discovery_cache.put(self.issuer_normalized, copy, now_ms + ttl) catch copy.deinit(self.allocator);
        }
        return doc;
    }

    pub fn invalidateDiscovery(self: *ServerClient) void {
        self.discovery_cache.deinit();
        self.discovery_cache = oidc.DiscoveryCache.init(self.allocator);
    }

    fn resolveAlgs(self: *ServerClient, detail: *AidError, doc: *const oidc.Discovery) Failure![][]const u8 {
        return oidc.resolveSigningAlgorithms(self.allocator, detail, doc.signing_algs, self.config.signing_algorithms);
    }

    fn dpopProof(self: *ServerClient, detail: *AidError, method: []const u8, target: []const u8, access_token: []const u8) Failure!?[]const u8 {
        if (!self.config.dpop) return null;
        self.dpop_mutex.lock();
        defer self.dpop_mutex.unlock();
        if (self.dpop_key == null and !self.dpop_attempted) {
            self.dpop_attempted = true;
            self.dpop_key = dpop.KeyPair.generate();
        }
        const kp = self.dpop_key orelse return null;
        return kp.createProof(self.allocator, &self.env, method, target, access_token, self.env.now(), detail);
    }

    fn basicAuthHeader(self: *ServerClient) ![]const u8 {
        const credentials = try std.fmt.allocPrint(self.allocator, "{s}:{s}", .{ self.config.client_id, self.config.client_secret });
        defer self.allocator.free(credentials);
        const encoded = try util.b64EncodeStd(self.allocator, credentials);
        defer self.allocator.free(encoded);
        return std.fmt.allocPrint(self.allocator, "Basic {s}", .{encoded});
    }

    fn postTokenForm(self: *ServerClient, detail: *AidError, endpoint: []const u8, form_pairs: []const http.Kv, dpop_target: []const u8) Failure!http.Response {
        const form_body = try http.formEncodeSorted(self.allocator, form_pairs);
        defer self.allocator.free(form_body);
        const auth = try self.basicAuthHeader();
        defer self.allocator.free(auth);
        const proof = try self.dpopProof(detail, "POST", dpop_target, "");
        defer if (proof) |p| self.allocator.free(p);
        var headers: std.ArrayList(http.Header) = .empty;
        defer headers.deinit(self.allocator);
        try headers.appendSlice(self.allocator, &.{
            .{ .name = "Content-Type", .value = "application/x-www-form-urlencoded" },
            .{ .name = "Accept", .value = "application/json" },
            .{ .name = "Authorization", .value = auth },
        });
        if (proof) |p| try headers.append(self.allocator, .{ .name = "DPoP", .value = p });
        var response = try http.doHttp(
            self.allocator, &self.env, self.transport(), "POST", endpoint,
            headers.items, form_body, self.config.request_timeout_ms,
            http.MAX_TOKEN_RESPONSE_BYTES, 0, detail,
        );
        if (response.status < 200 or response.status >= 300) {
            const status = response.status;
            const oauth = oauthErrorFromBody(self.allocator, response.body);
            defer if (oauth) |o| {
                self.allocator.free(o.code);
                self.allocator.free(o.description);
            };
            response.deinit(self.allocator);
            if (oauth) |o| {
                const msg: []const u8 = if (o.description.len > 0) o.description else "Token request failed";
                return detail.setOAuth(.token, msg, o.code);
            }
            return detail.setf(.token, "Token request failed with HTTP {d}", .{status});
        }
        return response;
    }

    pub fn authorizationUrl(self: *ServerClient, detail: *AidError, redirect_uri: []const u8, state: []const u8, nonce: []const u8, code_challenge: []const u8, extra: []const http.Kv) Failure![]const u8 {
        try validateAdditionalParams(detail, extra);
        var doc = try self.discovery(detail);
        defer doc.deinit(self.allocator);
        var params: std.ArrayList(http.Kv) = .empty;
        defer params.deinit(self.allocator);
        try params.appendSlice(self.allocator, &.{
            .{ .name = "response_type", .value = "code" },
            .{ .name = "client_id", .value = self.config.client_id },
            .{ .name = "redirect_uri", .value = redirect_uri },
            .{ .name = "scope", .value = self.config.scope },
            .{ .name = "state", .value = state },
            .{ .name = "nonce", .value = nonce },
            .{ .name = "code_challenge", .value = code_challenge },
            .{ .name = "code_challenge_method", .value = "S256" },
        });
        try params.appendSlice(self.allocator, extra);
        const query = try http.formEncodeSorted(self.allocator, params.items);
        defer self.allocator.free(query);
        const separator: []const u8 = if (std.mem.indexOfScalar(u8, doc.authorization_endpoint, '?') != null) "&" else "?";
        return std.fmt.allocPrint(self.allocator, "{s}{s}{s}", .{ doc.authorization_endpoint, separator, query });
    }

    pub fn exchangeCode(self: *ServerClient, detail: *AidError, code: []const u8, redirect_uri: []const u8, code_verifier: []const u8) Failure!types.Tokens {
        var doc = try self.discovery(detail);
        defer doc.deinit(self.allocator);
        const form_pairs = [_]http.Kv{
            .{ .name = "grant_type", .value = "authorization_code" },
            .{ .name = "code", .value = code },
            .{ .name = "redirect_uri", .value = redirect_uri },
            .{ .name = "code_verifier", .value = code_verifier },
        };
        var response = try self.postTokenForm(detail, doc.token_endpoint, &form_pairs, doc.token_endpoint);
        defer response.deinit(self.allocator);
        return oidc.normalizeTokenResponse(self.allocator, detail, response.body, self.env.now(), "");
    }

    pub fn verifyIDToken(self: *ServerClient, detail: *AidError, id_token: []const u8, nonce: []const u8, nonce_required: bool, clock_tolerance_seconds: i64, max_age_seconds: i64) Failure!types.User {
        var doc = try self.discovery(detail);
        defer doc.deinit(self.allocator);
        if (doc.jwks_uri.len == 0) {
            return detail.set(.discovery, "Discovery document is missing jwks_uri");
        }
        const algs = try self.resolveAlgs(detail, &doc);
        defer oidc.freeStringList(self.allocator, algs);
        const skew: i64 = if (clock_tolerance_seconds == 0) self.config.clock_skew_seconds else clock_tolerance_seconds;
        const claims = try oidc.verifyIdToken(
            self.allocator, &self.env, self.transport(), detail, &self.jwks_cache,
            doc.jwks_uri, id_token, algs,
            .{
                .issuer = self.config.issuer,
                .audience = self.config.client_id,
                .nonce = nonce,
                .nonce_required = nonce_required,
                .max_age_seconds = max_age_seconds,
                .clock_skew_seconds = skew,
            },
            self.config.request_timeout_ms, @intCast(self.config.max_retries),
        );
        defer jsonx.freeValue(self.allocator, claims);
        return types.userFromClaims(self.allocator, claims, detail);
    }

    pub fn refresh(self: *ServerClient, detail: *AidError, refresh_token: []const u8, scope: []const u8) Failure!types.Tokens {
        var doc = try self.discovery(detail);
        defer doc.deinit(self.allocator);
        var form_pairs: std.ArrayList(http.Kv) = .empty;
        defer form_pairs.deinit(self.allocator);
        try form_pairs.appendSlice(self.allocator, &.{
            .{ .name = "grant_type", .value = "refresh_token" },
            .{ .name = "refresh_token", .value = refresh_token },
        });
        if (scope.len > 0) try form_pairs.append(self.allocator, .{ .name = "scope", .value = scope });
        var response = try self.postTokenForm(detail, doc.token_endpoint, form_pairs.items, doc.token_endpoint);
        defer response.deinit(self.allocator);
        return oidc.normalizeTokenResponse(self.allocator, detail, response.body, self.env.now(), refresh_token);
    }

    pub fn userInfo(self: *ServerClient, detail: *AidError, access_token: []const u8, token_type: []const u8) Failure!types.User {
        var doc = try self.discovery(detail);
        defer doc.deinit(self.allocator);
        if (doc.userinfo_endpoint.len == 0) {
            return detail.set(.profile, "Discovery document is missing userinfo_endpoint");
        }
        const scheme: []const u8 = if (token_type.len > 0) token_type else dpop.authorizationScheme(token_type);
        const auth_value = try std.fmt.allocPrint(self.allocator, "{s} {s}", .{ scheme, access_token });
        defer self.allocator.free(auth_value);
        const proof = if (self.config.dpop and dpop.isBoundToken(token_type))
            try self.dpopProof(detail, "GET", doc.userinfo_endpoint, access_token)
        else
            null;
        defer if (proof) |p| self.allocator.free(p);
        var headers: std.ArrayList(http.Header) = .empty;
        defer headers.deinit(self.allocator);
        try headers.appendSlice(self.allocator, &.{
            .{ .name = "Authorization", .value = auth_value },
            .{ .name = "Accept", .value = "application/json" },
        });
        if (proof) |p| try headers.append(self.allocator, .{ .name = "DPoP", .value = p });
        var response = try http.doHttp(
            self.allocator, &self.env, self.transport(), "GET", doc.userinfo_endpoint,
            headers.items, null, self.config.request_timeout_ms,
            http.DEFAULT_MAX_RESPONSE_BYTES, @intCast(self.config.max_retries), detail,
        );
        defer response.deinit(self.allocator);
        if (response.status == 401 or response.status == 403) {
            return detail.set(.authentication, "UserInfo request was rejected (access token invalid)");
        }
        if (response.status != 200) {
            return detail.setf(.profile, "UserInfo request failed with HTTP {d}", .{response.status});
        }
        const claims = jsonx.parse(self.allocator, response.body) catch
            return detail.set(.profile, "UserInfo response is not valid JSON");
        defer jsonx.freeValue(self.allocator, claims);
        return types.userFromClaims(self.allocator, claims, detail);
    }
};

test "config validation rejects bad issuer" {
    const a = std.testing.allocator;
    var detail = AidError.init(a);
    defer detail.deinit();
    try std.testing.expectError(error.ConfigurationError, Client.init(a, .{ .issuer = "", .client_id = "x", .redirect_uri = "https://app.example.com/cb" }, &detail));
    try std.testing.expectError(error.ConfigurationError, Client.init(a, .{ .issuer = "https://0177.0.0.1", .client_id = "x", .redirect_uri = "https://app.example.com/cb" }, &detail));
    try std.testing.expectError(error.ConfigurationError, Client.init(a, .{ .issuer = "https://id.example.test", .client_id = "x", .redirect_uri = "https://app.example.com/cb", .max_retries = 9 }, &detail));
}

test "client init and deinit with defaults" {
    const a = std.testing.allocator;
    var detail = AidError.init(a);
    defer detail.deinit();
    var client = try Client.init(a, .{ .issuer = "https://id.example.test/", .client_id = "client-123", .redirect_uri = "https://app.example.com/auth/callback" }, &detail);
    defer client.deinit();
    try std.testing.expectEqualStrings("https://id.example.test", client.issuer_normalized);
    try std.testing.expectEqual(@as(i64, 60), client.config.clock_skew_seconds);
    try std.testing.expectEqual(@as(i64, 1), client.config.max_retries);
}
