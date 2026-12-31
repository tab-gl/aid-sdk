const std = @import("std");
const errors = @import("errors.zig");
const util = @import("util.zig");

const AidError = errors.AidError;

/// A parsed URL with slices borrowing from the input text.
pub const Url = struct {
    scheme: ?[]const u8 = null,
    userinfo: ?[]const u8 = null,
    host: ?[]const u8 = null,
    has_authority: bool = false,
    port: ?u16 = null,
    port_raw: ?[]const u8 = null,
    path: []const u8 = "",
    query: ?[]const u8 = null,
    fragment: ?[]const u8 = null,

    pub fn hostIsIpv6(self: Url) bool {
        const host = self.host orelse return false;
        return std.mem.indexOfScalar(u8, host, ':') != null;
    }

    pub fn origin(self: Url, allocator: std.mem.Allocator) ![]const u8 {
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);
        const scheme = try util.lowerDup(allocator, self.scheme orelse "");
        defer allocator.free(scheme);
        try out.appendSlice(allocator, scheme);
        try out.appendSlice(allocator, "://");
        const host = try util.lowerDup(allocator, self.host orelse "");
        defer allocator.free(host);
        if (std.mem.indexOfScalar(u8, host, ':') != null) {
            try out.append(allocator, '[');
            try out.appendSlice(allocator, host);
            try out.append(allocator, ']');
        } else {
            try out.appendSlice(allocator, host);
        }
        if (self.port) |port| {
            if (!isDefaultPort(self.scheme orelse "", port)) {
                var buf: [8]u8 = undefined;
                const text = std.fmt.bufPrint(&buf, ":{d}", .{port}) catch unreachable;
                try out.appendSlice(allocator, text);
            }
        }
        return out.toOwnedSlice(allocator);
    }

    pub fn isSecure(self: Url) bool {
        const host = self.host orelse return false;
        if (host.len == 0) return false;
        const scheme = self.scheme orelse return false;
        if (std.ascii.eqlIgnoreCase(scheme, "https")) return true;
        if (std.ascii.eqlIgnoreCase(scheme, "http") and isLoopbackHost(host)) return true;
        return false;
    }

    /// Raw authority (userinfo@host:port) as written.
    pub fn rawAuthority(self: Url, allocator: std.mem.Allocator) ![]const u8 {
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);
        if (self.userinfo) |ui| {
            try out.appendSlice(allocator, ui);
            try out.append(allocator, '@');
        }
        const host = self.host orelse "";
        if (std.mem.indexOfScalar(u8, host, ':') != null) {
            try out.append(allocator, '[');
            try out.appendSlice(allocator, host);
            try out.append(allocator, ']');
        } else {
            try out.appendSlice(allocator, host);
        }
        if (self.port_raw) |p| {
            if (p.len > 0) {
                try out.append(allocator, ':');
                try out.appendSlice(allocator, p);
            }
        }
        return out.toOwnedSlice(allocator);
    }
};

pub fn isDefaultPort(scheme: []const u8, port: u16) bool {
    return (std.ascii.eqlIgnoreCase(scheme, "https") and port == 443) or
        (std.ascii.eqlIgnoreCase(scheme, "http") and port == 80);
}

/// Parses a URL. Returns null on structurally invalid input (bad scheme,
/// bad port, unterminated IPv6 literal).
pub fn parse(raw: []const u8) ?Url {
    var rest = raw;
    var result: Url = .{};

    // Scheme: ALPHA *( ALPHA / DIGIT / "+" / "-" / "." ) ":"
    if (rest.len > 0 and std.ascii.isAlphabetic(rest[0])) {
        var i: usize = 1;
        while (i < rest.len and (std.ascii.isAlphanumeric(rest[i]) or rest[i] == '+' or rest[i] == '-' or rest[i] == '.')) i += 1;
        if (i < rest.len and rest[i] == ':') {
            result.scheme = rest[0..i];
            rest = rest[i + 1 ..];
        }
    }

    // Fragment.
    if (std.mem.indexOfScalar(u8, rest, '#')) |hash| {
        result.fragment = rest[hash + 1 ..];
        rest = rest[0..hash];
    }
    // Query.
    if (std.mem.indexOfScalar(u8, rest, '?')) |q| {
        result.query = rest[q + 1 ..];
        rest = rest[0..q];
    }

    // Authority.
    if (std.mem.startsWith(u8, rest, "//")) {
        result.has_authority = true;
        const after = rest[2..];
        const end = std.mem.indexOfScalar(u8, after, '/') orelse after.len;
        const authority = after[0..end];
        rest = after[end..];

        var hostport = authority;
        if (std.mem.lastIndexOfScalar(u8, authority, '@')) |at| {
            result.userinfo = authority[0..at];
            hostport = authority[at + 1 ..];
        }
        if (std.mem.startsWith(u8, hostport, "[")) {
            const close = std.mem.indexOfScalar(u8, hostport, ']') orelse return null;
            result.host = hostport[1..close];
            const tail = hostport[close + 1 ..];
            if (tail.len > 0) {
                if (tail[0] != ':') return null;
                const port_text = tail[1..];
                result.port_raw = port_text;
                result.port = parsePort(port_text) orelse return null;
            }
        } else {
            if (std.mem.lastIndexOfScalar(u8, hostport, ':')) |colon| {
                const port_text = hostport[colon + 1 ..];
                // A colon in an unbracketed host means host:port only when
                // the tail is a valid port; otherwise the whole thing is
                // treated as the host (mirrors lenient parsing where IPv6
                // without brackets stays one host token).
                if (parsePort(port_text)) |port| {
                    result.host = hostport[0..colon];
                    result.port_raw = port_text;
                    result.port = port;
                } else if (port_text.len == 0) {
                    result.host = hostport[0..colon];
                    result.port_raw = port_text;
                } else {
                    result.host = hostport;
                }
            } else {
                result.host = hostport;
            }
        }
    }

    result.path = rest;
    return result;
}

fn parsePort(text: []const u8) ?u16 {
    if (text.len == 0) return 0;
    if (text.len > 5) return null;
    var value: u32 = 0;
    for (text) |c| {
        if (!std.ascii.isDigit(c)) return null;
        value = value * 10 + (c - '0');
    }
    if (value > 65535) return null;
    return @intCast(value);
}

pub fn parseIpLiteral(text: []const u8) ?struct { bytes: [16]u8, is_v4: bool } {
    if (parseIpv4(text)) |v4| {
        var bytes: [16]u8 = [_]u8{0} ** 16;
        @memcpy(bytes[0..4], &v4);
        return .{ .bytes = bytes, .is_v4 = true };
    }
    if (parseIpv6(text)) |v6| {
        return .{ .bytes = v6, .is_v4 = false };
    }
    return null;
}

pub fn parseIpv4(text: []const u8) ?[4]u8 {
    var parts = std.mem.splitScalar(u8, text, '.');
    var out: [4]u8 = undefined;
    var count: usize = 0;
    while (parts.next()) |part| {
        if (count >= 4) return null;
        if (part.len == 0 or part.len > 3) return null;
        if (part.len > 1 and part[0] == '0') return null;
        var value: u32 = 0;
        for (part) |c| {
            if (!std.ascii.isDigit(c)) return null;
            value = value * 10 + (c - '0');
        }
        if (value > 255) return null;
        out[count] = @intCast(value);
        count += 1;
    }
    if (count != 4) return null;
    return out;
}

pub fn parseIpv6(text: []const u8) ?[16]u8 {
    if (text.len == 0) return null;
    if (std.mem.indexOfScalar(u8, text, '%') != null) return null; // zone ids rejected
    var groups = [_]u16{0} ** 8;
    var group_count: usize = 0;
    var compression: ?usize = null;

    var rest = text;
    if (std.mem.startsWith(u8, rest, "::")) {
        compression = 0;
        rest = rest[2..];
        if (rest.len == 0) return [_]u8{0} ** 16;
    } else if (std.mem.startsWith(u8, rest, ":")) {
        return null;
    }

    while (rest.len > 0) {
        const end = std.mem.indexOfScalar(u8, rest, ':') orelse rest.len;
        const piece = rest[0..end];
        // Embedded IPv4 (last 32 bits)? Only when this piece carries the dots.
        if (std.mem.indexOfScalar(u8, piece, '.') != null) {
            if (group_count + 2 > 8) return null;
            const v4 = parseIpv4(piece) orelse return null;
            groups[group_count] = (@as(u16, v4[0]) << 8) | v4[1];
            groups[group_count + 1] = (@as(u16, v4[2]) << 8) | v4[3];
            group_count += 2;
            rest = "";
            break;
        }
        if (piece.len == 0 or piece.len > 4) return null;
        if (group_count >= 8) return null;
        const value = std.fmt.parseInt(u16, piece, 16) catch return null;
        groups[group_count] = value;
        group_count += 1;
        rest = rest[end..];
        if (rest.len > 0) {
            rest = rest[1..]; // consume ':'
            if (rest.len == 0) return null; // trailing single colon
            if (std.mem.startsWith(u8, rest, ":")) {
                if (compression != null) return null;
                compression = group_count;
                rest = rest[1..];
                if (rest.len == 0) break;
            }
        }
    }

    var out: [16]u8 = undefined;
    if (compression) |zeros_at| {
        if (group_count >= 8 and zeros_at != group_count) return null;
        const missing = 8 - group_count;
        var full: [8]u16 = undefined;
        @memcpy(full[0..zeros_at], groups[0..zeros_at]);
        for (0..missing) |i| full[zeros_at + i] = 0;
        @memcpy(full[zeros_at + missing ..], groups[zeros_at .. zeros_at + (group_count - zeros_at)]);
        for (full, 0..) |g, i| {
            out[i * 2] = @intCast(g >> 8);
            out[i * 2 + 1] = @intCast(g & 0xff);
        }
        return out;
    }
    if (group_count != 8) return null;
    for (groups, 0..) |g, i| {
        out[i * 2] = @intCast(g >> 8);
        out[i * 2 + 1] = @intCast(g & 0xff);
    }
    return out;
}

fn ipv4MappedFromV6(bytes: [16]u8) ?[4]u8 {
    for (bytes[0..10]) |b| {
        if (b != 0) return null;
    }
    if (bytes[10] != 0xff or bytes[11] != 0xff) return null;
    return bytes[12..16].*;
}

pub fn ipBytesIsLoopback(bytes: [16]u8, is_v4: bool) bool {
    if (is_v4) return bytes[0] == 127;
    if (ipv4MappedFromV6(bytes)) |v4| return v4[0] == 127;
    for (bytes[0..15]) |b| {
        if (b != 0) return false;
    }
    return bytes[15] == 1;
}

pub fn isProhibitedIpv4(ip: [4]u8) bool {
    const a = ip[0];
    const b = ip[1];
    if (a == 0) return true;
    if (a == 10) return true;
    if (a == 100 and b >= 64 and b <= 127) return true;
    if (a == 169 and b == 254) return true;
    if (a == 172 and b >= 16 and b <= 31) return true;
    if (a == 192 and b == 168) return true;
    return a >= 224;
}

pub fn hasUnicodeDotConfusable(host: []const u8) bool {
    // U+3002 IDEOGRAPHIC FULL STOP, U+FF0E FULLWIDTH FULL STOP,
    // U+FF61 HALFWIDTH IDEOGRAPHIC FULL STOP (UTF-8 encoded).
    const needles = [_][]const u8{ "\xe3\x80\x82", "\xef\xbc\x8e", "\xef\xbd\xa1" };
    for (needles) |n| {
        if (std.mem.indexOf(u8, host, n) != null) return true;
    }
    return false;
}

fn stripBracketsAndDots(host: []const u8) []const u8 {
    var h = host;
    if (std.mem.startsWith(u8, h, "[")) h = h[1..];
    if (h.len > 0 and h[h.len - 1] == ']') h = h[0 .. h.len - 1];
    while (h.len > 0 and h[h.len - 1] == '.') h = h[0 .. h.len - 1];
    return h;
}

/// True when the host is a prohibited private/link-local/metadata target
/// or a suspicious obfuscated form.
pub fn hostIsProhibited(host_in: []const u8) bool {
    const host = stripBracketsAndDots(host_in);
    if (host.len == 0) return true;
    if (std.mem.indexOfScalar(u8, host, '%') != null) return true;
    if (hasUnicodeDotConfusable(host)) return true;
    const lower = std.ascii.allocLowerString(std.heap.page_allocator, host) catch return true;
    defer std.heap.page_allocator.free(lower);
    const h = stripBracketsAndDots(lower);
    if (h.len == 0) return true;
    if (std.mem.eql(u8, h, "metadata.google.internal")) return true;
    if (std.mem.eql(u8, h, "metadata.internal")) return true;
    if (std.mem.eql(u8, h, "instance-data")) return true;

    const parsed = parseIpLiteral(h) orelse return false;
    const has_colon = std.mem.indexOfScalar(u8, h, ':') != null;
    if (ipv4MappedFromV6(parsed.bytes)) |v4| {
        if (has_colon and v4[0] == 127) return true;
        if (v4[0] == 127) return false;
        return isProhibitedIpv4(v4);
    }
    if (parsed.is_v4) {
        const v4 = parsed.bytes[0..4].*;
        if (v4[0] == 127) return false;
        return isProhibitedIpv4(v4);
    }
    // NAT64 well-known prefix 64:ff9b::/96 embedding a prohibited IPv4.
    if (parsed.bytes[0] == 0x00 and parsed.bytes[1] == 0x64 and parsed.bytes[2] == 0xff and parsed.bytes[3] == 0x9b) {
        var zero_mid = true;
        for (parsed.bytes[4..12]) |b| {
            if (b != 0) zero_mid = false;
        }
        if (zero_mid) {
            const v4 = parsed.bytes[12..16].*;
            return v4[0] == 127 or isProhibitedIpv4(v4);
        }
    }
    if (ipBytesIsLoopback(parsed.bytes, false)) return false;
    var all_zero = true;
    for (parsed.bytes) |b| {
        if (b != 0) all_zero = false;
    }
    if (all_zero) return true; // unspecified ::
    // Remaining IPv6: unique-local fc00::/7, link-local fe80::/10,
    // multicast ff00::/8, documentation 2001:db8::/32.
    const b0 = parsed.bytes[0];
    const b1 = parsed.bytes[1];
    if (b0 & 0xfe == 0xfc) return true;
    if (b0 == 0xfe and (b1 & 0xc0) == 0x80) return true;
    if (b0 == 0xff) return true;
    if (b0 == 0x20 and b1 == 0x01 and parsed.bytes[2] == 0x0d and parsed.bytes[3] == 0xb8) return true;
    return false;
}

pub fn isLoopbackHost(host_in: []const u8) bool {
    const h = stripBracketsAndDots(host_in);
    if (std.ascii.eqlIgnoreCase(h, "localhost")) return true;
    if (std.mem.eql(u8, h, "127.0.0.1")) return true;
    if (std.mem.eql(u8, h, "::1")) return true;
    const parsed = parseIpLiteral(h) orelse return false;
    return ipBytesIsLoopback(parsed.bytes, parsed.is_v4);
}

/// DNS-rebinding guard: every resolved address must be acceptable.
pub fn validateResolvedIps(hostname: []const u8, addresses: []const []const u8) bool {
    const loopback = isLoopbackHost(hostname);
    for (addresses) |addr| {
        if (hostIsProhibited(addr)) return false;
        if (!loopback) {
            if (parseIpLiteral(addr)) |p| {
                if (ipBytesIsLoopback(p.bytes, p.is_v4)) return false;
            }
        }
    }
    return true;
}

fn numericIpv4Part(s: []const u8) bool {
    if (s.len == 0) return false;
    if (s.len >= 2 and s[0] == '0' and (s[1] == 'x' or s[1] == 'X')) {
        if (s.len == 2) return false;
        for (s[2..]) |c| {
            if (!std.ascii.isHex(c)) return false;
        }
        return true;
    }
    if (s[0] == '0') {
        for (s[1..]) |c| {
            if (c < '0' or c > '7') return false;
        }
        return true;
    }
    if (s[0] >= '1' and s[0] <= '9') {
        for (s[1..]) |c| {
            if (!std.ascii.isDigit(c)) return false;
        }
        return true;
    }
    return false;
}

fn canonicalOctet(s: []const u8) bool {
    if (s.len == 1 and s[0] == '0') return true;
    if (s.len == 0 or s.len > 3) return false;
    if (s[0] < '1' or s[0] > '9') return false;
    var v: u32 = 0;
    for (s) |c| {
        if (!std.ascii.isDigit(c)) return false;
        v = v * 10 + (c - '0');
    }
    return v <= 255;
}

/// Detects non-canonical/obfuscated host syntax in a raw URL (octal/hex
/// IPv4, shorthand forms, percent-encoded or confusable hosts).
pub fn hasObfuscatedHostSyntax(raw_url: []const u8) bool {
    if (raw_url.len == 0 or !std.ascii.isAlphabetic(raw_url[0])) return false;
    var i: usize = 1;
    while (i < raw_url.len and (std.ascii.isAlphanumeric(raw_url[i]) or raw_url[i] == '+' or raw_url[i] == '-' or raw_url[i] == '.')) i += 1;
    if (i + 2 >= raw_url.len or raw_url[i] != ':' or raw_url[i + 1] != '/' or raw_url[i + 2] != '/') return false;
    const auth_start = i + 3;
    var auth_end = auth_start;
    while (auth_end < raw_url.len and raw_url[auth_end] != '/' and raw_url[auth_end] != '?' and raw_url[auth_end] != '#') auth_end += 1;
    if (auth_end == auth_start) return false;
    var host_begin = auth_start;
    for (auth_start..auth_end) |j| {
        if (raw_url[j] == '@') host_begin = j + 1;
    }
    var raw_host = raw_url[host_begin..auth_end];
    if (hasUnicodeDotConfusable(raw_host)) return true;
    if (std.mem.indexOfScalar(u8, raw_host, '%') != null) return true;
    if (raw_host.len > 0 and raw_host[0] == '[') return false;
    while (raw_host.len > 0 and raw_host[raw_host.len - 1] == '.') raw_host = raw_host[0 .. raw_host.len - 1];
    if (raw_host.len == 0) return true;
    var parts: usize = 1;
    var last_begin: usize = 0;
    for (raw_host, 0..) |c, idx| {
        if (c == '.') {
            parts += 1;
            last_begin = idx + 1;
        }
    }
    const last_label = raw_host[last_begin..];
    if (!numericIpv4Part(last_label)) return false;
    if (parts != 4) return true;
    var seg_start: usize = 0;
    for (raw_host, 0..) |c, idx| {
        if (c == '.' or idx == raw_host.len - 1) {
            const end = if (c == '.') idx else idx + 1;
            if (!canonicalOctet(raw_host[seg_start..end])) return true;
            seg_start = idx + 1;
        }
    }
    return false;
}

pub fn normalizeIssuer(allocator: std.mem.Allocator, raw: []const u8, detail: *AidError) errors.Failure![]const u8 {
    const trimmed = util.trimSpace(raw);
    if (trimmed.len == 0 or util.hasControlChars(trimmed)) {
        return detail.set(.discovery, "Issuer URL must be a non-empty string without control characters");
    }
    if (hasObfuscatedHostSyntax(trimmed)) {
        return detail.set(.discovery, "Issuer URL contains an obfuscated, non-canonical, or prohibited host");
    }
    const parsed = parse(trimmed) orelse return detail.set(.discovery, "Invalid issuer URL");
    const scheme = parsed.scheme orelse return detail.set(.discovery, "Invalid issuer URL");
    if (scheme.len == 0) return detail.set(.discovery, "Invalid issuer URL");
    const host = parsed.host orelse return detail.set(.discovery, "Invalid issuer URL");
    if (host.len == 0) return detail.set(.discovery, "Invalid issuer URL");
    if (hostIsProhibited(host)) {
        return detail.set(.discovery, "Issuer URL must not point to a prohibited private, link-local, or metadata host");
    }
    if (!parsed.isSecure()) {
        return detail.set(.discovery, "Issuer URL must use HTTPS (or HTTP loopback)");
    }
    if (parsed.userinfo != null) {
        return detail.set(.discovery, "Issuer URL must not contain credentials");
    }
    if ((parsed.query != null and parsed.query.?.len > 0) or (parsed.fragment != null and parsed.fragment.?.len > 0)) {
        return detail.set(.discovery, "Issuer URL must not contain a query string or fragment");
    }
    const decoded_path = util.percentDecode(allocator, parsed.path) orelse
        return detail.set(.discovery, "Invalid issuer URL");
    defer allocator.free(decoded_path);
    const path = trimTrailingSlashes(decoded_path);
    const origin = try parsed.origin(allocator);
    defer allocator.free(origin);
    if (path.len == 0) return allocator.dupe(u8, origin);
    return std.fmt.allocPrint(allocator, "{s}{s}", .{ origin, path });
}

fn trimTrailingSlashes(p: []const u8) []const u8 {
    var end = p.len;
    while (end > 0 and p[end - 1] == '/') end -= 1;
    return p[0..end];
}

fn allowedOrigins(allocator: std.mem.Allocator, redirect_uri: []const u8, additional: []const []const u8, detail: *AidError) errors.Failure![][]const u8 {
    const base = parse(redirect_uri) orelse return detail.set(.configuration, "Invalid redirectURI");
    if (!base.isSecure()) return detail.set(.configuration, "Invalid redirectURI");
    var list: std.ArrayList([]const u8) = .empty;
    errdefer {
        for (list.items) |o| allocator.free(o);
        list.deinit(allocator);
    }
    try list.append(allocator, try base.origin(allocator));
    for (additional) |add| {
        const au = parse(add) orelse return detail.set(.configuration, "Invalid additionalRedirectOrigin");
        if (!au.isSecure()) return detail.set(.configuration, "Invalid additionalRedirectOrigin");
        try list.append(allocator, try au.origin(allocator));
    }
    return list.toOwnedSlice(allocator);
}

fn removeDotSegments(allocator: std.mem.Allocator, path: []const u8) ![]const u8 {
    // RFC 3986 §5.2.4.
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    var input = path;
    while (input.len > 0) {
        if (std.mem.startsWith(u8, input, "../")) {
            input = input[3..];
        } else if (std.mem.startsWith(u8, input, "./")) {
            input = input[2..];
        } else if (std.mem.startsWith(u8, input, "/./")) {
            input = input[2..];
        } else if (std.mem.eql(u8, input, "/.")) {
            input = "/";
        } else if (std.mem.startsWith(u8, input, "/../")) {
            input = input[3..];
            removeLastSegment(&out);
        } else if (std.mem.eql(u8, input, "/..")) {
            input = "/";
            removeLastSegment(&out);
        } else if (std.mem.eql(u8, input, ".") or std.mem.eql(u8, input, "..")) {
            input = "";
        } else {
            const start: usize = if (input[0] == '/') 1 else 0;
            const end = std.mem.indexOfScalarPos(u8, input, start, '/') orelse input.len;
            try out.appendSlice(allocator, input[0..end]);
            input = input[end..];
        }
    }
    return out.toOwnedSlice(allocator);
}

fn removeLastSegment(out: *std.ArrayList(u8)) void {
    if (std.mem.lastIndexOfScalar(u8, out.items, '/')) |idx| {
        out.shrinkRetainingCapacity(idx);
    }
}

const ResolvedUrl = struct {
    scheme: []const u8,
    userinfo: ?[]const u8,
    host: []const u8,
    port_raw: ?[]const u8,
    has_authority: bool,
    path: []const u8,
    path_owned: bool = false,
    query: ?[]const u8,
    fragment: ?[]const u8,

    fn toUrl(self: ResolvedUrl) Url {
        return .{
            .scheme = self.scheme,
            .userinfo = self.userinfo,
            .host = self.host,
            .has_authority = self.has_authority,
            .port_raw = self.port_raw,
            .port = if (self.port_raw) |p| parsePort(p) else null,
            .path = self.path,
            .query = self.query,
            .fragment = self.fragment,
        };
    }
};

pub fn normalizeReturnTo(allocator: std.mem.Allocator, return_to: []const u8, redirect_uri: []const u8, additional_origins: []const []const u8, detail: *AidError) errors.Failure![]const u8 {
    const trimmed = util.trimSpace(return_to);
    if (trimmed.len == 0) return allocator.dupe(u8, "");
    if (util.hasControlChars(trimmed) or std.mem.startsWith(u8, trimmed, "//") or std.mem.indexOfScalar(u8, trimmed, '\\') != null) {
        return detail.set(.configuration, "returnTo must not contain control characters, backslashes, or be protocol-relative");
    }
    const base = parse(redirect_uri) orelse return detail.set(.configuration, "Invalid redirectURI");
    if (!base.isSecure()) return detail.set(.configuration, "Invalid redirectURI");
    const reference = parse(trimmed) orelse return detail.set(.configuration, "Invalid returnTo URL");

    const resolved = try resolveReference(allocator, base, reference);
    defer if (resolved.path_owned) allocator.free(resolved.path);
    const resolved_url = resolved.toUrl();
    if (!resolved_url.isSecure()) {
        return detail.setf(.configuration, "returnTo must be a valid HTTPS (or loopback) URL: {s}", .{return_to});
    }
    if (resolved.userinfo != null) {
        return detail.set(.configuration, "returnTo must not contain credentials");
    }
    const origins = try allowedOrigins(allocator, redirect_uri, additional_origins, detail);
    defer {
        for (origins) |o| allocator.free(o);
        allocator.free(origins);
    }
    const origin = try resolved_url.origin(allocator);
    defer allocator.free(origin);
    var allowed = false;
    for (origins) |o| {
        if (std.mem.eql(u8, o, origin)) allowed = true;
    }
    if (!allowed) {
        return detail.set(.configuration, "returnTo origin is not permitted for this client");
    }

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    try out.appendSlice(allocator, resolved.scheme);
    try out.appendSlice(allocator, "://");
    const authority = try resolved_url.rawAuthority(allocator);
    defer allocator.free(authority);
    try out.appendSlice(allocator, authority);
    try appendEscapedPath(allocator, &out, resolved.path);
    if (resolved.query) |q| {
        try out.append(allocator, '?');
        try out.appendSlice(allocator, q);
    }
    if (resolved.fragment) |f| {
        try out.append(allocator, '#');
        try out.appendSlice(allocator, f);
    }
    return out.toOwnedSlice(allocator);
}

fn resolveReference(allocator: std.mem.Allocator, base: Url, reference: Url) !ResolvedUrl {
    if (reference.scheme) |scheme| {
        if (scheme.len > 0) {
            return .{
                .scheme = scheme,
                .userinfo = reference.userinfo,
                .host = reference.host orelse "",
                .port_raw = reference.port_raw,
                .has_authority = reference.has_authority,
                .path = reference.path,
                .query = reference.query,
                .fragment = reference.fragment,
            };
        }
    }
    var resolved: ResolvedUrl = .{
        .scheme = base.scheme orelse "",
        .userinfo = base.userinfo,
        .host = base.host orelse "",
        .port_raw = base.port_raw,
        .has_authority = true,
        .path = base.path,
        .query = base.query,
        .fragment = reference.fragment,
    };
    if (reference.has_authority) {
        resolved.userinfo = reference.userinfo;
        resolved.host = reference.host orelse "";
        resolved.port_raw = reference.port_raw;
        resolved.path = try removeDotSegments(allocator, reference.path);
        resolved.path_owned = true;
        resolved.query = reference.query;
    } else if (reference.path.len > 0 and reference.path[0] == '/') {
        resolved.path = try removeDotSegments(allocator, reference.path);
        resolved.path_owned = true;
        resolved.query = reference.query;
    } else if (reference.path.len == 0 and reference.query != null) {
        resolved.query = reference.query;
    } else if (reference.path.len == 0) {
        // Keep base path and query.
    } else {
        const slash = std.mem.lastIndexOfScalar(u8, base.path, '/');
        const merged = if (slash) |s| try std.fmt.allocPrint(allocator, "{s}{s}", .{ base.path[0 .. s + 1], reference.path }) else try allocator.dupe(u8, reference.path);
        resolved.path = try removeDotSegments(allocator, merged);
        resolved.path_owned = true;
        allocator.free(merged);
        resolved.query = reference.query;
    }
    return resolved;
}

fn appendEscapedPath(allocator: std.mem.Allocator, out: *std.ArrayList(u8), path: []const u8) !void {
    const hex = "0123456789ABCDEF";
    for (path) |c| {
        if (c == ' ' or c == '"' or c == '<' or c == '>' or c == '`' or c == '{' or c == '}' or c == '|' or c == '^' or c < 0x20 or c == 0x7f) {
            try out.append(allocator, '%');
            try out.append(allocator, hex[c >> 4]);
            try out.append(allocator, hex[c & 0xf]);
        } else {
            try out.append(allocator, c);
        }
    }
}

/// Post-logout redirect validation shares the returnTo policy.
pub fn validatePostLogoutRedirect(allocator: std.mem.Allocator, target: []const u8, redirect_uri: []const u8, additional_origins: []const []const u8, detail: *AidError) errors.Failure![]const u8 {
    return normalizeReturnTo(allocator, target, redirect_uri, additional_origins, detail);
}

fn normalizePathForCompare(allocator: std.mem.Allocator, path: []const u8) ![]const u8 {
    if (path.len == 0) return allocator.dupe(u8, "/");
    const decoded = util.percentDecode(allocator, path) orelse path;
    defer if (decoded.ptr != path.ptr) allocator.free(decoded);
    if (decoded.len > 1) {
        var end = decoded.len;
        while (end > 1 and decoded[end - 1] == '/') end -= 1;
        return allocator.dupe(u8, decoded[0..end]);
    }
    return allocator.dupe(u8, decoded);
}

pub const QueryPair = struct {
    key: []const u8,
    value: []const u8,
};

/// Splits a query string into decoded pairs. When `strict` is set, any
/// malformed escape makes the whole parse fail.
pub fn parseQueryPairs(allocator: std.mem.Allocator, query: ?[]const u8, strict: bool) ?[]QueryPair {
    const q = query orelse return &.{};
    if (q.len == 0) return &.{};
    var list: std.ArrayList(QueryPair) = .empty;
    errdefer list.deinit(allocator);
    var it = std.mem.splitScalar(u8, q, '&');
    while (it.next()) |pair| {
        if (pair.len == 0) continue;
        const eq = std.mem.indexOfScalar(u8, pair, '=');
        const raw_key = if (eq) |e| pair[0..e] else pair;
        const raw_value = if (eq) |e| pair[e + 1 ..] else "";
        const key = util.queryUnescape(allocator, raw_key) orelse {
            if (strict) return null;
            continue;
        };
        const value = util.queryUnescape(allocator, raw_value) orelse {
            allocator.free(key);
            if (strict) return null;
            continue;
        };
        list.append(allocator, .{ .key = key, .value = value }) catch {
            allocator.free(key);
            allocator.free(value);
            if (strict) return null;
            continue;
        };
    }
    return list.toOwnedSlice(allocator) catch null;
}

pub fn freeQueryPairs(allocator: std.mem.Allocator, pairs: []QueryPair) void {
    for (pairs) |p| {
        allocator.free(p.key);
        allocator.free(p.value);
    }
    allocator.free(pairs);
}

const callback_allowed_params = [_][]const u8{ "code", "state", "error", "error_description", "error_uri", "iss", "session_state" };

fn isAllowedCallbackParam(key: []const u8) bool {
    for (callback_allowed_params) |allowed| {
        if (std.mem.eql(u8, key, allowed)) return true;
    }
    return false;
}

pub fn assertCallbackUrl(allocator: std.mem.Allocator, callback_url: []const u8, redirect_uri: []const u8, additional_origins: []const []const u8, detail: *AidError) errors.Failure!void {
    if (util.hasControlChars(callback_url)) {
        return detail.set(.callback, "Callback URL must not contain control characters");
    }
    const cb = parse(callback_url) orelse return detail.set(.callback, "Callback URL is invalid");
    const cb_scheme = cb.scheme orelse return detail.set(.callback, "Callback URL is invalid");
    const cb_host = cb.host orelse return detail.set(.callback, "Callback URL is invalid");
    if (cb_scheme.len == 0 or cb_host.len == 0) {
        return detail.set(.callback, "Callback URL is invalid");
    }
    if (!cb.isSecure() or cb.userinfo != null) {
        return detail.set(.callback, "Callback URL must use HTTPS (or HTTP loopback) without credentials");
    }
    const expected = parse(redirect_uri) orelse return detail.set(.configuration, "Invalid redirectURI");
    const origins = try allowedOrigins(allocator, redirect_uri, additional_origins, detail);
    defer {
        for (origins) |o| allocator.free(o);
        allocator.free(origins);
    }
    const cb_origin = try cb.origin(allocator);
    defer allocator.free(cb_origin);
    var origin_ok = false;
    for (origins) |o| {
        if (std.mem.eql(u8, o, cb_origin)) origin_ok = true;
    }
    if (!origin_ok) {
        return detail.set(.callback, "Callback URL origin does not match configured redirectURI");
    }
    const cb_path = try normalizePathForCompare(allocator, cb.path);
    defer allocator.free(cb_path);
    const exp_path = try normalizePathForCompare(allocator, expected.path);
    defer allocator.free(exp_path);
    if (!std.mem.eql(u8, cb_path, exp_path)) {
        return detail.set(.callback, "Callback URL path does not match configured redirectURI");
    }
    const pairs = parseQueryPairs(allocator, cb.query, true) orelse
        return detail.set(.callback, "Callback URL has malformed query parameters");
    defer freeQueryPairs(allocator, pairs);
    for (pairs, 0..) |pair, idx| {
        if (!isAllowedCallbackParam(pair.key)) {
            return detail.setf(.callback, "Callback URL contains unexpected parameter \"{s}\"", .{pair.key});
        }
        for (pairs[idx + 1 ..]) |later| {
            if (std.mem.eql(u8, pair.key, later.key)) {
                return detail.setf(.callback, "Callback URL contains duplicate parameter \"{s}\"", .{pair.key});
            }
        }
    }
}

pub const CallbackParams = struct {
    code: []const u8 = "",
    state: []const u8 = "",
    oauth_error: []const u8 = "",
    error_description: []const u8 = "",
    error_uri: []const u8 = "",
    iss: []const u8 = "",
};

/// Extracts callback parameters (first value wins, mirroring Go's
/// url.Values.Get). All strings are dupe'd from `allocator`.
pub fn parseCallback(allocator: std.mem.Allocator, callback_url: []const u8, detail: *AidError) errors.Failure!CallbackParams {
    const cb = parse(callback_url) orelse return detail.set(.callback, "Invalid callback URL");
    const pairs = parseQueryPairs(allocator, cb.query, false) orelse return detail.set(.callback, "Invalid callback URL");
    defer freeQueryPairs(allocator, pairs);
    var out: CallbackParams = .{};
    const fields = [_]struct { key: []const u8, dst: *[]const u8 }{
        .{ .key = "code", .dst = &out.code },
        .{ .key = "state", .dst = &out.state },
        .{ .key = "error", .dst = &out.oauth_error },
        .{ .key = "error_description", .dst = &out.error_description },
        .{ .key = "error_uri", .dst = &out.error_uri },
        .{ .key = "iss", .dst = &out.iss },
    };
    for (fields) |f| {
        for (pairs) |pair| {
            if (std.mem.eql(u8, pair.key, f.key)) {
                f.dst.* = try allocator.dupe(u8, pair.value);
                break;
            }
        }
    }
    return out;
}

test "issuer normalization" {
    const a = std.testing.allocator;
    var detail = AidError.init(a);
    defer detail.deinit();
    const got = try normalizeIssuer(a, "https://id.example.com:443///", &detail);
    defer a.free(got);
    try std.testing.expectEqualStrings("https://id.example.com", got);

    try std.testing.expectError(error.DiscoveryError, normalizeIssuer(a, "https://0177.0.0.1", &detail));
    try std.testing.expectError(error.DiscoveryError, normalizeIssuer(a, "https://2130706433", &detail));
    try std.testing.expectError(error.DiscoveryError, normalizeIssuer(a, "https://0x7f000001", &detail));
    try std.testing.expectError(error.DiscoveryError, normalizeIssuer(a, "https://127.1", &detail));
    try std.testing.expectError(error.DiscoveryError, normalizeIssuer(a, "http://id.example.com", &detail));
}

test "obfuscated host syntax" {
    try std.testing.expect(hasObfuscatedHostSyntax("https://0177.0.0.1"));
    try std.testing.expect(hasObfuscatedHostSyntax("https://2130706433"));
    try std.testing.expect(hasObfuscatedHostSyntax("https://0xa9fea9fe"));
    try std.testing.expect(hasObfuscatedHostSyntax("https://169.254.43518"));
    try std.testing.expect(!hasObfuscatedHostSyntax("https://id.example.com"));
    try std.testing.expect(!hasObfuscatedHostSyntax("https://93.184.216.34"));
}

test "returnTo resolution" {
    const a = std.testing.allocator;
    var detail = AidError.init(a);
    defer detail.deinit();
    const got = try normalizeReturnTo(a, "/dashboard?tab=security", "https://app.example.com/auth/callback", &.{}, &detail);
    defer a.free(got);
    try std.testing.expectEqualStrings("https://app.example.com/dashboard?tab=security", got);
    try std.testing.expectError(error.ConfigurationError, normalizeReturnTo(a, "https://evil.example.com/x", "https://app.example.com/auth/callback", &.{}, &detail));
    try std.testing.expectError(error.ConfigurationError, normalizeReturnTo(a, "//evil.example.com/x", "https://app.example.com/auth/callback", &.{}, &detail));
}

test "callback assertion" {
    const a = std.testing.allocator;
    var detail = AidError.init(a);
    defer detail.deinit();
    try assertCallbackUrl(a, "https://app.example.com/auth/callback?code=abc&state=xyz", "https://app.example.com/auth/callback", &.{}, &detail);
    try std.testing.expectError(error.CallbackError, assertCallbackUrl(a, "https://app.example.com/auth/callback?code=a&code=b", "https://app.example.com/auth/callback", &.{}, &detail));
    try std.testing.expectError(error.CallbackError, assertCallbackUrl(a, "https://app.example.com/auth/callback?redirect_uri=https://evil.example.com", "https://app.example.com/auth/callback", &.{}, &detail));
}
