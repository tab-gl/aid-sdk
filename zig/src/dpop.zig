const std = @import("std");
const crypto = @import("crypto.zig");
const errors = @import("errors.zig");
const jsonx = @import("jsonx.zig");
const util = @import("util.zig");

const AidError = errors.AidError;

pub const PROOF_TYPE = "dpop+jwt";
pub const PROOF_TTL_SECONDS: i64 = 60;

/// In-memory EC P-256 key pair for DPoP proofs (RFC 9449). The private key
/// is never serialized, persisted, or logged.
pub const KeyPair = struct {
    secret: [32]u8,
    x: [32]u8,
    y: [32]u8,

    pub fn generate() KeyPair {
        const kp = std.crypto.sign.ecdsa.EcdsaP256Sha256.KeyPair.generate();
        return fromStd(kp);
    }

    pub fn fromSecret(secret: [32]u8) !KeyPair {
        const sk = try std.crypto.sign.ecdsa.EcdsaP256Sha256.SecretKey.fromBytes(secret);
        const kp = try std.crypto.sign.ecdsa.EcdsaP256Sha256.KeyPair.fromSecretKey(sk);
        return fromStd(kp);
    }

    fn fromStd(kp: std.crypto.sign.ecdsa.EcdsaP256Sha256.KeyPair) KeyPair {
        var out: KeyPair = .{ .secret = kp.secret_key.toBytes(), .x = undefined, .y = undefined };
        const sec1 = kp.public_key.toUncompressedSec1();
        @memcpy(&out.x, sec1[1..33]);
        @memcpy(&out.y, sec1[33..65]);
        return out;
    }

    /// RFC 7638 JWK thumbprint of the public key.
    pub fn thumbprint(self: *const KeyPair, allocator: std.mem.Allocator) ![]const u8 {
        const x_enc = try util.b64urlEncode(allocator, &self.x);
        defer allocator.free(x_enc);
        const y_enc = try util.b64urlEncode(allocator, &self.y);
        defer allocator.free(y_enc);
        const json_text = try std.fmt.allocPrint(allocator, "{{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"{s}\",\"y\":\"{s}\"}}", .{ x_enc, y_enc });
        defer allocator.free(json_text);
        const digest = try crypto.hashAlloc(allocator, .sha256, json_text);
        defer allocator.free(digest);
        return util.b64urlEncode(allocator, digest);
    }

    /// Mints a DPoP proof JWT bound to method/URL (and the access token via
    /// `ath` when one is supplied).
    pub fn createProof(
        self: *const KeyPair,
        allocator: std.mem.Allocator,
        env: *const util.Env,
        method: []const u8,
        url_text: []const u8,
        access_token: []const u8,
        now_ms: i64,
        detail: *AidError,
    ) errors.Failure![]const u8 {
        const x_enc = try util.b64urlEncode(allocator, &self.x);
        defer allocator.free(x_enc);
        const y_enc = try util.b64urlEncode(allocator, &self.y);
        defer allocator.free(y_enc);
        const header_json = try std.fmt.allocPrint(allocator, "{{\"typ\":\"dpop+jwt\",\"alg\":\"ES256\",\"jwk\":{{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"{s}\",\"y\":\"{s}\"}}}}", .{ x_enc, y_enc });
        defer allocator.free(header_json);

        const jti = try util.randomString(allocator, env, 32);
        defer allocator.free(jti);
        const method_upper = try allocator.dupe(u8, method);
        defer allocator.free(method_upper);
        for (method_upper) |*c| c.* = std.ascii.toUpper(c.*);

        // Keys are comptime literals and values borrow from locals freed
        // below; only the map storage itself is released.
        var claims_map = jsonx.ObjectMap.init(allocator);
        defer claims_map.deinit();
        try claims_map.put("jti", .{ .string = jti });
        try claims_map.put("htm", .{ .string = method_upper });
        try claims_map.put("htu", .{ .string = url_text });
        try claims_map.put("iat", .{ .integer = @divTrunc(now_ms, 1000) });
        if (access_token.len > 0) {
            const digest = try crypto.hashAlloc(allocator, .sha256, access_token);
            defer allocator.free(digest);
            const ath = try util.b64urlEncode(allocator, digest);
            defer allocator.free(ath);
            try claims_map.put("ath", .{ .string = ath });
        }
        const claims_json = try jsonx.stringify(allocator, .{ .object = claims_map });
        defer allocator.free(claims_json);

        const header_b64 = try util.b64urlEncode(allocator, header_json);
        defer allocator.free(header_b64);
        const claims_b64 = try util.b64urlEncode(allocator, claims_json);
        defer allocator.free(claims_b64);
        const signing_input = try std.fmt.allocPrint(allocator, "{s}.{s}", .{ header_b64, claims_b64 });
        defer allocator.free(signing_input);

        const sk = std.crypto.sign.ecdsa.EcdsaP256Sha256.SecretKey.fromBytes(self.secret) catch
            return detail.set(.token, "Failed to create DPoP key pair");
        const kp = std.crypto.sign.ecdsa.EcdsaP256Sha256.KeyPair.fromSecretKey(sk) catch
            return detail.set(.token, "Failed to create DPoP key pair");
        var signer = kp.signer(null) catch
            return detail.set(.token, "Failed to sign DPoP proof");
        signer.update(signing_input);
        const signature = signer.finalize() catch
            return detail.set(.token, "Failed to sign DPoP proof");
        const sig_bytes = signature.toBytes();
        const sig_b64 = try util.b64urlEncode(allocator, &sig_bytes);
        defer allocator.free(sig_b64);
        return std.fmt.allocPrint(allocator, "{s}.{s}", .{ signing_input, sig_b64 });
    }
};

/// True when the token type marks the access token as DPoP-bound.
pub fn isBoundToken(token_type: []const u8) bool {
    return std.ascii.eqlIgnoreCase(util.trimSpace(token_type), "DPoP");
}

/// Authorization header scheme for a token type ("DPoP" bound, else "Bearer").
pub fn authorizationScheme(token_type: []const u8) []const u8 {
    return if (isBoundToken(token_type)) "DPoP" else "Bearer";
}

test "dpop proof shape" {
    const a = std.testing.allocator;
    var detail = AidError.init(a);
    defer detail.deinit();
    const env = util.Env{};
    const kp = KeyPair.generate();
    const proof = try kp.createProof(a, &env, "POST", "https://identity.example.test/token", "", 1_700_000_000_000, &detail);
    defer a.free(proof);
    try std.testing.expect(std.mem.count(u8, proof, ".") == 2);
    var parts = std.mem.splitScalar(u8, proof, '.');
    const header_b64 = parts.next().?;
    const header_json = util.b64urlDecode(a, header_b64) orelse unreachable;
    defer a.free(header_json);
    const header = try jsonx.parse(a, header_json);
    defer jsonx.freeValue(a, header);
    try std.testing.expectEqualStrings("dpop+jwt", jsonx.getString(header, "typ").?);
    try std.testing.expectEqualStrings("ES256", jsonx.getString(header, "alg").?);
    try std.testing.expect(jsonx.objectGet(header, "kid") == null);
    const jwk = jsonx.objectGet(header, "jwk").?;
    try std.testing.expectEqualStrings("EC", jsonx.getString(jwk, "kty").?);
    try std.testing.expectEqualStrings("P-256", jsonx.getString(jwk, "crv").?);
    const thumb = try kp.thumbprint(a);
    defer a.free(thumb);
    try std.testing.expect(thumb.len > 0);
    try std.testing.expect(isBoundToken("dpop"));
    try std.testing.expect(!isBoundToken("Bearer"));
}
