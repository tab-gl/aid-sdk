const std = @import("std");
const util = @import("util.zig");

const Big = std.math.big.int.Managed;

pub const HashAlg = enum {
    sha256,
    sha384,
    sha512,

    pub fn digestLen(self: HashAlg) usize {
        return switch (self) {
            .sha256 => 32,
            .sha384 => 48,
            .sha512 => 64,
        };
    }

    pub fn fromAlgName(alg: []const u8) ?HashAlg {
        if (std.mem.endsWith(u8, alg, "256")) return .sha256;
        if (std.mem.endsWith(u8, alg, "384")) return .sha384;
        if (std.mem.endsWith(u8, alg, "512")) return .sha512;
        return null;
    }
};

pub fn hash(alg: HashAlg, data: []const u8, out: []u8) void {
    switch (alg) {
        .sha256 => {
            var digest: [32]u8 = undefined;
            std.crypto.hash.sha2.Sha256.hash(data, &digest, .{});
            @memcpy(out[0..32], &digest);
        },
        .sha384 => {
            var digest: [48]u8 = undefined;
            std.crypto.hash.sha2.Sha384.hash(data, &digest, .{});
            @memcpy(out[0..48], &digest);
        },
        .sha512 => {
            var digest: [64]u8 = undefined;
            std.crypto.hash.sha2.Sha512.hash(data, &digest, .{});
            @memcpy(out[0..64], &digest);
        },
    }
}

pub fn hashAlloc(allocator: std.mem.Allocator, alg: HashAlg, data: []const u8) ![]const u8 {
    const out = try allocator.alloc(u8, alg.digestLen());
    hash(alg, data, out);
    return out;
}

// ---------------------------------------------------------------------
// Big-integer helpers (verification only: all inputs are public)
// ---------------------------------------------------------------------

fn intFromHex(allocator: std.mem.Allocator, hex: []const u8) !Big {
    var v = try Big.init(allocator);
    errdefer v.deinit();
    try v.setString(16, hex);
    return v;
}

fn intFromBytesBE(allocator: std.mem.Allocator, bytes: []const u8) !Big {
    if (bytes.len == 0) {
        const v = try Big.init(allocator);
        return v;
    }
    const hex = try util.hexEncode(allocator, bytes);
    defer allocator.free(hex);
    return intFromHex(allocator, hex);
}

/// Lowercase hex without leading zeros ("0" for zero).
fn intToHex(allocator: std.mem.Allocator, x: *const Big) ![]const u8 {
    return x.toConst().toStringAlloc(allocator, 16, .lower);
}

fn bigRem(allocator: std.mem.Allocator, a: *const Big, m: *const Big) !Big {
    var q = try Big.init(allocator);
    defer q.deinit();
    var r = try Big.init(allocator);
    errdefer r.deinit();
    try q.divFloor(&r, a, m);
    // divFloor remainder takes the divisor's sign; normalize to [0, m).
    if (!r.isPositive()) {
        var r2 = try Big.init(allocator);
        errdefer r2.deinit();
        try r2.add(&r, m);
        r.deinit();
        return r2;
    }
    return r;
}

fn mulMod(allocator: std.mem.Allocator, a: *const Big, b: *const Big, m: *const Big) !Big {
    var t = try Big.init(allocator);
    errdefer t.deinit();
    try t.mul(&t, a, b);
    const r = try bigRem(allocator, &t, m);
    t.deinit();
    return r;
}

fn modexp(allocator: std.mem.Allocator, base: *const Big, exponent: *const Big, modulus: *const Big) !Big {
    var result = try Big.init(allocator);
    errdefer result.deinit();
    try result.setString(10, "1");
    var b = try bigRem(allocator, base, modulus);
    errdefer b.deinit();
    var e = try Big.init(allocator);
    errdefer e.deinit();
    try e.copy(exponent.toConst());
    const two = try intFromHex(allocator, "2");
    defer two.deinit();
    while (!e.eqlZero()) {
        if (e.isOdd()) {
            const r = try mulMod(allocator, &result, &b, modulus);
            result.deinit();
            result = r;
        }
        // e /= 2
        var q = try Big.init(allocator);
        defer q.deinit();
        var rem = try Big.init(allocator);
        defer rem.deinit();
        try q.divFloor(&rem, &e, &two);
        e.deinit();
        e = try Big.init(allocator);
        errdefer e.deinit();
        try e.copy(q.toConst());
        const b2 = try mulMod(allocator, &b, &b, modulus);
        b.deinit();
        b = b2;
    }
    b.deinit();
    e.deinit();
    return result;
}

fn intToBytesBE(allocator: std.mem.Allocator, x: *const Big, out_len: usize) ![]const u8 {
    const hex = try intToHex(allocator, x);
    defer allocator.free(hex);
    const out = try allocator.alloc(u8, out_len);
    errdefer allocator.free(out);
    @memset(out, 0);
    var hi = hex;
    if (hi.len > 2 and std.mem.startsWith(u8, hi, "-0")) hi = hi[2..];
    if (hi.len == 1 and hi[0] == '0') return out;
    if (hi.len % 2 == 1) {
        // Prepend implicit leading zero nibble.
        const shifted = try allocator.alloc(u8, hi.len + 1);
        defer allocator.free(shifted);
        shifted[0] = '0';
        @memcpy(shifted[1..], hi);
        hi = shifted;
    }
    if (hi.len > out_len * 2) return error.OutOfMemory;
    const skip = out_len * 2 - hi.len;
    var i: usize = 0;
    while (i < hi.len) : (i += 2) {
        const hi_nib = util.hexValue(hi[i]) orelse return error.OutOfMemory;
        const lo_nib = util.hexValue(hi[i + 1]) orelse return error.OutOfMemory;
        out[skip / 2 + i / 2] = (hi_nib << 4) | lo_nib;
    }
    return out;
}

fn bitLenOfBytes(bytes: []const u8) usize {
    for (bytes, 0..) |b, i| {
        if (b != 0) {
            var bits: usize = (bytes.len - i) * 8;
            var v = b;
            while (v & 0x80 == 0) {
                bits -= 1;
                v <<= 1;
            }
            return bits;
        }
    }
    return 0;
}

fn mgf1(allocator: std.mem.Allocator, seed: []const u8, mask_len: usize, alg: HashAlg) ![]const u8 {
    const hlen = alg.digestLen();
    const out = try allocator.alloc(u8, mask_len);
    errdefer allocator.free(out);
    var counter: u32 = 0;
    var produced: usize = 0;
    var seed_buf: std.ArrayList(u8) = .empty;
    defer seed_buf.deinit(allocator);
    try seed_buf.appendSlice(allocator, seed);
    while (produced < mask_len) {
        const ctr = [_]u8{
            @intCast((counter >> 24) & 0xff),
            @intCast((counter >> 16) & 0xff),
            @intCast((counter >> 8) & 0xff),
            @intCast(counter & 0xff),
        };
        const saved = seed_buf.items.len;
        try seed_buf.appendSlice(allocator, &ctr);
        var digest_buf: [64]u8 = undefined;
        hash(alg, seed_buf.items, digest_buf[0..hlen]);
        seed_buf.shrinkRetainingCapacity(saved);
        const take = @min(hlen, mask_len - produced);
        @memcpy(out[produced .. produced + take], digest_buf[0..take]);
        produced += take;
        counter += 1;
    }
    return out;
}

/// RSA PKCS#1 v1.5 verification (RS256/384/512).
pub fn rsaVerifyPkcs1(
    allocator: std.mem.Allocator,
    n_bytes: []const u8,
    e_bytes: []const u8,
    signature: []const u8,
    alg: HashAlg,
    signing_input: []const u8,
) !bool {
    if (n_bytes.len == 0 or signature.len == 0) return false;
    const n = try intFromBytesBE(allocator, n_bytes);
    defer n.deinit();
    const e = try intFromBytesBE(allocator, e_bytes);
    defer e.deinit();
    const s = try intFromBytesBE(allocator, signature);
    defer s.deinit();
    if (s.order(n) != .lt) return false;
    const m = try modexp(allocator, &s, &e, &n);
    defer m.deinit();
    const k = (bitLenOfBytes(n_bytes) + 7) / 8;
    const em = try intToBytesBE(allocator, &m, k);
    defer allocator.free(em);

    const digest = try hashAlloc(allocator, alg, signing_input);
    defer allocator.free(digest);
    const prefix: []const u8 = switch (alg) {
        .sha256 => "\x30\x31\x30\x0d\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x01\x05\x00\x04\x20",
        .sha384 => "\x30\x41\x30\x0d\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x02\x05\x00\x04\x30",
        .sha512 => "\x30\x51\x30\x0d\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x03\x05\x00\x04\x40",
    };
    const t_len = prefix.len + digest.len;
    if (k < t_len + 11) return false;
    var expected = try allocator.alloc(u8, k);
    defer allocator.free(expected);
    expected[0] = 0x00;
    expected[1] = 0x01;
    @memset(expected[2 .. k - t_len - 1], 0xff);
    expected[k - t_len - 1] = 0x00;
    @memcpy(expected[k - t_len .. k - t_len + prefix.len], prefix);
    @memcpy(expected[k - digest.len ..], digest);
    return util.ctEqual(em, expected);
}

/// RSA-PSS verification (PS256/384/512) with MGF1 using the same hash.
pub fn rsaVerifyPss(
    allocator: std.mem.Allocator,
    n_bytes: []const u8,
    e_bytes: []const u8,
    signature: []const u8,
    alg: HashAlg,
    signing_input: []const u8,
) !bool {
    if (n_bytes.len == 0 or signature.len == 0) return false;
    const n = try intFromBytesBE(allocator, n_bytes);
    defer n.deinit();
    const e = try intFromBytesBE(allocator, e_bytes);
    defer e.deinit();
    const s = try intFromBytesBE(allocator, signature);
    defer s.deinit();
    if (s.order(n) != .lt) return false;
    const mod_bits = bitLenOfBytes(n_bytes);
    const em_bits = mod_bits - 1;
    const em_len = (em_bits + 7) / 8;
    const hlen = alg.digestLen();
    if (em_len < hlen + 2) return false;
    const m = try modexp(allocator, &s, &e, &n);
    defer m.deinit();
    const em = try intToBytesBE(allocator, &m, em_len);
    defer allocator.free(em);

    if (em[em.len - 1] != 0xbc) return false;
    const masked_db_len = em_len - hlen - 1;
    const masked_db = em[0..masked_db_len];
    const h = em[masked_db_len .. masked_db_len + hlen];
    const top_bits_mask: u8 = @intCast(@as(u8, 0xff) >> @intCast(8 * em_len - em_bits));
    if (masked_db[0] & ~top_bits_mask != 0) return false;
    const db_mask = try mgf1(allocator, h, masked_db_len, alg);
    defer allocator.free(db_mask);
    const db = try allocator.dupe(u8, masked_db);
    defer allocator.free(db);
    for (db, 0..) |*b, i| b.* ^= db_mask[i];
    db[0] &= top_bits_mask;
    // DB = PS || 0x01 || salt
    var idx: usize = 0;
    while (idx < db.len and db[idx] == 0x00) idx += 1;
    if (idx >= db.len or db[idx] != 0x01) return false;
    const salt = db[idx + 1 ..];
    const m_hash = try hashAlloc(allocator, alg, signing_input);
    defer allocator.free(m_hash);
    // M' = (8 x 0x00) || mHash || salt
    var mp: std.ArrayList(u8) = .empty;
    defer mp.deinit(allocator);
    try mp.appendRepeatedNTimes(allocator, 0, 8);
    try mp.appendSlice(allocator, m_hash);
    try mp.appendSlice(allocator, salt);
    var h_prime_buf: [64]u8 = undefined;
    hash(alg, mp.items, h_prime_buf[0..hlen]);
    return util.ctEqual(h_prime_buf[0..hlen], h);
}

fn ecdsaVerifyStdP256(x: []const u8, y: []const u8, signature: []const u8, signing_input: []const u8) bool {
    if (x.len > 32 or y.len > 32 or signature.len != 64) return false;
    var sec1: [65]u8 = [_]u8{0} ** 65;
    sec1[0] = 0x04;
    @memcpy(sec1[1 + (32 - x.len) .. 33], x);
    @memcpy(sec1[33 + (32 - y.len) .. 65], y);
    const pk = std.crypto.sign.ecdsa.EcdsaP256Sha256.PublicKey.fromSec1(&sec1) catch return false;
    var sig_arr: [64]u8 = undefined;
    @memcpy(&sig_arr, signature);
    const sig = std.crypto.sign.ecdsa.EcdsaP256Sha256.Signature.fromBytes(sig_arr);
    std.crypto.sign.ecdsa.EcdsaP256Sha256.verify(sig, signing_input, pk) catch return false;
    return true;
}

fn ecdsaVerifyStdP384(x: []const u8, y: []const u8, signature: []const u8, signing_input: []const u8) bool {
    if (x.len > 48 or y.len > 48 or signature.len != 96) return false;
    var sec1: [97]u8 = [_]u8{0} ** 97;
    sec1[0] = 0x04;
    @memcpy(sec1[1 + (48 - x.len) .. 49], x);
    @memcpy(sec1[49 + (48 - y.len) .. 97], y);
    const pk = std.crypto.sign.ecdsa.EcdsaP384Sha384.PublicKey.fromSec1(&sec1) catch return false;
    var sig_arr: [96]u8 = undefined;
    @memcpy(&sig_arr, signature);
    const sig = std.crypto.sign.ecdsa.EcdsaP384Sha384.Signature.fromBytes(sig_arr);
    std.crypto.sign.ecdsa.EcdsaP384Sha384.verify(sig, signing_input, pk) catch return false;
    return true;
}

pub fn ed25519Verify(signature: []const u8, signing_input: []const u8, public_key: []const u8) bool {
    if (signature.len != 64 or public_key.len != 32) return false;
    var pk_bytes: [32]u8 = undefined;
    @memcpy(&pk_bytes, public_key);
    const pk = std.crypto.sign.Ed25519.PublicKey.fromBytes(pk_bytes) catch return false;
    var sig_bytes: [64]u8 = undefined;
    @memcpy(&sig_bytes, signature);
    std.crypto.sign.Ed25519.verify(std.crypto.sign.Ed25519.Signature.fromBytes(sig_bytes), signing_input, pk) catch return false;
    return true;
}

// ---------------------------------------------------------------------
// P-521 ECDSA verification (std has no P-521 curve)
// ---------------------------------------------------------------------

const p521_hex = struct {
    const p = "1ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
    const a = "1fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffc";
    const b = "51953eb9618e1c9a1f929a21a0b68540eea2da725b99b315f3b8b489918ef109e156193951ec7e937b1652c0bd3bb1bf073573df883d2c34f1ef451fd46b503f00";
    const gx = "c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd66";
    const gy = "11839296a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd17273e662c97ee72995ef42640c550b9013fad0761353c7086a272c24088be94769fd16650";
    const n = "1fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409";
};

const P521 = struct {
    alloc: std.mem.Allocator,
    p: Big,
    a: Big,
    b: Big,
    gx: Big,
    gy: Big,
    n: Big,

    const Point = struct {
        x: Big,
        y: Big,
        inf: bool,
    };

    fn init(allocator: std.mem.Allocator) !P521 {
        var self: P521 = undefined;
        self.alloc = allocator;
        self.p = try intFromHex(allocator, p521_hex.p);
        errdefer self.p.deinit();
        self.a = try intFromHex(allocator, p521_hex.a);
        errdefer self.a.deinit();
        self.b = try intFromHex(allocator, p521_hex.b);
        errdefer self.b.deinit();
        self.gx = try intFromHex(allocator, p521_hex.gx);
        errdefer self.gx.deinit();
        self.gy = try intFromHex(allocator, p521_hex.gy);
        errdefer self.gy.deinit();
        self.n = try intFromHex(allocator, p521_hex.n);
        errdefer self.n.deinit();
        return self;
    }

    fn deinit(self: *P521) void {
        self.p.deinit();
        self.a.deinit();
        self.b.deinit();
        self.gx.deinit();
        self.gy.deinit();
        self.n.deinit();
    }

    fn fadd(self: *const P521, x: *const Big, y: *const Big) !Big {
        var t = try Big.init(self.alloc);
        errdefer t.deinit();
        try t.add(&t, x, y);
        const r = try bigRem(self.alloc, &t, &self.p);
        t.deinit();
        return r;
    }

    fn fsub(self: *const P521, x: *const Big, y: *const Big) !Big {
        var t = try Big.init(self.alloc);
        errdefer t.deinit();
        try t.sub(&t, x, y);
        if (!t.isPositive()) {
            var t2 = try Big.init(self.alloc);
            errdefer t2.deinit();
            try t2.add(&t2, &t, &self.p);
            t.deinit();
            return t2;
        }
        return t;
    }

    fn fmul(self: *const P521, x: *const Big, y: *const Big) !Big {
        return mulMod(self.alloc, x, y, &self.p);
    }

    fn finv(self: *const P521, x: *const Big) !Big {
        // Fermat: x^(p-2) mod p (p is prime).
        var exp = try Big.init(self.alloc);
        errdefer exp.deinit();
        var two = try intFromHex(self.alloc, "2");
        defer two.deinit();
        try exp.sub(&exp, &self.p, &two);
        const r = try modexp(self.alloc, x, &exp, &self.p);
        exp.deinit();
        return r;
    }

    fn pointDouble(self: *const P521, pt: *const Point) !Point {
        if (pt.inf or pt.y.eqlZero()) {
            return .{ .x = try Big.init(self.alloc), .y = try Big.init(self.alloc), .inf = true };
        }
        // lambda = (3x^2 + a) / (2y)
        var x2 = try self.fmul(&pt.x, &pt.x);
        defer x2.deinit();
        var three = try Big.init(self.alloc);
        defer three.deinit();
        try three.setString(10, "3");
        var num = try self.fmul(&x2, &three);
        defer num.deinit();
        var num2 = try self.fadd(&num, &self.a);
        defer num2.deinit();
        var two_y_base = try Big.init(self.alloc);
        defer two_y_base.deinit();
        try two_y_base.setString(10, "2");
        var den = try self.fmul(&pt.y, &two_y_base);
        defer den.deinit();
        var den_inv = try self.finv(&den);
        defer den_inv.deinit();
        var lambda = try self.fmul(&num2, &den_inv);
        defer lambda.deinit();
        var lambda2 = try self.fmul(&lambda, &lambda);
        defer lambda2.deinit();
        var x3 = try self.fsub(&lambda2, &pt.x);
        defer x3.deinit();
        var x3b = try self.fsub(&x3, &pt.x);
        defer x3b.deinit();
        var y3 = try self.fsub(&pt.x, &x3b);
        defer y3.deinit();
        var prod = try self.fmul(&lambda, &y3);
        defer prod.deinit();
        var y3f = try self.fsub(&prod, &pt.y);
        defer y3f.deinit();
        return .{ .x = x3b, .y = y3f, .inf = false };
    }

    fn pointAdd(self: *const P521, p1: *const Point, p2: *const Point) !Point {
        if (p1.inf) return clonePoint(self.alloc, p2);
        if (p2.inf) return clonePoint(self.alloc, p1);
        if (p1.x.eql(p2.x)) {
            if (p1.y.eql(p2.y)) return try self.pointDouble(p1);
            // P + (-P) = inf
            return .{ .x = try Big.init(self.alloc), .y = try Big.init(self.alloc), .inf = true };
        }
        var num = try self.fsub(&p2.y, &p1.y);
        defer num.deinit();
        var den = try self.fsub(&p2.x, &p1.x);
        defer den.deinit();
        var den_inv = try self.finv(&den);
        defer den_inv.deinit();
        var lambda = try self.fmul(&num, &den_inv);
        defer lambda.deinit();
        var lambda2 = try self.fmul(&lambda, &lambda);
        defer lambda2.deinit();
        var x3 = try self.fsub(&lambda2, &p1.x);
        defer x3.deinit();
        var x3b = try self.fsub(&x3, &p2.x);
        defer x3b.deinit();
        var y3 = try self.fsub(&p1.x, &x3b);
        defer y3.deinit();
        var prod = try self.fmul(&lambda, &y3);
        defer prod.deinit();
        var y3f = try self.fsub(&prod, &p1.y);
        defer y3f.deinit();
        return .{ .x = x3b, .y = y3f, .inf = false };
    }

    fn clonePoint(alloc: std.mem.Allocator, pt: *const Point) !Point {
        var x = try Big.init(alloc);
        errdefer x.deinit();
        try x.copy(pt.x.toConst());
        var y = try Big.init(alloc);
        errdefer y.deinit();
        try y.copy(pt.y.toConst());
        return .{ .x = x, .y = y, .inf = pt.inf };
    }

    fn freePoint(self: *const P521, pt: *Point) void {
        _ = self;
        pt.x.deinit();
        pt.y.deinit();
    }

    fn scalarMul(self: *const P521, scalar: *const Big, pt: *const Point) !Point {
        var result: Point = .{ .x = try Big.init(self.alloc), .y = try Big.init(self.alloc), .inf = true };
        errdefer self.freePoint(&result);
        var addend = try clonePoint(self.alloc, pt);
        errdefer self.freePoint(&addend);
        var k = try Big.init(self.alloc);
        errdefer k.deinit();
        try k.copy(scalar.toConst());
        const two = try intFromHex(self.alloc, "2");
        defer two.deinit();
        while (!k.eqlZero()) {
            if (k.isOdd()) {
                const sum = try self.pointAdd(&result, &addend);
                self.freePoint(&result);
                result = sum;
            }
            var q = try Big.init(self.alloc);
            defer q.deinit();
            var rem = try Big.init(self.alloc);
            defer rem.deinit();
            try q.divFloor(&rem, &k, &two);
            k.deinit();
            k = try Big.init(self.alloc);
            errdefer k.deinit();
            try k.copy(q.toConst());
            if (!k.eqlZero()) {
                const doubled = try self.pointDouble(&addend);
                self.freePoint(&addend);
                addend = doubled;
            }
        }
        k.deinit();
        self.freePoint(&addend);
        return result;
    }

    fn onCurve(self: *const P521, pt: *const Point) !bool {
        // y^2 == x^3 + a*x + b (mod p)
        var lhs = try self.fmul(&pt.y, &pt.y);
        defer lhs.deinit();
        var x2 = try self.fmul(&pt.x, &pt.x);
        defer x2.deinit();
        var x3 = try self.fmul(&x2, &pt.x);
        defer x3.deinit();
        var ax = try self.fmul(&self.a, &pt.x);
        defer ax.deinit();
        var rhs = try self.fadd(&x3, &ax);
        defer rhs.deinit();
        var rhs2 = try self.fadd(&rhs, &self.b);
        defer rhs2.deinit();
        return lhs.eql(rhs2);
    }
};

pub fn ecdsaVerifyP521(
    allocator: std.mem.Allocator,
    x_bytes: []const u8,
    y_bytes: []const u8,
    signature: []const u8,
    signing_input: []const u8,
) !bool {
    if (x_bytes.len > 66 or y_bytes.len > 66 or signature.len != 132) return false;
    var curve = try P521.init(allocator);
    defer curve.deinit();

    var qx = try intFromBytesBE(allocator, x_bytes);
    defer qx.deinit();
    var qy = try intFromBytesBE(allocator, y_bytes);
    defer qy.deinit();
    var r = try intFromBytesBE(allocator, signature[0..66]);
    defer r.deinit();
    var s = try intFromBytesBE(allocator, signature[66..132]);
    defer s.deinit();
    if (qx.order(curve.p) != .lt or qy.order(curve.p) != .lt) return false;
    if (r.eqlZero() or r.order(curve.n) != .lt) return false;
    if (s.eqlZero() or s.order(curve.n) != .lt) return false;

    const q: P521.Point = .{ .x = try cloneBig(allocator, &qx), .y = try cloneBig(allocator, &qy), .inf = false };
    var qq = q;
    defer curve.freePoint(&qq);
    if (!(try curve.onCurve(&qq))) return false;

    var digest: [64]u8 = undefined;
    hash(.sha512, signing_input, &digest);
    var z = try intFromBytesBE(allocator, &digest);
    defer z.deinit();
    const zred = try bigRem(allocator, &z, &curve.n);
    z.deinit();
    z = zred;

    var p_minus_2 = try Big.init(allocator);
    defer p_minus_2.deinit();
    const two = try intFromHex(allocator, "2");
    defer two.deinit();
    try p_minus_2.sub(&p_minus_2, &curve.n, &two);
    var w = try modexp(allocator, &s, &p_minus_2, &curve.n);
    defer w.deinit();

    const uu1 = try mulMod(allocator, &z, &w, &curve.n);
    defer uu1.deinit();
    const uu2 = try mulMod(allocator, &r, &w, &curve.n);
    defer uu2.deinit();

    const g: P521.Point = .{ .x = try cloneBig(allocator, &curve.gx), .y = try cloneBig(allocator, &curve.gy), .inf = false };
    var gg = g;
    defer curve.freePoint(&gg);
    var p1 = try curve.scalarMul(&uu1, &gg);
    defer curve.freePoint(&p1);
    var p2 = try curve.scalarMul(&uu2, &qq);
    defer curve.freePoint(&p2);
    var sum = try curve.pointAdd(&p1, &p2);
    defer curve.freePoint(&sum);
    if (sum.inf) return false;
    const v = try bigRem(allocator, &sum.x, &curve.n);
    defer v.deinit();
    return v.eql(r);
}

fn cloneBig(allocator: std.mem.Allocator, x: *const Big) !Big {
    var out = try Big.init(allocator);
    errdefer out.deinit();
    try out.copy(x.toConst());
    return out;
}

/// ECDSA verification dispatch for ES256/ES384 (std) and ES512 (custom).
pub fn ecdsaVerify(
    allocator: std.mem.Allocator,
    alg: []const u8,
    x_bytes: []const u8,
    y_bytes: []const u8,
    signature: []const u8,
    signing_input: []const u8,
) !bool {
    if (std.mem.eql(u8, alg, "ES256")) return ecdsaVerifyStdP256(x_bytes, y_bytes, signature, signing_input);
    if (std.mem.eql(u8, alg, "ES384")) return ecdsaVerifyStdP384(x_bytes, y_bytes, signature, signing_input);
    if (std.mem.eql(u8, alg, "ES512")) return ecdsaVerifyP521(allocator, x_bytes, y_bytes, signature, signing_input);
    return false;
}

test "hash functions" {
    var out256: [32]u8 = undefined;
    hash(.sha256, "abc", &out256);
    try std.testing.expectEqualSlices(u8, "\xba\x78\x16\xbf\x8f\x01\xcf\xea\x41\x41\x40\xde\x5d\xae\x22\x23\xb0\x03\x61\xa3\x96\x17\x7a\x9c\xb4\x10\xff\x61\xf2\x00\x15\xad", &out256);
    var out512: [64]u8 = undefined;
    hash(.sha512, "abc", &out512);
    const hex512 = try util.hexEncode(std.testing.allocator, &out512);
    defer std.testing.allocator.free(hex512);
    try std.testing.expectEqualStrings("ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f", hex512);
}

test "mgf1 and modexp sanity" {
    const a = std.testing.allocator;
    const mask = try mgf1(a, "seed", 64, .sha256);
    defer a.free(mask);
    try std.testing.expectEqual(@as(usize, 64), mask.len);
}
