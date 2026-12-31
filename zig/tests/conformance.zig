//! Shared conformance runner: executes `conformance/oidc-vectors.json`
//! against the Zig SDK. Exits non-zero when any vector fails.

const std = @import("std");
const ace = @import("ace_id");

const jsonx = ace.jsonx;
const errors = ace.errors;
const oidc = ace.oidc;
const urlm = ace.url;
const http = ace.http;
const types = ace.types;
const device = ace.device;
const util = ace.util;

var passed: usize = 0;
var failed: usize = 0;

fn check(ok: bool, suite: []const u8, id: []const u8) void {
    if (ok) {
        passed += 1;
    } else {
        failed += 1;
        std.debug.print("FAIL {s}/{s}\n", .{ suite, id });
    }
}

fn getArr(v: jsonx.Value, key: []const u8) []jsonx.Value {
    return jsonx.getArray(v, key) orelse &.{};
}

fn getStr(v: jsonx.Value, key: []const u8) []const u8 {
    return jsonx.getString(v, key) orelse "";
}

fn referenceNowS() i64 {
    return 1_700_000_000;
}

pub fn main() !void {
    const allocator = std.heap.page_allocator;
    const args = try std.process.argsAlloc(allocator);
    defer std.process.argsFree(allocator, args);
    const path: []const u8 = if (args.len > 1) args[1] else "conformance/oidc-vectors.json";
    const text = readFile(allocator, path) catch |e| {
        std.debug.print("cannot read vectors at {s}: {s}\n", .{ path, @errorName(e) });
        return error.ReadFailed;
    };
    defer allocator.free(text);
    const root = try jsonx.parse(allocator, text);
    defer jsonx.freeValue(allocator, root);

    runPkce(allocator, root);
    runIssuer(allocator, root);
    runSigningAlgorithms(allocator, root);
    runReturnTo(allocator, root);
    runCallback(allocator, root);
    runIdTokenClaims(allocator, root);
    runRetryable(root);
    runErrorCategories(root);
    runRedaction(allocator, root);
    runRefreshPolicy(root);
    runRetryAfter(root);
    runDnsRebinding(allocator, root);
    runDeviceFlow(allocator, root);

    std.debug.print("conformance: {d} passed, {d} failed\n", .{ passed, failed });
    if (failed > 0) return error.ConformanceFailed;
}

fn readFile(allocator: std.mem.Allocator, path: []const u8) ![]const u8 {
    if (std.fs.path.isAbsolute(path)) {
        var file = try std.fs.openFileAbsolute(path, .{});
        defer file.close();
        return file.readToEndAlloc(allocator, 16 * 1024 * 1024);
    }
    if (std.fs.cwd().readFileAlloc(allocator, path, 16 * 1024 * 1024)) |text| {
        return text;
    } else |_| {}
    const prefixed = try std.fmt.allocPrint(allocator, "../{s}", .{path});
    defer allocator.free(prefixed);
    return std.fs.cwd().readFileAlloc(allocator, prefixed, 16 * 1024 * 1024);
}

fn runPkce(allocator: std.mem.Allocator, root: jsonx.Value) void {
    for (getArr(root, "pkce_s256")) |case| {
        const challenge = oidc.pkceChallenge(allocator, getStr(case, "verifier")) catch {
            check(false, "pkce_s256", getStr(case, "id"));
            continue;
        };
        defer allocator.free(challenge);
        check(std.mem.eql(u8, challenge, getStr(case, "expectedChallenge")), "pkce_s256", getStr(case, "id"));
    }
}

fn runIssuer(allocator: std.mem.Allocator, root: jsonx.Value) void {
    var detail = errors.AidError.init(allocator);
    defer detail.deinit();
    for (getArr(root, "issuer_normalization")) |case| {
        const id = getStr(case, "id");
        const valid = jsonx.getBool(case, "valid") orelse false;
        const result = urlm.normalizeIssuer(allocator, getStr(case, "input"), &detail);
        if (valid) {
            if (result) |normalized| {
                defer allocator.free(normalized);
                check(std.mem.eql(u8, normalized, getStr(case, "expected")), "issuer_normalization", id);
            } else |_| {
                check(false, "issuer_normalization", id);
            }
        } else {
            check(result == error.DiscoveryError, "issuer_normalization", id);
            if (result) |normalized| {
                allocator.free(normalized);
            } else |_| {}
        }
        detail.reset();
    }
}

fn runSigningAlgorithms(allocator: std.mem.Allocator, root: jsonx.Value) void {
    var detail = errors.AidError.init(allocator);
    defer detail.deinit();
    for (getArr(root, "signing_algorithms")) |case| {
        const id = getStr(case, "id");
        const advertised = jsonx.stringArray(allocator, case, "advertised") orelse &.{};
        defer if (advertised.len > 0) allocator.free(advertised);
        const allowed_owned = jsonx.objectGet(case, "allowed");
        const allowed: []const []const u8 = if (allowed_owned != null)
            (jsonx.stringArray(allocator, case, "allowed") orelse &.{})
        else
            &.{};
        defer if (allowed.len > 0) allocator.free(allowed);
        const valid = jsonx.getBool(case, "valid") orelse false;
        const result = oidc.resolveSigningAlgorithms(allocator, &detail, advertised, allowed);
        if (valid) {
            if (result) |resolved| {
                defer oidc.freeStringList(allocator, resolved);
                const expected = jsonx.stringArray(allocator, case, "expected") orelse &.{};
                defer if (expected.len > 0) allocator.free(expected);
                var ok = resolved.len == expected.len;
                if (ok) {
                    for (resolved, expected) |r, e| {
                        if (!std.mem.eql(u8, r, e)) ok = false;
                    }
                }
                check(ok, "signing_algorithms", id);
            } else |_| {
                check(false, "signing_algorithms", id);
            }
        } else {
            var failed_as_expected = result == error.TokenError or result == error.ConfigurationError;
            if (result) |resolved| {
                oidc.freeStringList(allocator, resolved);
                failed_as_expected = false;
            } else |_| {}
            check(failed_as_expected, "signing_algorithms", id);
        }
        detail.reset();
    }
}

fn runReturnTo(allocator: std.mem.Allocator, root: jsonx.Value) void {
    var detail = errors.AidError.init(allocator);
    defer detail.deinit();
    for (getArr(root, "return_to_validation")) |case| {
        const id = getStr(case, "id");
        const additional = jsonx.stringArray(allocator, case, "additionalOrigins") orelse &.{};
        defer if (additional.len > 0) allocator.free(additional);
        const valid = jsonx.getBool(case, "valid") orelse false;
        const result = urlm.normalizeReturnTo(allocator, getStr(case, "returnTo"), getStr(case, "redirectUri"), additional, &detail);
        if (valid) {
            if (result) |normalized| {
                defer allocator.free(normalized);
                check(std.mem.eql(u8, normalized, getStr(case, "expected")), "return_to_validation", id);
            } else |_| {
                check(false, "return_to_validation", id);
            }
        } else {
            var rejected = result == error.ConfigurationError;
            if (result) |normalized| {
                allocator.free(normalized);
                rejected = false;
            } else |_| {}
            check(rejected, "return_to_validation", id);
        }
        detail.reset();
    }
}

fn runCallback(allocator: std.mem.Allocator, root: jsonx.Value) void {
    var detail = errors.AidError.init(allocator);
    defer detail.deinit();
    for (getArr(root, "callback_url_validation")) |case| {
        const id = getStr(case, "id");
        const additional = jsonx.stringArray(allocator, case, "additionalOrigins") orelse &.{};
        defer if (additional.len > 0) allocator.free(additional);
        const valid = jsonx.getBool(case, "valid") orelse false;
        const result = urlm.assertCallbackUrl(allocator, getStr(case, "callbackUrl"), getStr(case, "redirectUri"), additional, &detail);
        const rejected = result == error.CallbackError or result == error.ConfigurationError;
        const succeeded = blk: {
            if (result) {
                break :blk true;
            } else |_| {
                break :blk false;
            }
        };
        check(if (valid) succeeded else rejected, "callback_url_validation", id);
        detail.reset();
    }
}

fn buildClaimsJson(allocator: std.mem.Allocator, claims_in: jsonx.Value, now_s: i64) ![]const u8 {
    var map = jsonx.ObjectMap.init(allocator);
    errdefer map.deinit();
    var it = claims_in.object.iterator();
    while (it.next()) |entry| {
        const key = entry.key_ptr.*;
        const value = entry.value_ptr.*;
        const offset_keys = [_][]const u8{ "expOffset", "iatOffset", "nbfOffset", "authTimeOffset" };
        const plain_keys = [_][]const u8{ "exp", "iat", "nbf", "auth_time" };
        var handled = false;
        for (offset_keys, plain_keys) |off_key, plain_key| {
            if (std.mem.eql(u8, key, off_key)) {
                const off = jsonx.asNumber(value) orelse 0;
                try map.put(plain_key, .{ .integer = now_s + @as(i64, @intFromFloat(off)) });
                handled = true;
            }
        }
        if (!handled) try map.put(key, value);
    }
    const text = try jsonx.stringify(allocator, .{ .object = map });
    map.deinit();
    return text;
}

fn runIdTokenClaims(allocator: std.mem.Allocator, root: jsonx.Value) void {
    var detail = errors.AidError.init(allocator);
    defer detail.deinit();
    const suite = jsonx.objectGet(root, "id_token_claims").?;
    const now_s = referenceNowS();
    const now_ms = now_s * 1000;
    for (getArr(suite, "cases")) |case| {
        const id = getStr(case, "id");
        const claims_in = jsonx.objectGet(case, "claims").?;
        const claims_text = buildClaimsJson(allocator, claims_in, now_s) catch {
            check(false, "id_token_claims", id);
            continue;
        };
        defer allocator.free(claims_text);
        const claims = jsonx.parse(allocator, claims_text) catch {
            check(false, "id_token_claims", id);
            continue;
        };
        defer jsonx.freeValue(allocator, claims);
        const opts = oidc.ClaimsOptions{
            .issuer = getStr(suite, "issuer"),
            .audience = getStr(suite, "audience"),
            .nonce = getStr(case, "nonce"),
            .nonce_required = jsonx.getBool(case, "nonceRequired") orelse false,
            .max_age_seconds = jsonx.getInt(case, "maxAgeSeconds") orelse -1,
            .clock_skew_seconds = jsonx.getInt(suite, "clockToleranceSeconds") orelse 60,
        };
        const result = oidc.validateIdTokenClaims(allocator, &detail, claims, opts, now_ms);
        const valid_expected = jsonx.getBool(case, "valid") orelse false;
        const succeeded = blk: {
            if (result) {
                break :blk true;
            } else |_| {
                break :blk false;
            }
        };
        check(succeeded == valid_expected, "id_token_claims", id);
        detail.reset();
    }
}

fn runRetryable(root: jsonx.Value) void {
    for (getArr(root, "retryable_http_status")) |case| {
        const status = jsonx.getInt(case, "status") orelse 0;
        const expected = jsonx.getBool(case, "retryable") orelse false;
        var id_buf: [32]u8 = undefined;
        const id = std.fmt.bufPrint(&id_buf, "{d}", .{status}) catch "status";
        check(http.isRetryableStatus(@intCast(status)) == expected, "retryable_http_status", id);
    }
}

fn runErrorCategories(root: jsonx.Value) void {
    for (getArr(root, "error_categories")) |case| {
        const code_name = getStr(case, "code");
        const category = getStr(case, "category");
        var found = false;
        inline for (std.meta.fields(errors.Code)) |field| {
            const code: errors.Code = @enumFromInt(field.value);
            if (std.mem.eql(u8, code.name(), code_name) and std.mem.eql(u8, code.category(), category)) {
                found = true;
            }
        }
        check(found, "error_categories", code_name);
    }
}

fn runRedaction(allocator: std.mem.Allocator, root: jsonx.Value) void {
    const suite = jsonx.objectGet(root, "redaction").?;
    const forbidden = getArr(suite, "forbiddenSubstrings");
    const sample_jwt = getStr(suite, "sampleJwt");

    const bearer_msg = std.fmt.allocPrint(allocator, "Authorization: Bearer {s}", .{sample_jwt}) catch {
        check(false, "redaction", "sanitize");
        return;
    };
    defer allocator.free(bearer_msg);
    const sanitized = errors.sanitizeMessage(allocator, bearer_msg) catch {
        check(false, "redaction", "sanitize");
        return;
    };
    defer allocator.free(sanitized);
    const sig_segment = sample_jwt[std.mem.lastIndexOfScalar(u8, sample_jwt, '.').? + 1 ..];
    check(std.mem.indexOf(u8, sanitized, sig_segment) == null, "redaction", "sanitize-jwt");

    const redacted_url = errors.redactUrl(allocator, getStr(suite, "sensitiveUrl")) catch {
        check(false, "redaction", "url");
        return;
    };
    defer allocator.free(redacted_url);
    for (forbidden) |f| {
        const needle = jsonx.asString(f) orelse continue;
        check(std.mem.indexOf(u8, redacted_url, needle) == null, "redaction", needle);
    }

    var json_map = jsonx.ObjectMap.init(allocator);
    defer json_map.deinit();
    for (getArr(suite, "sensitiveKeys")) |k| {
        const key = jsonx.asString(k) orelse continue;
        json_map.put(key, .{ .string = "secret-code-99" }) catch continue;
    }
    const json_text = jsonx.stringify(allocator, .{ .object = json_map }) catch {
        check(false, "redaction", "json-stringify");
        return;
    };
    defer allocator.free(json_text);
    const redacted_json = errors.redactJson(allocator, json_text) catch {
        check(false, "redaction", "json");
        return;
    };
    defer allocator.free(redacted_json);
    check(std.mem.indexOf(u8, redacted_json, "secret-code-99") == null, "redaction", "json-secrets");
}

fn runRefreshPolicy(root: jsonx.Value) void {
    const now_ms: i64 = 1_700_000_000_000;
    for (getArr(root, "session_refresh_policy")) |case| {
        const id = getStr(case, "id");
        var tokens: types.Tokens = .{};
        tokens.obtained_at = now_ms - (jsonx.getInt(case, "obtainedMsAgo") orelse 0);
        if (jsonx.getInt(case, "expiresInMsFromNow")) |exp_in| {
            tokens.has_expires_at = true;
            tokens.expires_at = now_ms + exp_in;
        }
        const interval_s = @divTrunc(jsonx.getInt(case, "unknownIntervalMs") orelse 300000, 1000);
        const policy = types.SessionRefreshPolicy{ .interval_seconds = interval_s };
        const expected = jsonx.getBool(case, "expectedShouldRefresh") orelse false;
        const got = policy.shouldRefresh(&tokens, jsonx.getInt(case, "leewaySeconds") orelse 60, now_ms);
        check(got == expected, "session_refresh_policy", id);
    }
}

fn runRetryAfter(root: jsonx.Value) void {
    const suite = jsonx.objectGet(root, "retry_after_parsing").?;
    const reference = jsonx.getInt(suite, "referenceNowMs") orelse 0;
    for (getArr(suite, "cases")) |case| {
        const id = getStr(case, "id");
        const got = http.parseRetryAfterMs(getStr(case, "header"), reference);
        const expected = jsonx.getInt(case, "expectedMs");
        const ok = if (expected) |e| got != null and got.? == e else got == null;
        check(ok, "retry_after_parsing", id);
    }
}

fn runDnsRebinding(allocator: std.mem.Allocator, root: jsonx.Value) void {
    for (getArr(root, "dns_rebinding_validation")) |case| {
        const id = getStr(case, "id");
        const addresses = jsonx.stringArray(allocator, case, "addresses") orelse &.{};
        defer if (addresses.len > 0) allocator.free(addresses);
        const expected = jsonx.getBool(case, "valid") orelse false;
        const got = urlm.validateResolvedIps(getStr(case, "hostname"), addresses);
        check(got == expected, "dns_rebinding_validation", id);
    }
}

fn runDeviceFlow(allocator: std.mem.Allocator, root: jsonx.Value) void {
    var detail = errors.AidError.init(allocator);
    defer detail.deinit();
    const suite = jsonx.objectGet(root, "device_flow").?;
    const now_ms: i64 = 1_700_000_000_000;

    // request_parse
    for (getArr(suite, "request_parse")) |case| {
        const id = getStr(case, "id");
        const payload = jsonx.objectGet(case, "payload").?;
        const result = device.parseAuthorization(allocator, payload, now_ms, &detail);
        const expected_valid = jsonx.getBool(case, "expectedValid") orelse true;
        if (expected_valid) {
            if (result) |auth| {
                var a = auth;
                defer a.deinit(allocator);
                var ok = true;
                if (jsonx.objectGet(case, "expected")) |exp| {
                    if (jsonx.getString(exp, "userCode")) |v| ok = ok and std.mem.eql(u8, a.user_code, v);
                    if (jsonx.getString(exp, "formattedUserCode")) |v| ok = ok and std.mem.eql(u8, a.formatted_user_code, v);
                    if (jsonx.getString(exp, "verificationUri")) |v| ok = ok and std.mem.eql(u8, a.verification_uri, v);
                    if (jsonx.getString(exp, "verificationUriComplete")) |v| ok = ok and std.mem.eql(u8, a.verification_uri_complete, v);
                    if (jsonx.getFloat(exp, "expiresIn")) |v| ok = ok and a.expires_in_seconds == v;
                    if (jsonx.getFloat(exp, "intervalSeconds")) |v| ok = ok and a.interval_seconds == v;
                }
                check(ok, "device_flow.request_parse", id);
            } else |_| {
                check(false, "device_flow.request_parse", id);
            }
        } else {
            var rejected = result == error.TokenError;
            if (result) |auth0| {
                var a = auth0;
                a.deinit(allocator);
                rejected = false;
            } else |_| {}
            check(rejected, "device_flow.request_parse", id);
        }
        detail.reset();
    }

    // user_code_formatting
    for (getArr(suite, "user_code_formatting")) |case| {
        const formatted = device.formatUserCode(allocator, getStr(case, "input")) catch {
            check(false, "device_flow.user_code_formatting", getStr(case, "id"));
            continue;
        };
        defer allocator.free(formatted);
        check(std.mem.eql(u8, formatted, getStr(case, "expected")), "device_flow.user_code_formatting", getStr(case, "id"));
    }

    // poll_sequence
    for (getArr(suite, "poll_sequence")) |case| {
        var interval: f64 = 5;
        for (getArr(case, "steps")) |step| {
            const body_text = jsonx.stringify(allocator, jsonx.objectGet(step, "body").?) catch {
                check(false, "device_flow.poll_sequence", getStr(case, "id"));
                continue;
            };
            defer allocator.free(body_text);
            const status: u16 = @intCast(jsonx.getInt(step, "httpStatus") orelse 0);
            const result = device.classifyPollResponse(allocator, &detail, status, body_text, interval, now_ms);
            if (result) |step_result| {
                var r = step_result;
                check(std.mem.eql(u8, r.status.name(), getStr(step, "expectedState")), "device_flow.poll_sequence", getStr(case, "id"));
                if (jsonx.getFloat(step, "delaySeconds")) |d| {
                    check(r.delay_seconds == d, "device_flow.poll_sequence", getStr(step, "expectedState"));
                }
                interval = r.delay_seconds;
                if (r.tokens) |t| {
                    var tokens = t;
                    tokens.deinit(allocator);
                }
            } else |_| {
                check(false, "device_flow.poll_sequence", getStr(case, "id"));
            }
            detail.reset();
        }
    }

    // terminal_errors
    for (getArr(suite, "terminal_errors")) |case| {
        const code = getStr(case, "error");
        const body_text = std.fmt.allocPrint(allocator, "{{\"error\":\"{s}\"}}", .{code}) catch continue;
        defer allocator.free(body_text);
        const status: u16 = @intCast(jsonx.getInt(case, "httpStatus") orelse 400);
        const result = device.classifyPollResponse(allocator, &detail, status, body_text, 5, now_ms);
        const expected_retryable = jsonx.getBool(case, "retryable") orelse false;
        const failed_call = blk: {
            if (result) |_| {
                break :blk false;
            } else |_| {
                break :blk true;
            }
        };
        check(failed_call and std.mem.eql(u8, detail.oauth_error, code) and detail.retryable == expected_retryable, "device_flow.terminal_errors", code);
        detail.reset();
    }

    // id_token_audience
    const id_suite = jsonx.objectGet(root, "id_token_claims").?;
    for (getArr(suite, "id_token_audience")) |case| {
        const id = getStr(case, "id");
        const claims_text = std.fmt.allocPrint(
            allocator,
            "{{\"iss\":\"{s}\",\"sub\":\"user-1\",\"aud\":\"{s}\",\"exp\":{d},\"iat\":{d}}}",
            .{ getStr(id_suite, "issuer"), getStr(case, "aud"), referenceNowS() + 600, referenceNowS() - 10 },
        ) catch continue;
        defer allocator.free(claims_text);
        const claims = jsonx.parse(allocator, claims_text) catch continue;
        defer jsonx.freeValue(allocator, claims);
        const result = oidc.validateIdTokenClaims(allocator, &detail, claims, .{
            .issuer = getStr(id_suite, "issuer"),
            .audience = getStr(case, "clientId"),
            .nonce_required = false,
            .clock_skew_seconds = 60,
        }, now_ms);
        const expected_valid = jsonx.getBool(case, "expectedValid") orelse false;
        const succeeded = blk: {
            if (result) {
                break :blk true;
            } else |_| {
                break :blk false;
            }
        };
        check(succeeded == expected_valid, "device_flow.id_token_audience", id);
        detail.reset();
    }

    // dpop_proof_shape
    runDpopShape(allocator, suite);
}

fn runDpopShape(allocator: std.mem.Allocator, suite: jsonx.Value) void {
    const shape = jsonx.objectGet(suite, "dpop_proof_shape") orelse return;
    var detail = errors.AidError.init(allocator);
    defer detail.deinit();
    const env = util.Env{};
    const kp = ace.dpop.KeyPair.generate();
    const proof = kp.createProof(allocator, &env, "POST", getStr(shape, "htu"), "", 1_700_000_000_000, &detail) catch {
        check(false, "device_flow.dpop_proof_shape", "mint");
        return;
    };
    defer allocator.free(proof);
    var parts = std.mem.splitScalar(u8, proof, '.');
    const header_b64 = parts.next() orelse return;
    const payload_b64 = parts.next() orelse return;
    const header_json_text = util.b64urlDecode(allocator, header_b64) orelse {
        check(false, "device_flow.dpop_proof_shape", "header-b64");
        return;
    };
    defer allocator.free(header_json_text);
    const payload_json_text = util.b64urlDecode(allocator, payload_b64) orelse {
        check(false, "device_flow.dpop_proof_shape", "payload-b64");
        return;
    };
    defer allocator.free(payload_json_text);
    const header = jsonx.parse(allocator, header_json_text) catch return;
    defer jsonx.freeValue(allocator, header);
    const payload = jsonx.parse(allocator, payload_json_text) catch return;
    defer jsonx.freeValue(allocator, payload);

    check(std.mem.eql(u8, jsonx.getString(header, "typ") orelse "", getStr(shape, "typ")), "device_flow.dpop_proof_shape", "typ");
    check(std.mem.eql(u8, jsonx.getString(header, "alg") orelse "", getStr(shape, "alg")), "device_flow.dpop_proof_shape", "alg");
    check(std.mem.eql(u8, jsonx.getString(payload, "htm") orelse "", getStr(shape, "htm")), "device_flow.dpop_proof_shape", "htm");
    check(std.mem.eql(u8, jsonx.getString(payload, "htu") orelse "", getStr(shape, "htu")), "device_flow.dpop_proof_shape", "htu");

    // Header field set must equal headerFields exactly.
    const expected_header_fields = getArr(shape, "headerFields");
    var header_count: usize = 0;
    var hit = header.object.iterator();
    while (hit.next()) |entry| {
        header_count += 1;
        var present = false;
        for (expected_header_fields) |f| {
            if (std.mem.eql(u8, jsonx.asString(f) orelse "", entry.key_ptr.*)) present = true;
        }
        check(present, "device_flow.dpop_proof_shape", entry.key_ptr.*);
    }
    check(header_count == expected_header_fields.len, "device_flow.dpop_proof_shape", "header-field-count");
    for (getArr(shape, "forbiddenHeaderFields")) |f| {
        check(jsonx.objectGet(header, jsonx.asString(f) orelse "") == null, "device_flow.dpop_proof_shape", "forbidden");
    }

    const jwk = jsonx.objectGet(header, "jwk") orelse {
        check(false, "device_flow.dpop_proof_shape", "jwk");
        return;
    };
    const expected_jwk_fields = getArr(shape, "jwkFields");
    var jwk_count: usize = 0;
    var jit = jwk.object.iterator();
    while (jit.next()) |entry| {
        jwk_count += 1;
        var present = false;
        for (expected_jwk_fields) |f| {
            if (std.mem.eql(u8, jsonx.asString(f) orelse "", entry.key_ptr.*)) present = true;
        }
        check(present, "device_flow.dpop_proof_shape", entry.key_ptr.*);
    }
    check(jwk_count == expected_jwk_fields.len, "device_flow.dpop_proof_shape", "jwk-field-count");
    check(std.mem.eql(u8, jsonx.getString(jwk, "crv") orelse "", getStr(shape, "jwkCrv")), "device_flow.dpop_proof_shape", "jwk-crv");

    for (getArr(shape, "payloadFields")) |f| {
        check(jsonx.objectGet(payload, jsonx.asString(f) orelse "") != null, "device_flow.dpop_proof_shape", "payload-field");
    }
}
