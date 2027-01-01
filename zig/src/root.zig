//! Ace ID client SDK for Zig.
//!
//! Authorization Code flow with PKCE, PAR, optional DPoP (RFC 9449),
//! device authorization grant (RFC 8628), session persistence, proactive
//! refresh policy, sign-out revocation, and a confidential server client.
//! All SDKs in this repository share the same error taxonomy, validation
//! rules, and conformance vectors (`conformance/oidc-vectors.json`).

pub const client = @import("client.zig");
pub const crypto = @import("crypto.zig");
pub const device = @import("device.zig");
pub const dpop = @import("dpop.zig");
pub const errors = @import("errors.zig");
pub const http = @import("http.zig");
pub const jsonx = @import("jsonx.zig");
pub const oidc = @import("oidc.zig");
pub const storage = @import("storage.zig");
pub const testing = @import("testing.zig");
pub const types = @import("types.zig");
pub const url = @import("url.zig");
pub const util = @import("util.zig");

pub const VERSION = client.VERSION;

pub const AidError = errors.AidError;
pub const Code = errors.Code;
pub const Failure = errors.Failure;
pub const Client = client.Client;
pub const ServerClient = client.ServerClient;
pub const Config = client.Config;
pub const ServerConfig = client.ServerConfig;
pub const Session = types.Session;
pub const User = types.User;
pub const Tokens = types.Tokens;

test {
    _ = @import("client.zig");
    _ = @import("crypto.zig");
    _ = @import("device.zig");
    _ = @import("dpop.zig");
    _ = @import("errors.zig");
    _ = @import("http.zig");
    _ = @import("jsonx.zig");
    _ = @import("oidc.zig");
    _ = @import("storage.zig");
    _ = @import("testing.zig");
    _ = @import("types.zig");
    _ = @import("url.zig");
    _ = @import("util.zig");
}
