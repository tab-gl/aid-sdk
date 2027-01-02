package cc.acebase.aceid;

/** Authorization URL and the transaction material needed by the callback. */
public record AceIdAuthorizationRequest(String authorizationUrl, String state, String nonce, String codeVerifier, String codeChallenge) {}
