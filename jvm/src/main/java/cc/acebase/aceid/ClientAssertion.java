package cc.acebase.aceid;

import java.security.PrivateKey;

/** RFC 7523 private_key_jwt credentials. */
public record ClientAssertion(PrivateKey privateKey, String algorithm, String keyId, int lifetimeSeconds) {
  public ClientAssertion(PrivateKey privateKey, String algorithm) { this(privateKey, algorithm, null, 300); }
  public ClientAssertion {
    if (privateKey == null || algorithm == null) throw AceIdException.configuration("privateKey and algorithm are required");
    if (lifetimeSeconds < 1 || lifetimeSeconds > 600) throw AceIdException.configuration("client assertion lifetime must be 1..600 seconds");
  }
}
