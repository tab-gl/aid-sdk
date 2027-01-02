package cc.acebase.aceid;

import java.util.List;

/** Immutable client configuration with a fluent Java builder. */
public final class AceIdConfig {
  public final String issuer, clientId, redirectUri, scope, clientSecret, storageKeyPrefix;
  public final Storage storage;
  public final HttpTransport httpTransport;
  public final EventBus eventBus;
  public final boolean dpop, persistDpopKey, pinDns, autoRefresh, usePar;
  public final Dpop.DpopKeyPersistence dpopKeyPersistence;
  public final ClientAssertion clientAssertion;
  public final int requestTimeoutMs, maxRetries, clockSkewSeconds, refreshAheadSeconds;
  public final long transactionTtlMs, discoveryCacheTtlMs;
  public final List<String> allowedSigningAlgorithms, additionalRedirectOrigins;

  private AceIdConfig(Builder b) {
    issuer = Redirect.normalizeIssuer(b.issuer); clientId = b.clientId; redirectUri = b.redirectUri;
    scope = b.scope == null ? "openid profile email" : b.scope; clientSecret = b.clientSecret;
    storage = b.storage == null ? new Storage.MemoryStorage() : b.storage;
    httpTransport = b.httpTransport == null ? new JavaHttpTransport(b.maxResponseBytes) : b.httpTransport;
    eventBus = b.eventBus == null ? new EventBus() : b.eventBus;
    dpop = b.dpop; persistDpopKey = b.persistDpopKey; pinDns = b.pinDns; autoRefresh = b.autoRefresh; usePar = b.usePar;
    dpopKeyPersistence = b.dpopKeyPersistence; clientAssertion = b.clientAssertion;
    requestTimeoutMs = b.requestTimeoutMs; maxRetries = b.maxRetries; clockSkewSeconds = b.clockSkewSeconds;
    refreshAheadSeconds = b.refreshAheadSeconds; storageKeyPrefix = b.storageKeyPrefix == null ? "aid" : b.storageKeyPrefix;
    allowedSigningAlgorithms = List.copyOf(b.allowedSigningAlgorithms); additionalRedirectOrigins = List.copyOf(b.additionalRedirectOrigins);
    transactionTtlMs = b.transactionTtlMs; discoveryCacheTtlMs = b.discoveryCacheTtlMs;
  }
  public static Builder builder() { return new Builder(); }
  public static Builder newBuilder() { return builder(); }

  public static final class Builder {
    private String issuer, clientId, redirectUri, scope, clientSecret, storageKeyPrefix;
    private Storage storage; private HttpTransport httpTransport; private EventBus eventBus;
    private boolean dpop, persistDpopKey, pinDns, autoRefresh, usePar = true;
    private Dpop.DpopKeyPersistence dpopKeyPersistence; private ClientAssertion clientAssertion;
    private int requestTimeoutMs = 10_000, maxRetries = 2, clockSkewSeconds = 60, refreshAheadSeconds = 120, maxResponseBytes = 1024 * 1024;
    private long transactionTtlMs = 600_000, discoveryCacheTtlMs = 300_000;
    private List<String> allowedSigningAlgorithms = List.of("RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA");
    private List<String> additionalRedirectOrigins = List.of();
    public Builder issuer(String value) { issuer = value; return this; }
    public Builder clientId(String value) { clientId = value; return this; }
    public Builder redirectUri(String value) { redirectUri = value; return this; }
    public Builder scope(String value) { scope = value; return this; }
    public Builder clientSecret(String value) { clientSecret = value; return this; }
    public Builder clientAssertion(ClientAssertion value) { clientAssertion = value; return this; }
    public Builder storage(Storage value) { storage = value; return this; }
    public Builder httpTransport(HttpTransport value) { httpTransport = value; return this; }
    public Builder eventBus(EventBus value) { eventBus = value; return this; }
    public Builder dpop(boolean value) { dpop = value; return this; }
    public Builder persistDpopKey(boolean value) { persistDpopKey = value; return this; }
    public Builder dpopKeyPersistence(Dpop.DpopKeyPersistence value) { dpopKeyPersistence = value; persistDpopKey = value != null; return this; }
    public Builder pinDns(boolean value) { pinDns = value; return this; }
    public Builder autoRefresh(boolean value) { autoRefresh = value; return this; }
    public Builder usePar(boolean value) { usePar = value; return this; }
    public Builder requestTimeoutMs(int value) { requestTimeoutMs = value; return this; }
    public Builder maxRetries(int value) { maxRetries = value; return this; }
    public Builder clockSkewSeconds(int value) { clockSkewSeconds = value; return this; }
    public Builder refreshAheadSeconds(int value) { refreshAheadSeconds = value; return this; }
    public Builder maxResponseBytes(int value) { maxResponseBytes = value; return this; }
    public Builder transactionTtlMs(long value) { transactionTtlMs = value; return this; }
    public Builder discoveryCacheTtlMs(long value) { discoveryCacheTtlMs = value; return this; }
    public Builder storageKeyPrefix(String value) { storageKeyPrefix = value; return this; }
    public Builder allowedSigningAlgorithms(List<String> value) { allowedSigningAlgorithms = value; return this; }
    public Builder additionalRedirectOrigins(List<String> value) { additionalRedirectOrigins = value; return this; }
    public AceIdConfig build() {
      if (issuer == null || issuer.isBlank() || clientId == null || clientId.isBlank()) throw AceIdException.configuration("issuer and clientId are required");
      if (redirectUri != null) validateRedirect(redirectUri);
      if (requestTimeoutMs <= 0 || maxRetries < 0 || maxRetries > 5 || maxResponseBytes < 1024) throw AceIdException.configuration("invalid timeout, retry or response-size policy");
      if (transactionTtlMs < 1000 || discoveryCacheTtlMs < 0 || clockSkewSeconds < 0 || refreshAheadSeconds < 0) throw AceIdException.configuration("invalid TTL or clock settings");
      if (persistDpopKey && dpopKeyPersistence == null) throw AceIdException.configuration("persistDpopKey requires dpopKeyPersistence");
      if (pinDns && httpTransport != null && !(httpTransport instanceof PinnedHttpTransport)) throw AceIdException.configuration("pinDns requires a PinnedHttpTransport");
      if (storageKeyPrefix != null && !storageKeyPrefix.matches("[A-Za-z0-9._:-]{1,32}")) throw AceIdException.configuration("invalid storageKeyPrefix");
      return new AceIdConfig(this);
    }
    private static void validateRedirect(String value) {
      try {
        java.net.URI uri = java.net.URI.create(value);
        if (uri.getHost() == null || uri.getUserInfo() != null || uri.getFragment() != null || !uri.isAbsolute() || !uri.getScheme().equalsIgnoreCase("https") && !(uri.getScheme().equalsIgnoreCase("http") && Redirect.isLoopbackHost(uri.getHost()))) throw AceIdException.configuration("redirectUri must be an absolute HTTPS URL (or HTTP loopback) without credentials");
      } catch (IllegalArgumentException e) { throw AceIdException.configuration("redirectUri is invalid", e); }
    }
  }
}
