package cc.acebase.aceid;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Optional OIDC authorization parameters, including claims and form_post. */
public final class AceIdAuthorizationOptions {
  public final String prompt, loginHint, responseMode, returnTo;
  public final Long maxAge;
  public final List<String> acrValues, uiLocales;
  public final Map<String, Object> claims;
  public final Map<String, String> additionalParameters;
  private AceIdAuthorizationOptions(Builder b) {
    prompt = b.prompt; loginHint = b.loginHint; responseMode = b.responseMode; returnTo = b.returnTo;
    maxAge = b.maxAge; acrValues = b.acrValues == null ? null : List.copyOf(b.acrValues);
    uiLocales = b.uiLocales == null ? null : List.copyOf(b.uiLocales);
    claims = b.claims == null ? null : Map.copyOf(b.claims); additionalParameters = b.additionalParameters == null ? Map.of() : Map.copyOf(b.additionalParameters);
  }
  public static Builder builder() { return new Builder(); }
  public static final class Builder {
    private String prompt, loginHint, responseMode, returnTo; private Long maxAge;
    private List<String> acrValues, uiLocales; private Map<String, Object> claims; private Map<String, String> additionalParameters;
    public Builder prompt(String value) { prompt = value; return this; }
    public Builder loginHint(String value) { loginHint = value; return this; }
    public Builder maxAge(long value) { maxAge = value; return this; }
    public Builder acrValues(List<String> value) { acrValues = value; return this; }
    public Builder uiLocales(List<String> value) { uiLocales = value; return this; }
    public Builder claims(Map<String, Object> value) { claims = value; return this; }
    public Builder claimsJson(String value) { claims = ModelSupport.map(Json.parse(value)); return this; }
    public Builder responseMode(String value) { responseMode = value; return this; }
    public Builder returnTo(String value) { returnTo = value; return this; }
    public Builder additionalParameters(Map<String, String> value) { additionalParameters = value; return this; }
    public AceIdAuthorizationOptions build() {
      if (responseMode != null && !responseMode.equals("query") && !responseMode.equals("form_post")) throw AceIdException.configuration("responseMode must be query or form_post");
      if (maxAge != null && maxAge < 0) throw AceIdException.configuration("maxAge must be non-negative");
      return new AceIdAuthorizationOptions(this);
    }
  }
}
