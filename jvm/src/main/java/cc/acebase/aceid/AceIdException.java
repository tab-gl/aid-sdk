package cc.acebase.aceid;

/** Canonical SDK exception with a stable machine-readable code. */
public class AceIdException extends RuntimeException {
  private static final long serialVersionUID = 1L;
  private final String code;
  private final String oauthError;
  public AceIdException(String code, String message) { this(code, message, null, null); }
  public AceIdException(String code, String message, Throwable cause) { this(code, message, cause, null); }
  public AceIdException(String code, String message, Throwable cause, String oauthError) { super(message, cause); this.code = code; this.oauthError = oauthError; }
  public String code() { return code; }
  public String oauthError() { return oauthError; }
  public static AceIdException configuration(String message) { return new AceIdException("CONFIGURATION_ERROR", message); }
  public static AceIdException configuration(String message, Throwable cause) { return new AceIdException("CONFIGURATION_ERROR", message, cause); }
  public static AceIdException token(String message) { return new AceIdException("TOKEN_ERROR", message); }
  public static AceIdException token(String message, Throwable cause) { return new AceIdException("TOKEN_ERROR", message, cause); }
  public static AceIdException token(String message, String oauthError) { return new AceIdException("TOKEN_ERROR", message, null, oauthError); }
  public static AceIdException callback(String message) { return new AceIdException("CALLBACK_ERROR", message); }
  public static AceIdException callback(String message, Throwable cause) { return new AceIdException("CALLBACK_ERROR", message, cause); }
  public static AceIdException storage(String message, Throwable cause) { return new AceIdException("STORAGE_ERROR", message, cause); }
  public static AceIdException network(String message, Throwable cause) { return new AceIdException("NETWORK_ERROR", message, cause); }
}
