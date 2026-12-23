# The SDK uses no reflection, so R8 needs no rules to keep it working. These keep
# the types that applications implement or name from Java stable under
# obfuscation, so stack traces and serialized class names stay readable.
-keep public interface tab.aid.sdk.AidResultCallback { *; }
-keep public interface tab.aid.sdk.AidSessionCallback { *; }
-keep public interface tab.aid.sdk.AidSessionObserver { *; }
-keep public interface tab.aid.sdk.AidAccountObserver { *; }
-keep public interface tab.aid.sdk.AidTokenFunction { *; }
-keep public interface tab.aid.sdk.AidEventLogger { *; }
-keep public enum tab.aid.sdk.AidSessionStatus { *; }
-keepnames class tab.aid.sdk.AidException
-keepnames class * extends tab.aid.sdk.AidException
