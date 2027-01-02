package cc.acebase.aceid;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/** Storage boundary plus memory, owner-only file, encrypted-file and keychain adapters. */
public interface Storage {
  String get(String key);
  void set(String key, String value);
  void remove(String key);

  final class MemoryStorage implements Storage {
    private final Map<String, String> values = new java.util.concurrent.ConcurrentHashMap<>();
    public String get(String key) { return values.get(key); }
    public void set(String key, String value) { values.put(key, value); }
    public void remove(String key) { values.remove(key); }
  }

  final class FileStorage implements Storage {
    private final Path path;
    public FileStorage(Path path) { this.path = path; }
    public FileStorage(String path) { this(Path.of(path)); }
    @Override public synchronized String get(String key) { return read().get(key); }
    @Override public synchronized void set(String key, String value) { var all = read(); all.put(key, value); write(all); }
    @Override public synchronized void remove(String key) { var all = read(); if (all.remove(key) != null) write(all); }
    private Map<String, String> read() {
      try {
        if (!Files.exists(path)) return new LinkedHashMap<>();
        Map<String, Object> raw = Json.object(Files.readString(path, StandardCharsets.UTF_8));
        Map<String, String> result = new LinkedHashMap<>();
        raw.forEach((k, v) -> { if (v instanceof String s) result.put(k, s); });
        return result;
      } catch (Exception e) { throw AceIdException.storage("Failed to read storage file " + path, e); }
    }
    private void write(Map<String, String> values) {
      try {
        Files.createDirectories(path.toAbsolutePath().getParent());
        Path temporary = path.resolveSibling(path.getFileName() + ".tmp");
        Files.writeString(temporary, Json.stringify(values), StandardCharsets.UTF_8);
        try { Files.setPosixFilePermissions(temporary, java.nio.file.attribute.PosixFilePermissions.fromString("rw-------")); }
        catch (UnsupportedOperationException ignored) { temporary.toFile().setReadable(false, false); temporary.toFile().setWritable(false, false); temporary.toFile().setReadable(true, true); temporary.toFile().setWritable(true, true); }
        Files.move(temporary, path, StandardCopyOption.REPLACE_EXISTING);
      } catch (Exception e) { throw AceIdException.storage("Failed to write storage file " + path, e); }
    }
  }

  /** AES-256-GCM authenticated encryption with key-name associated data. */
  final class EncryptedFileStorage implements Storage {
    private static final SecureRandom RANDOM = new SecureRandom();
    private final Storage backing; private final byte[] key; private final String prefix;
    public EncryptedFileStorage(Storage backing, byte[] key) { this(backing, key, "encrypted"); }
    public EncryptedFileStorage(Storage backing, byte[] key, String prefix) {
      if (key == null || key.length != 32) throw AceIdException.configuration("Encrypted storage requires a 32-byte key");
      if (prefix == null || prefix.isBlank() || prefix.contains(":")) throw AceIdException.configuration("invalid encryption prefix");
      this.backing = backing; this.key = key.clone(); this.prefix = prefix;
    }
    public static byte[] generateKey() { byte[] value = new byte[32]; RANDOM.nextBytes(value); return value; }
    @Override public String get(String key) {
      String raw = backing.get(prefix + ":" + key); if (raw == null) return null;
      try {
        String[] parts = raw.split("\\.", -1); if (parts.length != 3 || !parts[0].equals("v1")) throw new Exception("unsupported value");
        byte[] nonce = decode(parts[1]); if (nonce.length != 12) throw new Exception("invalid nonce");
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(this.key, "AES"), new GCMParameterSpec(128, nonce));
        cipher.updateAAD(("ace-id-storage:v1:" + key).getBytes(StandardCharsets.UTF_8));
        return new String(cipher.doFinal(decode(parts[2])), StandardCharsets.UTF_8);
      } catch (Exception e) { throw AceIdException.storage("Encrypted storage value could not be authenticated", e); }
    }
    @Override public void set(String key, String value) {
      try {
        byte[] nonce = new byte[12]; RANDOM.nextBytes(nonce);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(this.key, "AES"), new GCMParameterSpec(128, nonce));
        cipher.updateAAD(("ace-id-storage:v1:" + key).getBytes(StandardCharsets.UTF_8));
        backing.set(prefix + ":" + key, "v1." + encode(nonce) + "." + encode(cipher.doFinal(value.getBytes(StandardCharsets.UTF_8))));
      } catch (Exception e) { throw AceIdException.storage("Could not encrypt storage value", e); }
    }
    @Override public void remove(String key) { backing.remove(prefix + ":" + key); }
    private static String encode(byte[] value) { return Base64.getUrlEncoder().withoutPadding().encodeToString(value); }
    private static byte[] decode(String value) { return Base64.getUrlDecoder().decode(value); }
  }

  interface KeychainAdapter {
    String get(String key);
    void set(String key, String value);
    void remove(String key);
  }
  final class KeychainStorage implements Storage {
    private final KeychainAdapter adapter;
    public KeychainStorage(KeychainAdapter adapter) { if (adapter == null) throw AceIdException.configuration("keychain adapter is required"); this.adapter = adapter; }
    public String get(String key) { return adapter.get(key); }
    public void set(String key, String value) { adapter.set(key, value); }
    public void remove(String key) { adapter.remove(key); }
  }
}
