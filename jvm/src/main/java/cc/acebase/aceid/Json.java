package cc.acebase.aceid;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Minimal dependency-free JSON codec used for OAuth/JWT and storage payloads. */
final class Json {
  private Json() {}

  static Object parse(String input) {
    if (input == null || input.length() > 4 * 1024 * 1024) throw AceIdException.token("JSON input is empty or too large");
    Parser parser = new Parser(input);
    Object value = parser.value(0);
    parser.space();
    if (!parser.end()) throw AceIdException.token("Invalid JSON trailing content");
    return value;
  }

  @SuppressWarnings("unchecked")
  static Map<String, Object> object(String input) {
    Object value = parse(input);
    if (!(value instanceof Map)) throw AceIdException.token("JSON value must be an object");
    return (Map<String, Object>) value;
  }

  static String stringify(Object value) {
    StringBuilder out = new StringBuilder();
    write(value, out, 0);
    return out.toString();
  }

  private static void write(Object value, StringBuilder out, int depth) {
    if (depth > 128) throw AceIdException.configuration("JSON nesting is too deep");
    if (value == null) { out.append("null"); return; }
    if (value instanceof String || value instanceof Character) { quote(value.toString(), out); return; }
    if (value instanceof Boolean) { out.append(value); return; }
    if (value instanceof Number number) {
      if (number instanceof Double d && !Double.isFinite(d) || number instanceof Float f && !Float.isFinite(f))
        throw AceIdException.configuration("JSON numbers must be finite");
      out.append(number.toString()); return;
    }
    if (value instanceof Map<?, ?> map) {
      out.append('{'); boolean first = true;
      for (var entry : map.entrySet()) {
        if (!(entry.getKey() instanceof String)) throw AceIdException.configuration("JSON object keys must be strings");
        if (!first) out.append(','); first = false;
        quote((String) entry.getKey(), out); out.append(':'); write(entry.getValue(), out, depth + 1);
      }
      out.append('}'); return;
    }
    if (value instanceof Iterable<?> values) {
      out.append('['); boolean first = true;
      for (Object item : values) { if (!first) out.append(','); first = false; write(item, out, depth + 1); }
      out.append(']'); return;
    }
    if (value.getClass().isArray()) {
      out.append('[');
      int length = java.lang.reflect.Array.getLength(value);
      for (int i = 0; i < length; i++) { if (i > 0) out.append(','); write(java.lang.reflect.Array.get(value, i), out, depth + 1); }
      out.append(']'); return;
    }
    throw AceIdException.configuration("Unsupported JSON value type: " + value.getClass().getName());
  }

  private static void quote(String value, StringBuilder out) {
    out.append('"');
    for (int i = 0; i < value.length(); i++) {
      char c = value.charAt(i);
      switch (c) {
        case '"' -> out.append("\\\""); case '\\' -> out.append("\\\\");
        case '\b' -> out.append("\\b"); case '\f' -> out.append("\\f");
        case '\n' -> out.append("\\n"); case '\r' -> out.append("\\r"); case '\t' -> out.append("\\t");
        default -> { if (c < 0x20) out.append(String.format("\\u%04x", (int) c)); else out.append(c); }
      }
    }
    out.append('"');
  }

  private static final class Parser {
    private final String input; private int index;
    Parser(String input) { this.input = input; }
    boolean end() { return index >= input.length(); }
    void space() { while (!end() && Character.isWhitespace(input.charAt(index))) index++; }
    char take() { if (end()) throw AceIdException.token("Unexpected end of JSON"); return input.charAt(index++); }
    void expect(char expected) { space(); if (take() != expected) throw AceIdException.token("Invalid JSON punctuation"); }
    Object value(int depth) {
      if (depth > 128) throw AceIdException.token("JSON nesting is too deep");
      space(); if (end()) throw AceIdException.token("Unexpected end of JSON");
      char c = input.charAt(index);
      if (c == '{') return object(depth + 1);
      if (c == '[') return array(depth + 1);
      if (c == '"') return string();
      if (c == 't') { literal("true"); return Boolean.TRUE; }
      if (c == 'f') { literal("false"); return Boolean.FALSE; }
      if (c == 'n') { literal("null"); return null; }
      return number();
    }
    private void literal(String value) { if (!input.regionMatches(index, value, 0, value.length())) throw AceIdException.token("Invalid JSON literal"); index += value.length(); }
    private Map<String, Object> object(int depth) {
      expect('{'); Map<String, Object> result = new LinkedHashMap<>(); space();
      if (!end() && input.charAt(index) == '}') { index++; return result; }
      for (;;) {
        space(); if (end() || input.charAt(index) != '"') throw AceIdException.token("JSON object key must be a string");
        String key = string(); space(); expect(':');
        if (result.containsKey(key)) throw AceIdException.token("Duplicate JSON object key: " + key);
        result.put(key, value(depth)); space(); char separator = take();
        if (separator == '}') return result;
        if (separator != ',') throw AceIdException.token("Invalid JSON object separator");
      }
    }
    private List<Object> array(int depth) {
      expect('['); List<Object> result = new ArrayList<>(); space();
      if (!end() && input.charAt(index) == ']') { index++; return result; }
      for (;;) {
        result.add(value(depth)); space(); char separator = take();
        if (separator == ']') return result;
        if (separator != ',') throw AceIdException.token("Invalid JSON array separator");
      }
    }
    private String string() {
      expect('"'); StringBuilder result = new StringBuilder();
      while (!end()) {
        char c = take();
        if (c == '"') return result.toString();
        if (c == '\\') {
          char escaped = take();
          switch (escaped) {
            case '"' -> result.append('"'); case '\\' -> result.append('\\'); case '/' -> result.append('/');
            case 'b' -> result.append('\b'); case 'f' -> result.append('\f'); case 'n' -> result.append('\n');
            case 'r' -> result.append('\r'); case 't' -> result.append('\t');
            case 'u' -> {
              if (index + 4 > input.length()) throw AceIdException.token("Invalid JSON unicode escape");
              try { result.append((char) Integer.parseInt(input.substring(index, index + 4), 16)); }
              catch (NumberFormatException e) { throw AceIdException.token("Invalid JSON unicode escape"); }
              index += 4;
            }
            default -> throw AceIdException.token("Invalid JSON escape");
          }
        } else {
          if (c < 0x20) throw AceIdException.token("Control character in JSON string");
          result.append(c);
        }
      }
      throw AceIdException.token("Unterminated JSON string");
    }
    private Number number() {
      int start = index;
      if (!end() && input.charAt(index) == '-') index++;
      while (!end() && Character.isDigit(input.charAt(index))) index++;
      boolean decimal = false;
      if (!end() && input.charAt(index) == '.') { decimal = true; index++; while (!end() && Character.isDigit(input.charAt(index))) index++; }
      if (!end() && (input.charAt(index) == 'e' || input.charAt(index) == 'E')) {
        decimal = true; index++; if (!end() && (input.charAt(index) == '+' || input.charAt(index) == '-')) index++;
        while (!end() && Character.isDigit(input.charAt(index))) index++;
      }
      String raw = input.substring(start, index);
      try {
        if (decimal) { double value = Double.parseDouble(raw); if (!Double.isFinite(value)) throw new NumberFormatException(); return value; }
        return Long.parseLong(raw);
      } catch (NumberFormatException e) { throw AceIdException.token("Invalid JSON number"); }
    }
  }
}
