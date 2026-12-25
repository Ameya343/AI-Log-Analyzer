package ala.sdk;

import java.math.BigDecimal;
import java.math.BigInteger;
import java.math.MathContext;
import java.math.RoundingMode;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/**
 * A small, strict JSON codec (RFC 8259) with no dependencies.
 *
 * <p>Objects parse to {@link LinkedHashMap}, arrays to {@link ArrayList}, numbers to {@link Num} (which keeps
 * the exact text it was written with), plus {@link String}, {@link Boolean} and {@code null}.
 *
 * <p>{@link #canonical(Object)} writes the form ALA signs: the output of Python's
 * {@code json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)} with lone surrogates
 * replaced by U+FFFD. Because parsed numbers keep their original text, a document received from ALA
 * re-encodes byte for byte, so its Ed25519 signature can be checked here.
 */
public final class Json {
    /** Deepest nesting accepted by the parser (ALA documents are far shallower). */
    public static final int MAX_DEPTH = 64;

    private Json() {}

    /** Thrown for malformed JSON. */
    public static final class JsonException extends IllegalArgumentException {
        private static final long serialVersionUID = 1L;

        JsonException(String message, int at) {
            super(message + " at offset " + at);
        }
    }

    /** A JSON number, kept as written. */
    public static final class Num extends Number {
        private static final long serialVersionUID = 1L;
        private final String text;

        public Num(String text) {
            this.text = text;
        }

        public String text() {
            return text;
        }

        public boolean isInteger() {
            return text.chars().allMatch(c -> c == '-' || (c >= '0' && c <= '9'));
        }

        public BigDecimal decimal() {
            return new BigDecimal(text);
        }

        @Override
        public int intValue() {
            return (int) longValue();
        }

        @Override
        public long longValue() {
            return isInteger() ? new BigInteger(text).longValue() : (long) doubleValue();
        }

        @Override
        public float floatValue() {
            return (float) doubleValue();
        }

        @Override
        public double doubleValue() {
            return switch (text) {
                case "NaN" -> Double.NaN;
                case "Infinity" -> Double.POSITIVE_INFINITY;
                case "-Infinity" -> Double.NEGATIVE_INFINITY;
                default -> Double.parseDouble(text);
            };
        }

        @Override
        public String toString() {
            return text;
        }

        @Override
        public boolean equals(Object o) {
            return o instanceof Num n && n.text.equals(text);
        }

        @Override
        public int hashCode() {
            return text.hashCode();
        }
    }

    // ------------------------------------------------------------------ parsing

    /** Parses one JSON value; trailing non-space text is an error. */
    public static Object parse(String s) {
        Parser p = new Parser(s);
        p.ws();
        Object v = p.value(0);
        p.ws();
        if (p.i != s.length()) {
            throw new JsonException("unexpected text after the value", p.i);
        }
        return v;
    }

    /** Parses a JSON object. */
    @SuppressWarnings("unchecked")
    public static Map<String, Object> parseObject(String s) {
        Object v = parse(s);
        if (!(v instanceof Map)) {
            throw new JsonException("expected a JSON object", 0);
        }
        return (Map<String, Object>) v;
    }

    private static final class Parser {
        final String s;
        int i;

        Parser(String s) {
            this.s = s;
        }

        void ws() {
            while (i < s.length()) {
                char c = s.charAt(i);
                if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
                    i++;
                } else {
                    break;
                }
            }
        }

        Object value(int depth) {
            if (depth > MAX_DEPTH) {
                throw new JsonException("nesting deeper than " + MAX_DEPTH, i);
            }
            if (i >= s.length()) {
                throw new JsonException("unexpected end", i);
            }
            char c = s.charAt(i);
            return switch (c) {
                case '{' -> object(depth);
                case '[' -> array(depth);
                case '"' -> string();
                case 't' -> literal("true", Boolean.TRUE);
                case 'f' -> literal("false", Boolean.FALSE);
                case 'n' -> literal("null", null);
                case 'N' -> new Num((String) literal("NaN", "NaN"));
                case 'I' -> new Num((String) literal("Infinity", "Infinity"));
                default -> {
                    if (c == '-' && s.startsWith("-Infinity", i)) {
                        i += 9;
                        yield new Num("-Infinity");
                    }
                    yield number();
                }
            };
        }

        Object literal(String word, Object v) {
            if (!s.startsWith(word, i)) {
                throw new JsonException("unexpected character", i);
            }
            i += word.length();
            return v;
        }

        Map<String, Object> object(int depth) {
            Map<String, Object> m = new LinkedHashMap<>();
            i++;
            ws();
            if (i < s.length() && s.charAt(i) == '}') {
                i++;
                return m;
            }
            while (true) {
                ws();
                if (i >= s.length() || s.charAt(i) != '"') {
                    throw new JsonException("expected a string key", i);
                }
                String k = string();
                ws();
                expect(':');
                ws();
                m.put(k, value(depth + 1)); // a repeated key keeps the last value, like Python
                ws();
                if (i < s.length() && s.charAt(i) == ',') {
                    i++;
                    continue;
                }
                expect('}');
                return m;
            }
        }

        List<Object> array(int depth) {
            List<Object> a = new ArrayList<>();
            i++;
            ws();
            if (i < s.length() && s.charAt(i) == ']') {
                i++;
                return a;
            }
            while (true) {
                ws();
                a.add(value(depth + 1));
                ws();
                if (i < s.length() && s.charAt(i) == ',') {
                    i++;
                    continue;
                }
                expect(']');
                return a;
            }
        }

        void expect(char c) {
            if (i >= s.length() || s.charAt(i) != c) {
                throw new JsonException("expected '" + c + "'", i);
            }
            i++;
        }

        String string() {
            i++; // opening quote
            StringBuilder b = null;
            int start = i;
            while (true) {
                if (i >= s.length()) {
                    throw new JsonException("unterminated string", i);
                }
                char c = s.charAt(i);
                if (c == '"') {
                    String out = b == null ? s.substring(start, i) : b.append(s, start, i).toString();
                    i++;
                    return out;
                }
                if (c < 0x20) {
                    throw new JsonException("control character in string", i);
                }
                if (c != '\\') {
                    i++;
                    continue;
                }
                if (b == null) {
                    b = new StringBuilder();
                }
                b.append(s, start, i);
                if (i + 1 >= s.length()) {
                    throw new JsonException("bad escape", i);
                }
                char e = s.charAt(i + 1);
                i += 2;
                switch (e) {
                    case '"' -> b.append('"');
                    case '\\' -> b.append('\\');
                    case '/' -> b.append('/');
                    case 'b' -> b.append('\b');
                    case 'f' -> b.append('\f');
                    case 'n' -> b.append('\n');
                    case 'r' -> b.append('\r');
                    case 't' -> b.append('\t');
                    case 'u' -> {
                        if (i + 4 > s.length()) {
                            throw new JsonException("bad \\u escape", i);
                        }
                        try {
                            b.append((char) Integer.parseInt(s.substring(i, i + 4), 16));
                        } catch (NumberFormatException ex) {
                            throw new JsonException("bad \\u escape", i);
                        }
                        i += 4;
                    }
                    default -> throw new JsonException("bad escape", i - 1);
                }
                start = i;
            }
        }

        Num number() {
            int st = i;
            if (i < s.length() && s.charAt(i) == '-') {
                i++;
            }
            if (i >= s.length() || !digit(s.charAt(i))) {
                throw new JsonException("unexpected character", st);
            }
            if (s.charAt(i) == '0') {
                i++;
            } else {
                while (i < s.length() && digit(s.charAt(i))) {
                    i++;
                }
            }
            if (i < s.length() && s.charAt(i) == '.') {
                i++;
                if (i >= s.length() || !digit(s.charAt(i))) {
                    throw new JsonException("bad number", st);
                }
                while (i < s.length() && digit(s.charAt(i))) {
                    i++;
                }
            }
            if (i < s.length() && (s.charAt(i) == 'e' || s.charAt(i) == 'E')) {
                i++;
                if (i < s.length() && (s.charAt(i) == '+' || s.charAt(i) == '-')) {
                    i++;
                }
                if (i >= s.length() || !digit(s.charAt(i))) {
                    throw new JsonException("bad number", st);
                }
                while (i < s.length() && digit(s.charAt(i))) {
                    i++;
                }
            }
            return new Num(s.substring(st, i));
        }

        static boolean digit(char c) {
            return c >= '0' && c <= '9';
        }
    }

    // ------------------------------------------------------------------ writing

    /** Compact JSON, keys in map order. */
    public static String write(Object v) {
        StringBuilder b = new StringBuilder();
        write(b, v, false, 0);
        return b.toString();
    }

    /** The canonical form ALA hashes and signs (see the class comment). */
    public static String canonical(Object v) {
        StringBuilder b = new StringBuilder();
        write(b, v, true, 0);
        return b.toString();
    }

    /** Orders strings by Unicode code point, as Python does (Java's compareTo uses UTF-16 units). */
    public static final Comparator<String> CODE_POINT_ORDER = (a, b) -> {
        int i = 0;
        int j = 0;
        while (i < a.length() && j < b.length()) {
            int ca = a.codePointAt(i);
            int cb = b.codePointAt(j);
            if (ca != cb) {
                return Integer.compare(ca, cb);
            }
            i += Character.charCount(ca);
            j += Character.charCount(cb);
        }
        return Boolean.compare(i < a.length(), j < b.length());
    };

    private static void write(StringBuilder b, Object v, boolean canonical, int depth) {
        if (depth > MAX_DEPTH) {
            throw new IllegalArgumentException("nesting deeper than " + MAX_DEPTH);
        }
        switch (v) {
            case null -> b.append("null");
            case String s -> string(b, s, canonical);
            case Boolean x -> b.append(x ? "true" : "false");
            case Num n -> b.append(n.text());
            case Integer x -> b.append(x);
            case Long x -> b.append(x);
            case Short x -> b.append(x);
            case Byte x -> b.append(x);
            case BigInteger x -> b.append(x);
            case BigDecimal x -> b.append(x.toString());
            case Double x -> b.append(pyFloat(x));
            case Float x -> b.append(pyFloat(x.doubleValue()));
            case Map<?, ?> m -> {
                Map<?, ?> view = m;
                if (canonical) {
                    TreeMap<String, Object> sorted = new TreeMap<>(CODE_POINT_ORDER);
                    for (Map.Entry<?, ?> e : m.entrySet()) {
                        if (!(e.getKey() instanceof String k)) {
                            throw new IllegalArgumentException("JSON object keys must be strings");
                        }
                        sorted.put(k, e.getValue());
                    }
                    view = sorted;
                }
                b.append('{');
                boolean first = true;
                for (Map.Entry<?, ?> e : view.entrySet()) {
                    if (!(e.getKey() instanceof String k)) {
                        throw new IllegalArgumentException("JSON object keys must be strings");
                    }
                    if (!first) {
                        b.append(',');
                    }
                    first = false;
                    string(b, k, canonical);
                    b.append(':');
                    write(b, e.getValue(), canonical, depth + 1);
                }
                b.append('}');
            }
            case Collection<?> c -> {
                b.append('[');
                boolean first = true;
                for (Object x : c) {
                    if (!first) {
                        b.append(',');
                    }
                    first = false;
                    write(b, x, canonical, depth + 1);
                }
                b.append(']');
            }
            default -> throw new IllegalArgumentException("cannot write " + v.getClass().getName() + " as JSON");
        }
    }

    private static final char[] HEX = "0123456789abcdef".toCharArray();

    private static void string(StringBuilder b, String s, boolean canonical) {
        b.append('"');
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"' -> b.append("\\\"");
                case '\\' -> b.append("\\\\");
                case '\n' -> b.append("\\n");
                case '\r' -> b.append("\\r");
                case '\t' -> b.append("\\t");
                case '\b' -> b.append("\\b");
                case '\f' -> b.append("\\f");
                default -> {
                    if (c < 0x20) {
                        b.append("\\u00").append(HEX[c >> 4]).append(HEX[c & 0xf]);
                    } else if (Character.isHighSurrogate(c) && i + 1 < s.length()
                            && Character.isLowSurrogate(s.charAt(i + 1))) {
                        b.append(c).append(s.charAt(++i));
                    } else if (Character.isSurrogate(c)) {
                        // a lone surrogate cannot be UTF-8: ALA replaces it with U+FFFD before signing
                        if (canonical) {
                            b.append('\uFFFD');
                        } else {
                            b.append("\\u").append(HEX[c >> 12]).append(HEX[(c >> 8) & 0xf])
                                    .append(HEX[(c >> 4) & 0xf]).append(HEX[c & 0xf]);
                        }
                    } else {
                        b.append(c);
                    }
                }
            }
        }
        b.append('"');
    }

    /** A double written the way Python's {@code repr(float)} writes it (shortest round-trip digits). */
    public static String pyFloat(double d) {
        if (Double.isNaN(d)) {
            return "NaN";
        }
        if (Double.isInfinite(d)) {
            return d > 0 ? "Infinity" : "-Infinity";
        }
        if (d == 0) {
            return (1 / d < 0) ? "-0.0" : "0.0";
        }
        // the shortest decimal that reads back as the same double, nearest to its exact value (as Python does);
        // Double.toString is not always the shortest (4.9E-324 where Python writes 5e-324)
        BigDecimal exact = new BigDecimal(Math.abs(d));
        BigDecimal bd = exact;
        for (int n = 1; n <= 17; n++) {
            BigDecimal r = exact.round(new MathContext(n, RoundingMode.HALF_EVEN));
            if (r.doubleValue() == Math.abs(d)) {
                bd = r;
                break;
            }
        }
        bd = bd.stripTrailingZeros();
        String digits = bd.unscaledValue().toString();
        int exp = digits.length() - 1 - bd.scale(); // decimal exponent of the first digit
        String sign = d < 0 ? "-" : "";
        if (exp < -4 || exp >= 16) {
            String mant = digits.length() == 1 ? digits : digits.charAt(0) + "." + digits.substring(1);
            return sign + mant + "e" + (exp < 0 ? "-" : "+") + (Math.abs(exp) < 10 ? "0" : "") + Math.abs(exp);
        }
        if (exp >= digits.length() - 1) {
            return sign + digits + "0".repeat(exp - (digits.length() - 1)) + ".0";
        }
        if (exp >= 0) {
            return sign + digits.substring(0, exp + 1) + "." + digits.substring(exp + 1);
        }
        return sign + "0." + "0".repeat(-exp - 1) + digits;
    }

    /** A deep copy of parsed JSON (maps and lists are copied; leaves are immutable). */
    @SuppressWarnings("unchecked")
    public static <T> T copy(T v) {
        if (v instanceof Map<?, ?> m) {
            Map<String, Object> out = new LinkedHashMap<>();
            m.forEach((k, x) -> out.put((String) k, copy(x)));
            return (T) out;
        }
        if (v instanceof Collection<?> c) {
            List<Object> out = new ArrayList<>(c.size());
            c.forEach(x -> out.add(copy(x)));
            return (T) out;
        }
        return v;
    }
}
