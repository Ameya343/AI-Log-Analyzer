package ala.sdk;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.OutputStream;
import java.io.StringReader;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.Signature;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.zip.GZIPInputStream;

/** Zero-dependency test runner: prints one line per test; the exit code is 1 if any failed. */
public final class SelfTest {
    interface Body {
        void run() throws Exception;
    }

    private static int passed;
    private static int failed;

    static void test(String name, Body b) {
        try {
            b.run();
            passed++;
            System.out.println("ok   " + name);
        } catch (Throwable t) {
            failed++;
            System.out.println("FAIL " + name + ": " + t);
            t.printStackTrace(System.out);
        }
    }

    static void check(boolean cond, String what) {
        if (!cond) {
            throw new AssertionError(what);
        }
    }

    static void eq(Object got, Object want) {
        if (!java.util.Objects.equals(got, want)) {
            throw new AssertionError("got: " + got + "\nwant: " + want);
        }
    }

    static void refused(Class<? extends Throwable> type, Body b, String what) {
        try {
            b.run();
        } catch (Throwable t) {
            check(type.isInstance(t), what + ": wrong exception " + t);
            return;
        }
        throw new AssertionError(what + ": accepted");
    }

    public static void main(String[] args) throws Exception {
        test("canonical JSON equals Python json.dumps(sort_keys, compact, raw UTF-8)", SelfTest::canonical);
        test("floats are written like Python repr()", SelfTest::floats);
        test("strict JSON parsing", SelfTest::strictJson);
        test("Ed25519 alert and document signatures", SelfTest::signatures);
        test("webhook HMAC, freshness and replay", SelfTest::webhooks);
        test("URL rules", SelfTest::urls);
        test("event stream parsing", SelfTest::sse);
        try (Fake ala = new Fake()) {
            test("client requests, errors and acknowledgements", () -> client(ala));
            test("ingest sends gzip JSON arrays", () -> ingest(ala));
            test("redirects are not followed", () -> redirect(ala));
            test("live stream", () -> stream(ala));
        }
        System.out.println((failed == 0 ? "PASS " : "FAILED ") + passed + " passed, " + failed + " failed");
        System.exit(failed == 0 ? 0 : 1);
    }

    // vectors produced by ALA's own canonical_json() (Python)
    static final String WIRE = "{\"b\": 1, \"a\": [1.5, 2, \"x\"], \"\u00e9\": \"\u00fc\", \"\ud83d\ude00\": \"emoji key\", \"\uffff\": \"bmp high\", \"ctl\": \"\\u0001\\u001f\u007f\\n\\t\\\"\\\\\\b\\f\\r\", \"nested\": {\"z\": null, \"y\": true, \"x\": false}, \"num\": 1e+16, \"small\": 1e-05, \"neg\": -0.0, \"big\": 12345678901234567890, \"lone\": \"\ud800x\", \"u2028\": \"\u2028\"}";
    static final String CANON = "{\"a\":[1.5,2,\"x\"],\"b\":1,\"big\":12345678901234567890,\"ctl\":\"\\u0001\\u001f\u007f\\n\\t\\\"\\\\\\b\\f\\r\",\"lone\":\"\ufffdx\",\"neg\":-0.0,\"nested\":{\"x\":false,\"y\":true,\"z\":null},\"num\":1e+16,\"small\":1e-05,\"u2028\":\"\u2028\",\"\u00e9\":\"\u00fc\",\"\uffff\":\"bmp high\",\"\ud83d\ude00\":\"emoji key\"}";

    static void canonical() {
        eq(Json.canonical(Json.parse(WIRE)), CANON);
        // values built in Java follow the same rules
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("z", 1L);
        m.put("a", 0.5);
        m.put("s", "ü\u0001");
        eq(Json.canonical(m), "{\"a\":0.5,\"s\":\"ü\\u0001\",\"z\":1}");
        // a repeated key keeps the last value, like Python's json.loads
        eq(Json.canonical(Json.parse("{\"k\":1,\"k\":2}")), "{\"k\":2}");
    }

    static void floats() {
        double[] v = {0.1, 1e16, 1e15, 123456789.123, 1e-05, 0.0001, Double.MIN_VALUE, Double.MAX_VALUE, 100.0, -2.5,
            1e22, 0.30000000000000004, 2.5e-7, 1234.5e10, 9007199254740993.0, -0.0};
        String[] want = {"0.1", "1e+16", "1000000000000000.0", "123456789.123", "1e-05", "0.0001", "5e-324",
            "1.7976931348623157e+308", "100.0", "-2.5", "1e+22", "0.30000000000000004", "2.5e-07",
            "12345000000000.0", "9007199254740992.0", "-0.0"};
        for (int i = 0; i < v.length; i++) {
            eq(Json.pyFloat(v[i]), want[i]);
        }
    }

    static void strictJson() {
        eq(Json.write(Json.parse(" {\"a\" : [true,false,null,-0.5e+3, \"\\ud83d\\ude00\\/\"]} ")),
                "{\"a\":[true,false,null,-0.5e+3,\"😀/\"]}");
        for (String bad : List.of("[1,]", "{\"a\":1,}", "01", "1.", "+1", "\"\\x\"", "\"\t\"", "\"abc", "[1 2]",
                "{a:1}", "tru", "[1]]", "", "\"\\u12G4\"")) {
            refused(IllegalArgumentException.class, () -> Json.parse(bad), "bad JSON " + bad);
        }
        String deep = "[".repeat(200) + "]".repeat(200);
        refused(IllegalArgumentException.class, () -> Json.parse(deep), "200 levels deep");
        Json.Num n = (Json.Num) Json.parse("42");
        check(n.isInteger() && n.longValue() == 42 && n.doubleValue() == 42.0, "number access");
    }

    static KeyPair newKey() throws Exception {
        return KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
    }

    static String sign(Map<String, Object> body, KeyPair kp) throws Exception {
        Signature s = Signature.getInstance("Ed25519");
        s.initSign(kp.getPrivate());
        s.update(Json.canonical(body).getBytes(StandardCharsets.UTF_8));
        return "ed25519:" + Signatures.keyId(kp.getPublic()) + ":"
                + Base64.getUrlEncoder().withoutPadding().encodeToString(s.sign());
    }

    static void signatures() throws Exception {
        KeyPair kp = newKey();
        Map<String, Object> alert = Json.parseObject("""
                {"@timestamp":"2026-12-22T10:00:00Z","event":{"id":"evt-1","risk_score":87.5},
                 "ala":{"tenant":"default","explanation":"ünïcödé 😀"}}""");
        String sig = sign(alert, kp);
        @SuppressWarnings("unchecked")
        Map<String, Object> ala = (Map<String, Object>) alert.get("ala");
        ala.put("signature", sig);
        check(Signatures.verifyAlert(alert, kp.getPublic()), "good alert refused");
        // survives a round trip over the wire (numbers keep their text)
        Map<String, Object> wire = Json.parseObject(Json.write(alert));
        check(Signatures.verifyAlert(wire, kp.getPublic()), "alert refused after a round trip");
        Map<String, Object> tampered = Json.copy(wire);
        @SuppressWarnings("unchecked")
        Map<String, Object> ev = (Map<String, Object>) tampered.get("event");
        ev.put("risk_score", new Json.Num("1.0"));
        check(!Signatures.verifyAlert(tampered, kp.getPublic()), "tampered alert accepted");
        check(!Signatures.verifyAlert(wire, newKey().getPublic()), "another key accepted");
        check(!Signatures.verifyAlert(Json.parseObject("{\"ala\":{}}"), kp.getPublic()), "unsigned accepted");
        // documents signed as a whole
        Map<String, Object> doc = Json.parseObject("{\"id\":\"inc-1\",\"n\":1}");
        String dsig = sign(doc, kp);
        doc.put("signature", dsig);
        check(Signatures.verifyDocument(doc, dsig, kp.getPublic()), "good document refused");
        doc.put("n", 2L);
        check(!Signatures.verifyDocument(doc, dsig, kp.getPublic()), "changed document accepted");
        // PEM round trip
        String pem = "-----BEGIN PUBLIC KEY-----\n"
                + Base64.getMimeEncoder(64, "\n".getBytes()).encodeToString(kp.getPublic().getEncoded())
                + "\n-----END PUBLIC KEY-----\n";
        PublicKey back = Signatures.publicKeyFromPem(pem);
        eq(Signatures.keyId(back), Signatures.keyId(kp.getPublic()));
        refused(IllegalArgumentException.class, () -> Signatures.publicKeyFromPem("nonsense"), "bad PEM");
    }

    static void webhooks() throws Exception {
        byte[] secret = "0123456789abcdef0123456789abcdef".getBytes(StandardCharsets.UTF_8);
        Instant now = Instant.ofEpochSecond(1_800_000_000L);
        WebhookVerifier v = new WebhookVerifier(secret, Duration.ofMinutes(5), Clock.fixed(now, ZoneOffset.UTC));
        byte[] body = "{\"alerts\": []}".getBytes(StandardCharsets.UTF_8);
        String ts = String.valueOf(now.getEpochSecond() - 10);
        String sig = v.sign(ts, body);
        // the reference value, computed with Python: hmac.new(secret, ts + b"." + body, sha256).hexdigest()
        eq(sig, "sha256=" + PY_HMAC);
        v.verify(ts, sig, body);
        refused(WebhookVerifier.Rejected.class, () -> v.verify(ts, sig, body), "replay");
        refused(WebhookVerifier.Rejected.class, () -> v.verify(ts, sig, "{}".getBytes()), "changed body");
        String old = String.valueOf(now.getEpochSecond() - 1000);
        refused(WebhookVerifier.Rejected.class, () -> v.verify(old, v.sign(old, body), body), "old timestamp");
        refused(WebhookVerifier.Rejected.class, () -> v.verify(null, sig, body), "missing timestamp");
        refused(WebhookVerifier.Rejected.class, () -> v.verify(ts, "sha256=zz", body), "bad hex");
        refused(IllegalArgumentException.class, () -> new WebhookVerifier("short".getBytes()), "short secret");
    }

    static final String PY_HMAC = "1cbded10f233247b57f00a8a7ffef81058602aacccccbb267c6d46a143ad7c33";

    static void urls() {
        for (String bad : List.of("http://10.0.0.1:8000", "https://user:pw@ala.example", "https://ala.example/?a=1",
                "ftp://ala.example", "http://127.0.0.1.evil.example", "ala.example", "http://0x7f000001/")) {
            refused(IllegalArgumentException.class, () -> AlaClient.checkUrl(bad), bad);
        }
        eq(AlaClient.checkUrl("https://ala.example:8443/prefix/").toString(), "https://ala.example:8443/prefix");
        for (String ok : List.of("http://127.0.0.1:8000", "http://localhost:8000/", "http://[::1]:8000",
                "https://ala.example")) {
            check(AlaClient.checkUrl(ok) != null, ok);
        }
    }

    static void sse() throws IOException {
        String text = "retry: 2000\n\n: keepalive\n\nevent: detection\ndata: {\"id\":1}\n\ndata: a\ndata: b\n\n";
        List<AlaClient.Event> got = new ArrayList<>();
        long retry = AlaClient.readEvents(new BufferedReader(new StringReader(text)), got::add, new AtomicBoolean(), 5000);
        eq(retry, 2000L);
        eq(got.size(), 2);
        eq(got.get(0).type(), "detection");
        eq(((Json.Num) got.get(0).json().get("id")).longValue(), 1L);
        eq(got.get(1).data(), "a\nb");
    }

    /** A fake ALA that records requests. */
    static final class Fake implements AutoCloseable {
        static final String TOKEN = "ala_java-selftest-token-1234567890";
        final HttpServer server;
        final Map<String, String> bodies = new ConcurrentHashMap<>();
        final Map<String, String> queries = new ConcurrentHashMap<>();
        final AtomicInteger badAuth = new AtomicInteger();
        final AtomicInteger otherHost = new AtomicInteger();
        final HttpServer other;

        Fake() throws IOException {
            server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
            other = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
            other.createContext("/", ex -> {
                otherHost.incrementAndGet();
                reply(ex, 200, "{}");
            });
            other.start();
            server.createContext("/", this::handle);
            server.setExecutor(java.util.concurrent.Executors.newVirtualThreadPerTaskExecutor());
            server.start();
        }

        String url() {
            return "http://127.0.0.1:" + server.getAddress().getPort();
        }

        static void reply(HttpExchange ex, int code, String body) throws IOException {
            byte[] b = body.getBytes(StandardCharsets.UTF_8);
            ex.getResponseHeaders().set("Content-Type", "application/json");
            ex.sendResponseHeaders(code, b.length);
            try (OutputStream o = ex.getResponseBody()) {
                o.write(b);
            }
        }

        void handle(HttpExchange ex) throws IOException {
            String p = ex.getRequestURI().getPath();
            queries.put(p, String.valueOf(ex.getRequestURI().getRawQuery()));
            byte[] raw = ex.getRequestBody().readAllBytes();
            if (!("Bearer " + TOKEN).equals(ex.getRequestHeaders().getFirst("Authorization"))) {
                badAuth.incrementAndGet();
                reply(ex, 401, "{\"detail\":\"not authenticated\"}");
                return;
            }
            if ("gzip".equals(ex.getRequestHeaders().getFirst("Content-Encoding"))) {
                raw = new GZIPInputStream(new java.io.ByteArrayInputStream(raw)).readAllBytes();
            }
            bodies.put(p, new String(raw, StandardCharsets.UTF_8));
            switch (p) {
                case "/api/v1/auth/me" -> reply(ex, 200, "{\"user\":\"java\",\"roles\":[\"analyst\"]}");
                case "/api/v1/incidents" -> reply(ex, 200, "[{\"id\":\"inc-1\",\"severity\":\"high\"}]");
                case "/api/v1/assistant/ask" -> reply(ex, 200,
                        "{\"thread_id\":\"thr-1\",\"answer\":\"Look at inc-1 first.\",\"suggestions\":[]}");
                case "/api/v1/assistant/suggestions/sug-1/apply" -> reply(ex, 200, "{\"id\":\"chg-1\"}");
                case "/api/v1/changes/chg-1/rollback" -> reply(ex, 409,
                        "{\"detail\":{\"message\":\"changed since\",\"details\":[{\"field\":\"status\"}]}}");
                case "/api/v1/orchestrator/status" -> {
                    ex.getResponseHeaders().set("Location", "http://127.0.0.1:" + other.getAddress().getPort() + p);
                    ex.sendResponseHeaders(307, -1);
                    ex.close();
                }
                case "/api/v1/ingest/syslog" -> reply(ex, 202,
                        "{\"accepted\":2,\"events\":2,\"failed\":0,\"detections\":0}");
                case "/api/v1/stream" -> {
                    ex.getResponseHeaders().set("Content-Type", "text/event-stream");
                    ex.sendResponseHeaders(200, 0);
                    OutputStream o = ex.getResponseBody();
                    o.write(("retry: 1000\n\n: keepalive\n\nevent: detection\ndata: {\"id\":\"det-1\"}\n\n"
                            + "event: status\ndata: {\"open\":3}\n\n").getBytes(StandardCharsets.UTF_8));
                    o.flush();
                    o.close();
                }
                default -> reply(ex, 404, "{\"detail\":\"not found\"}");
            }
        }

        AlaClient client() {
            return AlaClient.builder(url()).token(TOKEN).timeout(Duration.ofSeconds(10)).build();
        }

        @Override
        public void close() {
            server.stop(0);
            other.stop(0);
        }
    }

    static void client(Fake f) {
        try (AlaClient c = f.client()) {
            eq(c.me().get("user"), "java");
            eq(((Map<?, ?>) c.incidents("open", 5).getFirst()).get("id"), "inc-1");
            eq(f.queries.get("/api/v1/incidents"), "status=open&limit=5");
            Map<String, Object> ans = c.ask("what first?", null, "rules");
            eq(ans.get("thread_id"), "thr-1");
            Map<String, Object> sent = Json.parseObject(f.bodies.get("/api/v1/assistant/ask"));
            eq(sent.get("question"), "what first?");
            eq(sent.get("mode"), "rules");
            check(!sent.containsKey("thread_id"), "thread_id sent as null");

            refused(IllegalArgumentException.class, () -> c.applySuggestion("sug-1", null, ""), "apply without ack");
            check(f.bodies.get("/api/v1/assistant/suggestions/sug-1/apply") == null, "a request was sent without ack");
            c.applySuggestion("sug-1", AlaClient.Ack.I_READ_THE_REASON_PROS_AND_CONS, "ok");
            eq(Json.parseObject(f.bodies.get("/api/v1/assistant/suggestions/sug-1/apply")).get("acknowledged"), true);

            refused(IllegalArgumentException.class,
                    () -> c.rollback("chg-1", AlaClient.Ack.I_READ_THE_REASON_PROS_AND_CONS, "x"), "short reason");
            try {
                c.rollback("chg-1", AlaClient.Ack.I_READ_THE_REASON_PROS_AND_CONS, "mistake");
                throw new AssertionError("409 not reported");
            } catch (AlaException e) {
                eq(e.status(), 409);
                check(e.getMessage().contains("changed since") && e.detail() instanceof Map<?, ?>, e.getMessage());
            }
            refused(IllegalArgumentException.class, () -> c.incident("../admin"), "path traversal id");
            check(!c.toString().contains(Fake.TOKEN), "token in toString");
        }
        AlaClient bad = AlaClient.builder(f.url()).token("wrong-token").build();
        try (bad) {
            bad.me();
            throw new AssertionError("401 not reported");
        } catch (AlaException e) {
            eq(e.status(), 401);
            check(!e.getMessage().contains("wrong-token"), "token in the error");
        }
        refused(IllegalArgumentException.class, () -> AlaClient.builder(f.url()).token("a b"), "token with a space");
    }

    static void ingest(Fake f) {
        try (AlaClient c = f.client()) {
            Map<String, Object> r = c.ingestLines("syslog", "java", List.of("[bracket] first", "ünïcode \"quoted\""));
            eq(((Json.Num) r.get("accepted")).longValue(), 2L);
            eq(f.queries.get("/api/v1/ingest/syslog"), "source=java");
            Object sent = Json.parse(f.bodies.get("/api/v1/ingest/syslog"));
            eq(sent, List.of("[bracket] first", "ünïcode \"quoted\""));
            refused(IllegalArgumentException.class, () -> c.ingestLines("../x", "s", List.of("l")), "bad type");
        }
    }

    static void redirect(Fake f) {
        try (AlaClient c = f.client()) {
            try {
                c.orchestratorStatus();
                throw new AssertionError("redirect followed or ignored");
            } catch (AlaException e) {
                eq(e.status(), 307);
                check(e.getMessage().contains("redirect"), e.getMessage());
            }
            eq(f.otherHost.get(), 0);
        }
    }

    @SuppressWarnings("try") // the subscription is only opened and closed
    static void stream(Fake f) throws Exception {
        List<AlaClient.Event> got = new CopyOnWriteArrayList<>();
        CountDownLatch two = new CountDownLatch(2);
        try (AlaClient c = f.client();
                AlaClient.Subscription sub = c.stream(e -> {
                    got.add(e);
                    two.countDown();
                }, null)) {
            check(two.await(10, TimeUnit.SECONDS), "events not received");
        }
        eq(got.get(0).type(), "detection");
        eq(got.get(0).json().get("id"), "det-1");
        eq(got.get(1).type(), "status");
    }
}
