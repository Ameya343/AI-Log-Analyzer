package ala.sdk;

import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.net.InetAddress;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.StringJoiner;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Consumer;
import java.util.zip.GZIPOutputStream;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.TrustManagerFactory;

/**
 * Client for the ALA REST API, for Java-based SIEM integrations and tools. Uses only the JDK.
 *
 * <pre>{@code
 * try (AlaClient ala = AlaClient.builder("https://ala.example:8443").tokenFromEnv("ALA_TOKEN").build()) {
 *     for (Object inc : ala.incidents("open", 50)) { ... }
 *     Map<String, Object> answer = ala.ask("what should I look at first?", null, "auto");
 * }
 * }</pre>
 *
 * <p>Security: https only (plain http is accepted only to this machine), no credentials in the URL,
 * redirects are never followed (they would carry the token elsewhere), TLS 1.2+, and an optional pinned CA.
 * The token is never part of {@link #toString()} or exception messages.
 *
 * <p>The assistant ("orchestrator") only suggests. Applying a suggestion or rolling back a change needs an
 * explicit {@link Ack}, the SDK form of the GUI's "I have read why" checkbox; ALA records a signed change
 * with before/after snapshots either way.
 */
public final class AlaClient implements AutoCloseable {

    /** The explicit acknowledgement ALA requires before it changes anything. */
    public enum Ack {
        /** I have read the reason, the pros and cons, and what exactly will change. */
        I_READ_THE_REASON_PROS_AND_CONS
    }

    private final URI base;
    private final String token;
    private final HttpClient http;
    private final Duration timeout;
    private final String userAgent;

    private AlaClient(Builder b) {
        this.base = b.base;
        this.token = b.token;
        this.timeout = b.timeout;
        this.userAgent = b.userAgent;
        HttpClient.Builder hb = HttpClient.newBuilder()
                .followRedirects(HttpClient.Redirect.NEVER)
                .connectTimeout(b.connectTimeout);
        SSLParameters params = new SSLParameters();
        params.setProtocols(new String[] {"TLSv1.3", "TLSv1.2"});
        params.setEndpointIdentificationAlgorithm("HTTPS");
        hb.sslParameters(params);
        if (b.sslContext != null) {
            hb.sslContext(b.sslContext);
        }
        this.http = hb.build();
    }

    public static Builder builder(String baseUrl) {
        return new Builder(baseUrl);
    }

    /** Builder for {@link AlaClient}. */
    public static final class Builder {
        private final URI base;
        private String token;
        private SSLContext sslContext;
        private Duration timeout = Duration.ofSeconds(120);
        private Duration connectTimeout = Duration.ofSeconds(10);
        private String userAgent = "ala-sdk-java/" + Version.VERSION;

        private Builder(String baseUrl) {
            this.base = checkUrl(baseUrl);
        }

        /** An ALA API token (created on the Integrations page or with {@code ala token create}). */
        public Builder token(String token) {
            String t = Objects.requireNonNull(token, "token").strip();
            if (t.isEmpty() || t.chars().anyMatch(Character::isWhitespace)) {
                throw new IllegalArgumentException("the token must be one word");
            }
            this.token = t;
            return this;
        }

        public Builder tokenFromEnv(String variable) {
            String t = System.getenv(variable);
            if (t == null || t.isBlank()) {
                throw new IllegalArgumentException("environment variable " + variable + " is not set");
            }
            return token(t);
        }

        public Builder tokenFile(Path file) throws IOException {
            return token(Files.readString(file, StandardCharsets.UTF_8));
        }

        /** Trust only the CA (PEM, one or more certificates) that signed the ALA server certificate. */
        public Builder pinnedCa(Path pem) throws IOException {
            try (InputStream in = Files.newInputStream(pem)) {
                KeyStore ks = KeyStore.getInstance(KeyStore.getDefaultType());
                ks.load(null, null);
                int n = 0;
                for (Certificate c : CertificateFactory.getInstance("X.509").generateCertificates(in)) {
                    ks.setCertificateEntry("ca" + n++, c);
                }
                if (n == 0) {
                    throw new IllegalArgumentException("no certificates in " + pem);
                }
                TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
                tmf.init(ks);
                SSLContext ctx = SSLContext.getInstance("TLS");
                ctx.init(null, tmf.getTrustManagers(), null);
                this.sslContext = ctx;
            } catch (GeneralSecurityException e) {
                throw new IllegalArgumentException("cannot use the CA file: " + e.getMessage(), e);
            }
            return this;
        }

        public Builder sslContext(SSLContext ctx) {
            this.sslContext = ctx;
            return this;
        }

        public Builder timeout(Duration requestTimeout) {
            this.timeout = requestTimeout;
            return this;
        }

        public Builder connectTimeout(Duration d) {
            this.connectTimeout = d;
            return this;
        }

        public Builder userAgent(String ua) {
            this.userAgent = ua;
            return this;
        }

        public AlaClient build() {
            if (token == null) {
                throw new IllegalArgumentException("an API token is required");
            }
            return new AlaClient(this);
        }
    }

    /** Accepts https, or http only to this machine; never credentials, a query or a fragment. */
    static URI checkUrl(String raw) {
        URI u;
        try {
            u = new URI(Objects.requireNonNull(raw, "url").strip());
        } catch (java.net.URISyntaxException e) {
            throw new IllegalArgumentException("not a URL: " + raw);
        }
        if (u.getHost() == null || !u.isAbsolute()) {
            throw new IllegalArgumentException("not an absolute URL: " + raw);
        }
        if (u.getRawUserInfo() != null) {
            throw new IllegalArgumentException("the URL must not contain credentials; use a token");
        }
        if (u.getRawQuery() != null || u.getRawFragment() != null) {
            throw new IllegalArgumentException("the URL must not contain a query or fragment");
        }
        String scheme = u.getScheme().toLowerCase(java.util.Locale.ROOT);
        if (scheme.equals("http")) {
            if (!isLoopback(u.getHost())) {
                throw new IllegalArgumentException("use https (plain http is allowed only to this machine)");
            }
        } else if (!scheme.equals("https")) {
            throw new IllegalArgumentException("unsupported scheme " + scheme + "; use https");
        }
        String path = u.getRawPath() == null ? "" : u.getRawPath().replaceAll("/+$", "");
        return URI.create(scheme + "://" + u.getRawAuthority() + path);
    }

    static boolean isLoopback(String host) {
        String h = host.startsWith("[") ? host.substring(1, host.length() - 1) : host;
        if (h.equalsIgnoreCase("localhost")) {
            return true;
        }
        if (!h.matches("[0-9.]+|[0-9a-fA-F:.]+")) {
            return false; // only literal addresses: never resolve a name to decide
        }
        try {
            return InetAddress.getByName(h).isLoopbackAddress();
        } catch (IOException e) {
            return false;
        }
    }

    @Override
    public String toString() {
        return "AlaClient[" + base + "]";
    }

    @Override
    public void close() {
        http.close();
    }

    // ------------------------------------------------------------------ reads

    /** Who the token belongs to: user, tenant, roles and the permissions they give. */
    public Map<String, Object> me() {
        return object(get("/api/v1/auth/me"));
    }

    /** Incidents, newest first. status: "open", "closed" or null for all. */
    public List<Object> incidents(String status, int limit) {
        return list(get("/api/v1/incidents" + query("status", status == null ? "" : status, "limit", limit)));
    }

    /** One incident with its detections, the explanation and {@code signature_valid}. */
    public Map<String, Object> incident(String id) {
        return object(get("/api/v1/incidents/" + path(id)));
    }

    /** The incident as a signed ECS alert document; check it with {@link Signatures#verifyAlert}. */
    public Map<String, Object> signedIncidentAlert(String id) {
        return object(get("/api/v1/incidents/" + path(id) + "/alert"));
    }

    /** Detections (alerts). minScore may be null. */
    public List<Object> detections(Integer minScore, int limit) {
        return list(get("/api/v1/detections" + query("min_score", minScore, "limit", limit)));
    }

    /** Orchestrator status: pipeline, detection, incidents, LLM, integrations, agents, audit chain. */
    public Map<String, Object> orchestratorStatus() {
        return object(get("/api/v1/orchestrator/status"));
    }

    /** Endpoint agents that sent a heartbeat, with their state (ok, late, silent). */
    public List<Object> agents() {
        return list(get("/api/v1/agents"));
    }

    /** The tenant's Ed25519 public key (PEM) for {@link Signatures}. */
    public String publicKeyPem() {
        return send(request("/api/v1/keys/public").GET().build());
    }

    // ------------------------------------------------------------- assistant

    /** Asks the orchestrator. mode: "auto", "rules" or "llm". threadId may be null to start a thread. */
    public Map<String, Object> ask(String question, String threadId, String mode) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("question", question);
        if (threadId != null) {
            body.put("thread_id", threadId);
        }
        body.put("mode", mode == null ? "auto" : mode);
        return object(post("/api/v1/assistant/ask", body));
    }

    /** Suggested actions: status "proposed" (waiting for a decision), "applied", "dismissed" or "expired". */
    public List<Object> suggestions(String status) {
        return list(get("/api/v1/assistant/suggestions" + query("status", status)));
    }

    /**
     * Applies a suggestion. ALA snapshots what will change, applies it, and records a signed change that can
     * be rolled back. Read the suggestion's {@code reason} (why, pros, cons, exact change) first.
     */
    public Map<String, Object> applySuggestion(String suggestionId, Ack ack, String note) {
        requireAck(ack);
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("acknowledged", true);
        body.put("note", note == null ? "" : note);
        return object(post("/api/v1/assistant/suggestions/" + path(suggestionId) + "/apply", body));
    }

    public Map<String, Object> dismissSuggestion(String suggestionId) {
        return object(post("/api/v1/assistant/suggestions/" + path(suggestionId) + "/dismiss", Map.of()));
    }

    // ---------------------------------------------------------------- changes

    /** Recorded changes, newest first. */
    public List<Object> changes(int limit) {
        return list(get("/api/v1/changes" + query("limit", limit)));
    }

    /** One change with both snapshots, the reason and any conflicts with later changes. */
    public Map<String, Object> change(String changeId) {
        return object(get("/api/v1/changes/" + path(changeId)));
    }

    /** The forensic export: signed record, public key, audit chain check and audit entries. */
    public Map<String, Object> exportChange(String changeId) {
        return object(get("/api/v1/changes/" + path(changeId) + "/export"));
    }

    /** Rolls a change back to its "before" snapshot (recorded as a change itself). 409 on a conflict. */
    public Map<String, Object> rollback(String changeId, Ack ack, String reason) {
        requireAck(ack);
        if (reason == null || reason.strip().length() < 3) {
            throw new IllegalArgumentException("give a reason for the rollback (at least 3 characters)");
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("acknowledged", true);
        body.put("reason", reason.strip());
        return object(post("/api/v1/changes/" + path(changeId) + "/rollback", body));
    }

    private static void requireAck(Ack ack) {
        if (ack != Ack.I_READ_THE_REASON_PROS_AND_CONS) {
            throw new IllegalArgumentException("ALA changes nothing without the acknowledgement");
        }
    }

    // ----------------------------------------------------------------- ingest

    /**
     * Sends raw log lines of one type ("syslog", "auth.log", "suricata_eve", "windows_json", ...).
     * Returns ALA's totals: accepted, events, failed (kept in quarantine) and detections.
     */
    public Map<String, Object> ingestLines(String sourceType, String source, List<String> lines) {
        return ingest(sourceType, source, new ArrayList<Object>(lines));
    }

    /** Sends already-normalised ECS documents. */
    public Map<String, Object> ingestEcs(String source, List<Map<String, Object>> docs) {
        return ingest("ecs", source, new ArrayList<Object>(docs));
    }

    private Map<String, Object> ingest(String type, String source, List<Object> items) {
        if (!type.matches("[a-z0-9][a-z0-9_:.]{0,39}")) {
            throw new IllegalArgumentException("bad source type: " + type);
        }
        byte[] body;
        try (ByteArrayOutputStream buf = new ByteArrayOutputStream()) {
            try (GZIPOutputStream gz = new GZIPOutputStream(buf)) {
                gz.write(Json.write(items).getBytes(StandardCharsets.UTF_8)); // a JSON array, never text lines
            }
            body = buf.toByteArray();
        } catch (IOException e) {
            throw new AlaException("cannot compress the batch", e);
        }
        HttpRequest req = request("/api/v1/ingest/" + path(type) + query("source", source))
                .header("Content-Type", "application/json")
                .header("Content-Encoding", "gzip")
                .POST(HttpRequest.BodyPublishers.ofByteArray(body))
                .build();
        return object(send(req));
    }

    // ------------------------------------------------------------------ live

    /** One server-sent event: "detection", "incident" or "status", with JSON data. */
    public record Event(String type, String data) {
        public Map<String, Object> json() {
            return Json.parseObject(data);
        }
    }

    /** A running {@link #stream} subscription. */
    public interface Subscription extends AutoCloseable {
        @Override
        void close();
    }

    /**
     * Follows {@code GET /api/v1/stream} on a background thread and reconnects when the server ends it.
     * onEvent is called for every event; onError (may be null) for connection failures.
     */
    public Subscription stream(Consumer<Event> onEvent, Consumer<Exception> onError) {
        AtomicBoolean stop = new AtomicBoolean();
        Thread t = Thread.ofVirtual().name("ala-stream").start(() -> {
            long retry = 5000;
            while (!stop.get()) {
                try {
                    HttpRequest req = HttpRequest.newBuilder(URI.create(base + "/api/v1/stream"))
                            .header("Authorization", "Bearer " + token)
                            .header("Accept", "text/event-stream")
                            .header("User-Agent", userAgent)
                            .GET().build();
                    HttpResponse<InputStream> resp = http.send(req, HttpResponse.BodyHandlers.ofInputStream());
                    if (resp.statusCode() != 200) {
                        resp.body().close();
                        throw new AlaException(resp.statusCode(), "the stream was refused", null);
                    }
                    try (BufferedReader r = new BufferedReader(new InputStreamReader(resp.body(), StandardCharsets.UTF_8))) {
                        retry = readEvents(r, onEvent, stop, retry);
                    }
                } catch (InterruptedException e) {
                    return;
                } catch (Exception e) {
                    if (stop.get()) {
                        return;
                    }
                    if (onError != null) {
                        onError.accept(e);
                    }
                }
                try {
                    Thread.sleep(retry);
                } catch (InterruptedException e) {
                    return;
                }
            }
        });
        return () -> {
            stop.set(true);
            t.interrupt();
        };
    }

    /** Parses text/event-stream; returns the last "retry:" value. */
    static long readEvents(BufferedReader r, Consumer<Event> onEvent, AtomicBoolean stop, long retry)
            throws IOException {
        String type = "message";
        StringBuilder data = new StringBuilder();
        String line;
        while (!stop.get() && (line = r.readLine()) != null) {
            if (line.isEmpty()) {
                if (!data.isEmpty()) {
                    onEvent.accept(new Event(type, data.toString()));
                }
                type = "message";
                data.setLength(0);
            } else if (line.startsWith(":")) {
                continue; // keepalive comment
            } else {
                int c = line.indexOf(':');
                String field = c < 0 ? line : line.substring(0, c);
                String value = c < 0 ? "" : line.substring(c + 1).replaceFirst("^ ", "");
                switch (field) {
                    case "event" -> type = value;
                    case "data" -> data.append(data.isEmpty() ? "" : "\n").append(value);
                    case "retry" -> {
                        try {
                            retry = Math.max(1000, Long.parseLong(value.strip()));
                        } catch (NumberFormatException ignored) {
                            // keep the previous value
                        }
                    }
                    default -> { }
                }
            }
        }
        return retry;
    }

    // ------------------------------------------------------------------- HTTP

    private HttpRequest.Builder request(String pathAndQuery) {
        return HttpRequest.newBuilder(URI.create(base + pathAndQuery))
                .timeout(timeout)
                .header("Authorization", "Bearer " + token)
                .header("Accept", "application/json")
                .header("User-Agent", userAgent);
    }

    private String get(String pathAndQuery) {
        return send(request(pathAndQuery).GET().build());
    }

    private String post(String pathAndQuery, Object body) {
        return send(request(pathAndQuery)
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(Json.write(body), StandardCharsets.UTF_8))
                .build());
    }

    private String send(HttpRequest req) {
        HttpResponse<String> resp;
        try {
            resp = http.send(req, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
        } catch (IOException e) {
            throw new AlaException("cannot reach ALA at " + base + ": " + e.getMessage(), e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new AlaException("interrupted", e);
        }
        int s = resp.statusCode();
        if (s >= 200 && s < 300) {
            return resp.body();
        }
        Object detail = null;
        String msg = resp.body() == null ? "" : resp.body();
        try {
            Object parsed = Json.parse(msg);
            if (parsed instanceof Map<?, ?> m && m.containsKey("detail")) {
                detail = m.get("detail");
                msg = detail instanceof Map<?, ?> d && d.get("message") instanceof String dm ? dm : String.valueOf(detail);
            }
        } catch (IllegalArgumentException notJson) {
            // keep the raw text
        }
        if (s >= 300 && s < 400) {
            msg = "redirect refused (the token is never sent to another URL); check the base URL";
        }
        if (msg.length() > 500) {
            msg = msg.substring(0, 500) + "...";
        }
        throw new AlaException(s, msg, detail);
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> object(String body) {
        Object v = Json.parse(body);
        if (v instanceof Map<?, ?>) {
            return (Map<String, Object>) v;
        }
        throw new AlaException(200, "expected a JSON object from ALA", null);
    }

    @SuppressWarnings("unchecked")
    private static List<Object> list(String body) {
        Object v = Json.parse(body);
        if (v instanceof List<?>) {
            return (List<Object>) v;
        }
        throw new AlaException(200, "expected a JSON array from ALA", null);
    }

    private static String path(String segment) {
        if (segment == null || segment.isEmpty() || segment.contains("/") || segment.equals("..")) {
            throw new IllegalArgumentException("bad id: " + segment);
        }
        return URLEncoder.encode(segment, StandardCharsets.UTF_8).replace("+", "%20");
    }

    private static String query(Object... kv) {
        StringJoiner j = new StringJoiner("&", "?", "");
        j.setEmptyValue("");
        for (int i = 0; i + 1 < kv.length; i += 2) {
            if (kv[i + 1] == null) {
                continue;
            }
            j.add(kv[i] + "=" + URLEncoder.encode(String.valueOf(kv[i + 1]), StandardCharsets.UTF_8));
        }
        return j.toString();
    }
}
