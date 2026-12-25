package ala.sdk;

import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.InputStream;
import java.io.PrintStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.PublicKey;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;

/**
 * Command line for the SDK. Every command prints JSON on stdout.
 *
 * <pre>
 * java -jar ala-sdk.jar status     --url URL                  (token from ALA_TOKEN)
 * java -jar ala-sdk.jar incidents  --url URL [--status open|closed|all] [--limit N]
 * java -jar ala-sdk.jar signed-incident --url URL INCIDENT_ID
 * java -jar ala-sdk.jar agents     --url URL
 * java -jar ala-sdk.jar suggestions --url URL [--status proposed|applied|dismissed|expired]
 * java -jar ala-sdk.jar ask        --url URL [--mode auto|rules|llm] QUESTION...
 * java -jar ala-sdk.jar ingest     --url URL --type TYPE --source NAME FILE
 * java -jar ala-sdk.jar public-key --url URL
 * java -jar ala-sdk.jar verify-alerts --key PUBLIC.pem FILE      (NDJSON alerts or {"alerts": [...]})
 * java -jar ala-sdk.jar webhook-receiver --port N --secret-file F --key PUBLIC.pem [--max N]
 * </pre>
 */
public final class Cli {
    private Cli() {}

    public static void main(String[] args) {
        System.exit(run(args, System.out, System.err));
    }

    static int run(String[] argv, PrintStream out, PrintStream err) {
        Deque<String> args = new ArrayDeque<>(List.of(argv));
        if (args.isEmpty() || args.peek().equals("--help")) {
            err.println("commands: status incidents signed-incident agents suggestions ask ingest public-key "
                    + "verify-alerts webhook-receiver version");
            return 2;
        }
        String cmd = args.pop();
        Map<String, String> opt = new LinkedHashMap<>();
        List<String> rest = new ArrayList<>();
        while (!args.isEmpty()) {
            String a = args.pop();
            if (a.startsWith("--") && !args.isEmpty()) {
                opt.put(a.substring(2), args.pop());
            } else {
                rest.add(a);
            }
        }
        try {
            return switch (cmd) {
                case "version" -> {
                    out.println(Json.write(Map.of("ala-sdk-java", Version.VERSION)));
                    yield 0;
                }
                case "status" -> withClient(opt, c -> c.orchestratorStatus(), out);
                case "incidents" -> withClient(opt, c -> {
                    String st = opt.getOrDefault("status", "open");
                    return c.incidents(st.equals("all") ? null : st, Integer.parseInt(opt.getOrDefault("limit", "50")));
                }, out);
                case "signed-incident" -> withClient(opt, c -> c.signedIncidentAlert(rest.getFirst()), out);
                case "agents" -> withClient(opt, AlaClient::agents, out);
                case "suggestions" -> withClient(opt, c -> c.suggestions(opt.getOrDefault("status", "proposed")), out);
                case "ask" -> withClient(opt, c -> c.ask(String.join(" ", rest), opt.get("thread"),
                        opt.getOrDefault("mode", "auto")), out);
                case "ingest" -> withClient(opt, c -> {
                    List<String> lines = Files.readAllLines(Path.of(rest.getFirst()), StandardCharsets.UTF_8)
                            .stream().filter(l -> !l.isBlank()).toList();
                    return c.ingestLines(need(opt, "type"), opt.getOrDefault("source", "java-sdk"), lines);
                }, out);
                case "public-key" -> withClient(opt, c -> Map.of("public_key_pem", c.publicKeyPem()), out);
                case "verify-alerts" -> verifyAlerts(opt, rest, out);
                case "webhook-receiver" -> webhookReceiver(opt, out);
                default -> {
                    err.println("unknown command " + cmd);
                    yield 2;
                }
            };
        } catch (AlaException e) {
            err.println(Json.write(Map.of("error", e.getMessage(), "status", e.status())));
            return 1;
        } catch (IllegalArgumentException | IOException e) {
            err.println(Json.write(Map.of("error", String.valueOf(e.getMessage()))));
            return 2;
        }
    }

    interface Call {
        Object apply(AlaClient c) throws IOException;
    }

    private static int withClient(Map<String, String> opt, Call call, PrintStream out) throws IOException {
        AlaClient.Builder b = AlaClient.builder(need(opt, "url"));
        if (opt.containsKey("token-file")) {
            b.tokenFile(Path.of(opt.get("token-file")));
        } else {
            b.tokenFromEnv("ALA_TOKEN");
        }
        if (opt.containsKey("ca-file")) {
            b.pinnedCa(Path.of(opt.get("ca-file")));
        }
        try (AlaClient c = b.build()) {
            out.println(Json.write(call.apply(c)));
        }
        return 0;
    }

    private static String need(Map<String, String> opt, String k) {
        String v = opt.get(k);
        if (v == null) {
            throw new IllegalArgumentException("--" + k + " is required");
        }
        return v;
    }

    @SuppressWarnings("unchecked")
    static List<Map<String, Object>> alertsIn(String text) {
        List<Map<String, Object>> out = new ArrayList<>();
        String t = text.strip();
        if (t.startsWith("{\"alerts\"") || (t.startsWith("{") && !t.contains("\n"))) {
            Map<String, Object> doc = Json.parseObject(t);
            if (doc.get("alerts") instanceof List<?> l) {
                l.forEach(x -> out.add((Map<String, Object>) x));
                return out;
            }
            out.add(doc);
            return out;
        }
        for (String line : t.split("\n")) {
            if (!line.isBlank()) {
                out.add(Json.parseObject(line));
            }
        }
        return out;
    }

    private static int verifyAlerts(Map<String, String> opt, List<String> files, PrintStream out) throws IOException {
        PublicKey key = Signatures.publicKeyFromPem(Files.readString(Path.of(need(opt, "key"))));
        int valid = 0;
        List<Object> results = new ArrayList<>();
        for (String f : files) {
            for (Map<String, Object> a : alertsIn(Files.readString(Path.of(f), StandardCharsets.UTF_8))) {
                boolean ok = Signatures.verifyAlert(a, key);
                valid += ok ? 1 : 0;
                Object id = a.get("event") instanceof Map<?, ?> ev ? ev.get("id") : null;
                results.add(Map.of("id", String.valueOf(id), "valid", ok));
            }
        }
        out.println(Json.write(Map.of("key_id", Signatures.keyId(key), "valid", valid,
                "invalid", results.size() - valid, "results", results)));
        return valid == results.size() ? 0 : 1;
    }

    /** A minimal receiver: checks the HMAC, then every alert signature, and prints one JSON line per request. */
    private static int webhookReceiver(Map<String, String> opt, PrintStream out) throws IOException {
        byte[] secret = Files.readString(Path.of(need(opt, "secret-file")), StandardCharsets.UTF_8).strip()
                .getBytes(StandardCharsets.UTF_8);
        WebhookVerifier hmac = new WebhookVerifier(secret);
        PublicKey key = Signatures.publicKeyFromPem(Files.readString(Path.of(need(opt, "key"))));
        int max = Integer.parseInt(opt.getOrDefault("max", "0"));
        CountDownLatch done = new CountDownLatch(max > 0 ? max : 1);
        HttpServer server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(),
                Integer.parseInt(need(opt, "port"))), 16);
        server.setExecutor(Executors.newVirtualThreadPerTaskExecutor());
        server.createContext("/", ex -> {
            int code;
            Map<String, Object> rec = new LinkedHashMap<>();
            try (InputStream in = ex.getRequestBody()) {
                byte[] body = in.readNBytes(16 << 20);
                try {
                    hmac.verify(ex.getRequestHeaders().getFirst("X-ALA-Timestamp"),
                            ex.getRequestHeaders().getFirst("X-ALA-Signature"), body);
                    rec.put("hmac", true);
                    List<Map<String, Object>> alerts = alertsIn(new String(body, StandardCharsets.UTF_8));
                    long ok = alerts.stream().filter(a -> Signatures.verifyAlert(a, key)).count();
                    rec.put("alerts", alerts.size());
                    rec.put("signatures_valid", ok);
                    code = ok == alerts.size() ? 204 : 422;
                } catch (WebhookVerifier.Rejected e) {
                    rec.put("hmac", false);
                    rec.put("error", e.getMessage());
                    code = 401;
                } catch (IllegalArgumentException e) {
                    rec.put("error", "bad JSON: " + e.getMessage());
                    code = 400;
                }
            }
            synchronized (out) {
                out.println(Json.write(rec));
                out.flush();
            }
            ex.sendResponseHeaders(code, -1);
            ex.close();
            done.countDown();
        });
        server.start();
        synchronized (out) {
            out.println(Json.write(Map.of("listening", server.getAddress().getPort())));
            out.flush();
        }
        try {
            if (max > 0) {
                done.await();
            } else {
                new CountDownLatch(1).await();
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } finally {
            server.stop(0);
        }
        return 0;
    }
}
