package ala.sdk;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.time.Clock;
import java.time.Duration;
import java.util.HexFormat;
import java.util.Iterator;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * Checks the HMAC on ALA webhook requests before trusting them.
 *
 * <p>ALA sends {@code X-ALA-Timestamp: <unix seconds>} and {@code X-ALA-Signature: sha256=<hex>}, where the hex
 * is HMAC-SHA256(secret, timestamp + "." + body). This class checks the MAC in constant time, refuses
 * timestamps outside the tolerance (default 5 minutes) and refuses a signature it has already accepted
 * (replay), so a captured request cannot be sent again.
 */
public final class WebhookVerifier {
    /** Why a webhook request was refused. */
    public static final class Rejected extends Exception {
        private static final long serialVersionUID = 1L;

        Rejected(String message) {
            super(message);
        }
    }

    private final byte[] secret;
    private final Duration tolerance;
    private final Clock clock;
    private final Map<String, Long> seen = new ConcurrentHashMap<>();

    public WebhookVerifier(byte[] secret) {
        this(secret, Duration.ofMinutes(5), Clock.systemUTC());
    }

    public WebhookVerifier(byte[] secret, Duration tolerance, Clock clock) {
        if (secret == null || secret.length < 16) {
            throw new IllegalArgumentException("use a webhook secret of at least 16 bytes");
        }
        this.secret = secret.clone();
        this.tolerance = tolerance;
        this.clock = clock;
    }

    /** Throws {@link Rejected} unless the request is authentic, fresh and not a replay. */
    public void verify(String timestamp, String signature, byte[] body) throws Rejected {
        if (timestamp == null || signature == null) {
            throw new Rejected("missing X-ALA-Timestamp or X-ALA-Signature");
        }
        long ts;
        try {
            ts = Long.parseLong(timestamp.trim());
        } catch (NumberFormatException e) {
            throw new Rejected("bad X-ALA-Timestamp");
        }
        long now = clock.instant().getEpochSecond();
        if (Math.abs(now - ts) > tolerance.toSeconds()) {
            throw new Rejected("timestamp outside the allowed window (clock skew or a replay)");
        }
        String sig = signature.trim();
        if (!sig.startsWith("sha256=")) {
            throw new Rejected("unsupported signature scheme");
        }
        byte[] given;
        try {
            given = HexFormat.of().parseHex(sig.substring(7));
        } catch (IllegalArgumentException e) {
            throw new Rejected("bad signature encoding");
        }
        if (!MessageDigest.isEqual(given, mac(timestamp.trim(), body))) {
            throw new Rejected("signature does not match (wrong secret or a changed body)");
        }
        purge(now);
        if (seen.putIfAbsent(sig, ts) != null) {
            throw new Rejected("this request was already received (replay)");
        }
    }

    /** True if {@link #verify} accepts the request. */
    public boolean isValid(String timestamp, String signature, byte[] body) {
        try {
            verify(timestamp, signature, body);
            return true;
        } catch (Rejected e) {
            return false;
        }
    }

    /** The signature header value ALA would send (useful for tests). */
    public String sign(String timestamp, byte[] body) {
        return "sha256=" + HexFormat.of().formatHex(mac(timestamp, body));
    }

    private byte[] mac(String timestamp, byte[] body) {
        try {
            Mac m = Mac.getInstance("HmacSHA256");
            m.init(new SecretKeySpec(secret, "HmacSHA256"));
            m.update(timestamp.getBytes(StandardCharsets.US_ASCII));
            m.update((byte) '.');
            m.update(body);
            return m.doFinal();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    private void purge(long now) {
        for (Iterator<Map.Entry<String, Long>> it = seen.entrySet().iterator(); it.hasNext(); ) {
            if (Math.abs(now - it.next().getValue()) > tolerance.toSeconds()) {
                it.remove();
            }
        }
    }
}
