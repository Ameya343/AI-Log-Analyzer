package ala.sdk;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Map;

/**
 * Checks ALA's Ed25519 signatures offline, so a receiving system can prove an alert or incident came from
 * ALA unchanged. Signatures look like {@code ed25519:<key id>:<base64url signature>}; the key id is the first
 * 16 hex digits of SHA-256 over the raw 32-byte public key. Get the tenant key from
 * {@code GET /api/v1/keys/public} ({@link AlaClient#publicKeyPem()}) and keep it with your evidence.
 */
public final class Signatures {
    private Signatures() {}

    /** Reads a PEM "PUBLIC KEY" (SubjectPublicKeyInfo) Ed25519 key. */
    public static PublicKey publicKeyFromPem(String pem) {
        String b64 = pem.replace("-----BEGIN PUBLIC KEY-----", "").replace("-----END PUBLIC KEY-----", "")
                .replaceAll("\\s", "");
        try {
            return KeyFactory.getInstance("Ed25519").generatePublic(new X509EncodedKeySpec(Base64.getDecoder().decode(b64)));
        } catch (GeneralSecurityException | IllegalArgumentException e) {
            throw new IllegalArgumentException("not an Ed25519 public key in PEM form", e);
        }
    }

    /** The key id ALA puts in its signatures. */
    public static String keyId(PublicKey key) {
        byte[] spki = key.getEncoded();
        byte[] raw = Arrays.copyOfRange(spki, spki.length - 32, spki.length); // the 12-byte SPKI prefix + raw key
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(raw)).substring(0, 16);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    /** Verifies a signature over exact bytes. False for a wrong key id, a malformed or a bad signature. */
    public static boolean verifyBytes(byte[] data, String signature, PublicKey key) {
        if (signature == null || !signature.startsWith("ed25519:")) {
            return false;
        }
        String[] parts = signature.split(":", 3);
        if (parts.length != 3 || !parts[1].equals(keyId(key))) {
            return false;
        }
        try {
            Signature v = Signature.getInstance("Ed25519");
            v.initVerify(key);
            v.update(data);
            return v.verify(Base64.getUrlDecoder().decode(parts[2]));
        } catch (GeneralSecurityException | IllegalArgumentException e) {
            return false;
        }
    }

    /**
     * Verifies a document signed as a whole (incidents, change records, reports): the signature covers the
     * canonical JSON of the document without its own {@code signature} field.
     */
    public static boolean verifyDocument(Map<String, Object> doc, String signature, PublicKey key) {
        Map<String, Object> body = Json.copy(doc);
        body.remove("signature");
        return verifyBytes(Json.canonical(body).getBytes(StandardCharsets.UTF_8), signature, key);
    }

    /**
     * Verifies an ECS alert as delivered by ALA's webhook, file or SIEM outputs: the signature is in
     * {@code ala.signature} and covers the whole alert without that field.
     */
    @SuppressWarnings("unchecked")
    public static boolean verifyAlert(Map<String, Object> alert, PublicKey key) {
        if (!(alert.get("ala") instanceof Map<?, ?> ala) || !(ala.get("signature") instanceof String sig)) {
            return false;
        }
        Map<String, Object> body = Json.copy(alert);
        ((Map<String, Object>) body.get("ala")).remove("signature");
        body.remove("signature");
        return verifyBytes(Json.canonical(body).getBytes(StandardCharsets.UTF_8), sig, key);
    }
}
