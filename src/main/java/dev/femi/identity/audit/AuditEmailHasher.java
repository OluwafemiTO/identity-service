package dev.femi.identity.audit;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.HexFormat;
import java.util.Locale;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

@Component
public class AuditEmailHasher {

    private static final String ALGORITHM = "HmacSHA256";
    private static final int MAX_EMAIL_LENGTH = 254;

    private final SecretKeySpec secretKey;

    public AuditEmailHasher(
            @Value("${AUDIT_HASH_KEY}") String key) {

        if (key == null || key.getBytes(StandardCharsets.UTF_8).length < 32) {
            throw new IllegalStateException(
                    "AUDIT_HASH_KEY must contain at least 32 bytes");
        }

        this.secretKey = new SecretKeySpec(
                key.getBytes(StandardCharsets.UTF_8),
                ALGORITHM);
    }

    public String hash(String email) {
        if (email == null) {
            throw new IllegalArgumentException("Email must not be null");
        }

        String normalized = email.trim().toLowerCase(Locale.ROOT);

        if (normalized.length() > MAX_EMAIL_LENGTH) {
            normalized = normalized.substring(0, MAX_EMAIL_LENGTH);
        }

        try {
            Mac mac = Mac.getInstance(ALGORITHM);
            mac.init(secretKey);

            byte[] hash = mac.doFinal(
                    normalized.getBytes(StandardCharsets.UTF_8));

            return HexFormat.of().formatHex(hash);
        } catch (GeneralSecurityException exception) {
            throw new IllegalStateException(
                    "Unable to hash audit email",
                    exception);
        }
    }
}