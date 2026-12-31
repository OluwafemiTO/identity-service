
package dev.femi.identity.password;

import java.security.SecureRandom;
import java.text.Normalizer;
import java.util.Base64;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.springframework.security.crypto.argon2.Argon2PasswordEncoder;

public final class Argon2PasswordHasher implements PasswordHasher {

    private static final Pattern ARGON2_PARAMETERS = Pattern.compile(
            "^\\$argon2id\\$v=19\\$m=(\\d+),t=(\\d+),p=(\\d+)\\$.*$"
    );

    private final Argon2PasswordEncoder encoder;
    private final HashConcurrencyLimiter limiter;

    private final int memory;
    private final int iterations;
    private final int parallelism;

    private final String dummyHash;

    public Argon2PasswordHasher(
            int memory,
            int iterations,
            int parallelism,
            int saltLength,
            int hashLength,
            HashConcurrencyLimiter limiter
    ) {
        this.memory = memory;
        this.iterations = iterations;
        this.parallelism = parallelism;
        this.limiter = limiter;

        this.encoder = new Argon2PasswordEncoder(
                saltLength,
                hashLength,
                parallelism,
                memory,
                iterations
        );

        byte[] randomBytes = new byte[32];
        new SecureRandom().nextBytes(randomBytes);

        String dummyPassword = Base64.getEncoder()
                .encodeToString(randomBytes);

        this.dummyHash = encoder.encode(normalize(dummyPassword));
    }

    @Override
    public String hash(String password) {
        return limiter.execute(
                () -> encoder.encode(normalize(password))
        );
    }

    @Override
    public boolean verify(String password, String storedHash) {
        if (storedHash == null || storedHash.isBlank()) {
            return false;
        }

        try {
            return limiter.execute(
                    () -> encoder.matches(normalize(password), storedHash)
            );
        } catch (IllegalArgumentException exception) {
            return false;
        }
    }

    @Override
    public boolean needsRehash(String storedHash) {
        if (storedHash == null) {
            return true;
        }

        Matcher matcher = ARGON2_PARAMETERS.matcher(storedHash);

        if (!matcher.matches()) {
            return true;
        }

        int storedMemory = Integer.parseInt(matcher.group(1));
        int storedIterations = Integer.parseInt(matcher.group(2));
        int storedParallelism = Integer.parseInt(matcher.group(3));

        return storedMemory != memory
                || storedIterations != iterations
                || storedParallelism != parallelism;
    }

    @Override
    public void burnVerify(String password) {
        limiter.execute(
                () -> encoder.matches(normalize(password), dummyHash)
        );
    }

    private static String normalize(String password) {
        if (password == null) {
            throw new IllegalArgumentException("Password must not be null");
        }

        return Normalizer.normalize(password, Normalizer.Form.NFKC);
    }
}
