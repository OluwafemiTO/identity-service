package dev.femi.identity.user;

import java.util.Locale;

import dev.femi.identity.common.ApiException;
import dev.femi.identity.common.ErrorCode;

/**
 * Normalizes and validates email addresses.
 *
 * <p>This is an allowlist, not an RFC parser. It accepts the address shapes
 * real users have and refuses everything else. Proper verification comes with
 * email confirmation.
 *
 * <p>Order matters: every character is validated BEFORE lowercasing. Some
 * non-ASCII characters lowercase into ASCII (the Kelvin sign U+212A becomes
 * "k"), so validating after lowercasing would accept input that the rules
 * were written to refuse.
 *
 * <p>The character allowlist also keeps commas, quotes and angle brackets out
 * of stored addresses, so they can never turn into extra recipients or header
 * tricks when a notification service uses them later.
 */
public final class EmailNormalizer {

    private static final int MAX_LENGTH = 254;

    /** Punctuation allowed in the part before the "@". */
    private static final String LOCAL_PART_PUNCTUATION = "._%+-";

    /** Punctuation allowed in the part after the "@". */
    private static final String DOMAIN_PUNCTUATION = ".-";

    private EmailNormalizer() {
    }

    public static String normalize(String email) {
        if (email == null) {
            throw invalid();
        }

        String trimmed = email.strip();

        if (trimmed.isEmpty() || trimmed.length() > MAX_LENGTH) {
            throw invalid();
        }

        int atIndex = -1;

        for (int i = 0; i < trimmed.length(); i++) {
            char c = trimmed.charAt(i);

            if (c == '@') {
                if (atIndex != -1) {
                    throw invalid();
                }

                atIndex = i;
                continue;
            }

            String punctuation = atIndex == -1
                    ? LOCAL_PART_PUNCTUATION
                    : DOMAIN_PUNCTUATION;

            if (!isAsciiLetterOrDigit(c) && punctuation.indexOf(c) < 0) {
                throw invalid();
            }
        }

        if (atIndex <= 0 || atIndex == trimmed.length() - 1) {
            throw invalid();
        }

        if (trimmed.contains("..")) {
            throw invalid();
        }

        String local = trimmed.substring(0, atIndex);
        String domain = trimmed.substring(atIndex + 1);

        if (local.startsWith(".") || local.endsWith(".")) {
            throw invalid();
        }

        // A mailbox needs a real domain: at least one dot, and no dot or
        // hyphen at either end.
        if (domain.indexOf('.') < 0
                || ".-".indexOf(domain.charAt(0)) >= 0
                || ".-".indexOf(domain.charAt(domain.length() - 1)) >= 0) {
            throw invalid();
        }

        return trimmed.toLowerCase(Locale.ROOT);
    }

    private static boolean isAsciiLetterOrDigit(char c) {
        return (c >= 'a' && c <= 'z')
                || (c >= 'A' && c <= 'Z')
                || (c >= '0' && c <= '9');
    }

    private static ApiException invalid() {
        return new ApiException(ErrorCode.VALIDATION_FAILED);
    }
}
