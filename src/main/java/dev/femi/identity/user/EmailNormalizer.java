package dev.femi.identity.user;

import dev.femi.identity.common.ApiException;
import dev.femi.identity.common.ErrorCode;

import java.util.Locale;

public final class EmailNormalizer {

    private EmailNormalizer() {
    }

    public static String normalize(String email) {
        if (email == null) {
            throw new ApiException(ErrorCode.VALIDATION_FAILED);
        }

        String normalized = email.strip().toLowerCase(Locale.ROOT);

        if (normalized.isEmpty() || normalized.length() > 254) {
            throw new ApiException(ErrorCode.VALIDATION_FAILED);
        }

        int atCount = 0;

        for (int i = 0; i < normalized.length(); i++) {
            char c = normalized.charAt(i);

            // Printable ASCII only; also excludes whitespace.
            if (c < 0x21 || c > 0x7E) {
                throw new ApiException(ErrorCode.VALIDATION_FAILED);
            }

            if (c == '@') {
                atCount++;
            }
        }

        if (atCount != 1) {
            throw new ApiException(ErrorCode.VALIDATION_FAILED);
        }

        int atIndex = normalized.indexOf('@');

        if (atIndex == 0 || atIndex == normalized.length() - 1) {
            throw new ApiException(ErrorCode.VALIDATION_FAILED);
        }

        return normalized;
    }
}