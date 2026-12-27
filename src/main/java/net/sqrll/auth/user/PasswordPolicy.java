package net.sqrll.auth.user;

import org.springframework.boot.context.properties.ConfigurationProperties;

/** The one password rule, used when choosing a password and when logging in. */
@ConfigurationProperties("app.password")
public record PasswordPolicy(int minLength, int maxLength) {
    // Every password sent is hashed, also for a request that is not signed in: the longer, the more work
    private static final int LONGEST = 255;

    public PasswordPolicy {
        if (minLength < 1 || maxLength < minLength || maxLength > LONGEST) {
            throw new IllegalArgumentException(
                    "app.password: min-length must be 1 or more, and max-length not below it and not above " + LONGEST);
        }
    }

    public boolean isAllowed(String password) {
        return password.length() >= minLength && password.length() <= maxLength;
    }
}
