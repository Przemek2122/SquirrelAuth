package net.sqrll.auth.user;

/** The one password rule, used when choosing a password and when logging in. */
public final class PasswordPolicy {

    public static final int MIN_LENGTH = 8;
    public static final int MAX_LENGTH = 256;

    private PasswordPolicy() {
    }

    public static boolean isAllowed(String password) {
        return password != null && !password.isBlank()
                && password.length() >= MIN_LENGTH && password.length() <= MAX_LENGTH;
    }
}
