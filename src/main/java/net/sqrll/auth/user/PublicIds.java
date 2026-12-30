package net.sqrll.auth.user;

import java.security.SecureRandom;

/**
 * The id others see a user by. Random, about 59 bits: it tells nothing about the account, and is never the id
 * of the account, which leaves this server only as the sub of a service's token.
 */
public final class PublicIds {
    public static final int LENGTH = 12;

    // No 0, 1, i, l, o, u: no two that look alike, so an id read aloud or copied by hand stays right
    private static final String ALPHABET = "23456789abcdefghjkmnpqrstvwxyz";
    private static final SecureRandom RANDOM = new SecureRandom();

    private PublicIds() {
    }

    /** As stored: 12 characters, no dashes. */
    public static String random() {
        StringBuilder id = new StringBuilder(LENGTH);
        for (int i = 0; i < LENGTH; i++) {
            id.append(ALPHABET.charAt(RANDOM.nextInt(ALPHABET.length())));
        }
        return id.toString();
    }

    /** As shown: k7m4-qx9t-2hwp. */
    public static String shown(String stored) {
        return stored.substring(0, 4) + "-" + stored.substring(4, 8) + "-" + stored.substring(8);
    }
}
