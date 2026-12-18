package net.sqrll.auth.signin;

import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;

import java.security.SecureRandom;
import java.time.Duration;
import java.util.Locale;
import java.util.Objects;

@Component
public class AuthCodeStore {
    private static final String CODE_CHARACTERS = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    private static final int CODE_LENGTH = 6;

    public enum Purpose { REGISTER, LOGIN }

    private final StringRedisTemplate redis;
    private final PasswordEncoder encoder;
    private final SecureRandom random = new SecureRandom();
    private final String dummyHash;

    public AuthCodeStore(StringRedisTemplate redis, PasswordEncoder encoder) {
        this.redis = redis;
        this.encoder = encoder;
        this.dummyHash = encoder.encode(generateCode());
    }

    /** Generates a new authentication code and stores it (For 10 minutes). Invalidates previous if present. */
    public String generateSignInCode(Purpose purpose, String email) {
        String key = key(purpose, email);

        // Clear previous
        clear(key);

        // Generate new code and store hashed version
        String code = generateCode();
        store(key, code);

        return code;
    }

    /** Verify that mail has code and is correct. */
    public boolean verifySignInCode(Purpose purpose, String email, String code) {
        String key = key(purpose, email);

        // Get hashed code from Redis
        String hashed = redis.opsForValue().get(key);

        // Always one hash match, so timing does not show whether a code is stored
        boolean hashMatches = encoder.matches(code.toUpperCase(Locale.ROOT), hashed != null ? hashed : dummyHash);
        boolean matches = hashed != null && hashMatches;
        if (matches) {
            clear(key);
        }

        return matches;
    }

    private String generateCode() {
        StringBuilder code = new StringBuilder(CODE_LENGTH);
        for (int i = 0; i < CODE_LENGTH; i++) {
            code.append(CODE_CHARACTERS.charAt(random.nextInt(CODE_CHARACTERS.length())));
        }
        return code.toString();
    }

    // One key per purpose, so a registration code and a login code of one email do not replace each other
    private static String key(Purpose purpose, String email) {
        return "code:" + purpose.name().toLowerCase(Locale.ROOT) + ":" + email;
    }

    private void clear(String key) {
        redis.delete(key);
    }

    private void store(String key, String code) {
        String hashed = Objects.requireNonNull(encoder.encode(code));
        redis.opsForValue().set(key, hashed, Duration.ofMinutes(10));
    }

}
