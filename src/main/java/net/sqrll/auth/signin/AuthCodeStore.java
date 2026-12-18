package net.sqrll.auth.signin;

import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;

import java.security.SecureRandom;
import java.time.Duration;
import java.util.Objects;

@Component
public class AuthCodeStore {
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
    public String generateSignInCode(String email) {
        // Clear previous
        clear(email);

        // Generate new code and store hashed version
        String code = generateCode();
        store(email, code);

        return code;
    }

    /** Verify that mail has code and is correct. */
    public boolean verifySignInCode(String email, String code) {
        // Get hashed code from Redis
        String hashed = redis.opsForValue().get(email);

        // Always one hash match, so timing does not show whether a code is stored
        boolean hashMatches = encoder.matches(code, hashed != null ? hashed : dummyHash);
        boolean matches = hashed != null && hashMatches;
        if (matches) {
            clear(email);
        }

        return matches;
    }

    private String generateCode() {
        int code = random.nextInt(1_000_000);
        return String.format("%06d", code);
    }

    private void clear(String email) {
        redis.delete(email);
    }

    private void store(String email, String code) {
        String hashed = Objects.requireNonNull(encoder.encode(code));
        redis.opsForValue().set(email, hashed, Duration.ofMinutes(10));
    }

}
