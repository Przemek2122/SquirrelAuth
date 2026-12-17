package net.sqrll.auth.signin;

import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;

import java.security.SecureRandom;
import java.time.Duration;

@Component
public class AuthCodeStore {
    private final StringRedisTemplate redis;
    private final PasswordEncoder encoder;
    private final SecureRandom random = new SecureRandom();

    public AuthCodeStore(StringRedisTemplate redis, PasswordEncoder encoder) {
        this.redis = redis;
        this.encoder = encoder;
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
        if (hashed == null) {
            return false;
        }

        // Compare provided code with hashed version
        boolean matches = encoder.matches(code, hashed);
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
        String hashed = encoder.encode(code);
        redis.opsForValue().set(email, hashed, Duration.ofMinutes(10));
    }

}
