package net.sqrll.auth.registration;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Component;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Optional;

/**
 * Sign-ups waiting for the person to open the emailed link and choose a password, kept in Redis so every instance
 * sees them and they expire on their own. Only a hash of the token is stored, so a copy of Redis can't be used to
 * create accounts.
 */
@Component
public class PendingRegistrations {

    private static final String KEY_PREFIX = "auth:pending-registration:";
    private static final SecureRandom RANDOM = new SecureRandom();

    private final StringRedisTemplate redis;
    private final Duration ttl;

    public PendingRegistrations(StringRedisTemplate redis,
                                @Value("${app.registration.link-ttl}") Duration ttl) {
        this.redis = redis;
        this.ttl = ttl;
    }

    /** Stores the sign-up and returns the token for the emailed link. */
    public String add(String email) {
        byte[] bytes = new byte[32];
        RANDOM.nextBytes(bytes);
        String token = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
        redis.opsForValue().set(key(token), email, ttl);
        return token;
    }

    /** The email of the sign-up for this token, if the link is still valid. */
    public Optional<String> find(String token) {
        return Optional.ofNullable(redis.opsForValue().get(key(token)));
    }

    /** Ends the link once its account exists. */
    public void remove(String token) {
        redis.delete(key(token));
    }

    private static String key(String token) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(token.getBytes(StandardCharsets.UTF_8));
            return KEY_PREFIX + HexFormat.of().formatHex(digest);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
