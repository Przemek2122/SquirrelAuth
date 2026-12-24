package net.sqrll.auth.signin;

import net.sqrll.auth.security.RateLimiter;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Component;

import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Optional;
import java.util.UUID;
import java.util.regex.Pattern;

/** Tokens of signed-in users. Redis holds only a hash of each token, so a copy of Redis signs nobody in. */
@Component
public class TokenStore {
    // A stored value: "<user id> <session start> <end>", then REPLACED once the token was replaced; times in seconds
    private static final int USER = 0;
    private static final int SESSION_START = 1;
    private static final int END = 2;
    private static final String REPLACED = " replaced";

    /** A new token and how long it works. */
    public record Token(String value, Duration lifetime) { }

    /** The user of a token. Ending: the token should be replaced now. */
    public record Session(UUID userId, boolean ending) { }

    private final StringRedisTemplate redis;
    private final TokenProperties properties;
    private final SecureRandom random = new SecureRandom();
    private final Pattern format;

    public TokenStore(StringRedisTemplate redis, TokenProperties properties) {
        this.redis = redis;
        this.properties = properties;
        this.format = Pattern.compile("[A-Za-z0-9_-]{" + properties.length() + "}");
    }

    /** Starts a session: its tokens can be replaced until the session lifetime is over. */
    public Token create(UUID userId) {
        return store(userId, Instant.now().getEpochSecond()).orElseThrow();
    }

    public Optional<Session> find(String token) {
        String key = key(token);
        String stored = key != null ? redis.opsForValue().get(key) : null;
        if (stored == null) {
            return Optional.empty();
        }

        UUID userId = UUID.fromString(field(stored, USER));
        if (stored.endsWith(REPLACED)) {
            return Optional.of(new Session(userId, false));
        }

        long secondsLeft = secondsLeft(stored);
        // The margin: a token that ends with the session must not be replaced, however the times round
        boolean ending = secondsLeft < properties.lifetime().toSeconds() / 2
                && secondsLeft + properties.replacedLifetime().toSeconds() < lifetimeFrom(sessionStart(stored));
        return Optional.of(new Session(userId, ending));
    }

    /** A new token of the same session. The given one works a little longer. Empty when it was replaced before. */
    public Optional<Token> replace(String token) {
        String key = key(token);
        String stored = key != null ? redis.opsForValue().get(key) : null;
        if (stored == null || stored.endsWith(REPLACED)) {
            return Optional.empty();
        }

        // Asked from Redis: the clock of this instance may differ from the one that stored the end
        Long left = redis.getExpire(key);
        if (left == null || left <= 0) {
            return Optional.empty();
        }
        // Never longer than the token had left
        long workingFor = Math.min(properties.replacedLifetime().toSeconds(), left);

        // Stored first: if this stops halfway, the old token still works
        Optional<Token> replacement = store(UUID.fromString(field(stored, USER)), sessionStart(stored));
        if (replacement.isEmpty()) {
            return Optional.empty();
        }

        // Only the request that still sees the unreplaced value replaces the token; the others keep using it
        Boolean marked = redis.opsForValue().set(key, stored + REPLACED,
                spec -> spec.ifEquals().value(stored).expire(Duration.ofSeconds(workingFor)));
        if (!Boolean.TRUE.equals(marked)) {
            redis.delete(key(replacement.get().value()));
            return Optional.empty();
        }
        return replacement;
    }

    private Optional<Token> store(UUID userId, long sessionStart) {
        long lifetime = lifetimeFrom(sessionStart);
        if (lifetime <= 0) {
            return Optional.empty();
        }

        byte[] bytes = new byte[(properties.length() * 3 + 3) / 4];
        random.nextBytes(bytes);
        String token = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes).substring(0, properties.length());

        // The end is in the value, so finding a token is one call
        long end = Instant.now().getEpochSecond() + lifetime;
        redis.opsForValue().set(key(token), userId + " " + sessionStart + " " + end, Duration.ofSeconds(lifetime));
        return Optional.of(new Token(token, Duration.ofSeconds(lifetime)));
    }

    // In seconds: the lifetime of a token, or less when the session ends earlier
    private long lifetimeFrom(long sessionStart) {
        long sessionLeft = sessionStart + properties.sessionLifetime().toSeconds() - Instant.now().getEpochSecond();
        return Math.min(properties.lifetime().toSeconds(), sessionLeft);
    }

    private static long sessionStart(String stored) {
        return Long.parseLong(field(stored, SESSION_START));
    }

    private static long secondsLeft(String stored) {
        return Long.parseLong(field(stored, END)) - Instant.now().getEpochSecond();
    }

    private static String field(String stored, int index) {
        return stored.split(" ", -1)[index];
    }

    // Null for a value that cannot be a token, so it is never hashed or looked up
    private String key(String token) {
        return token != null && format.matcher(token).matches() ? "token:" + RateLimiter.sha256Hex(token) : null;
    }

}
