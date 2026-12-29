package net.sqrll.auth.signin;

import net.sqrll.auth.security.RateLimiter;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Component;

import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import java.util.function.Consumer;
import java.util.regex.Pattern;

/**
 * Tokens of signed-in users. Redis holds only hashes of them, so a copy of Redis signs nobody in.
 * <p>
 * Each token belongs to a session, which starts when the user signs in. Redis keeps:
 * the session ("user id, start, generation"), each token ("end", or REPLACED), and a mark for each replaced token.
 * A token works only while its session is there, so removing the session ends all its tokens at once.
 */
@Component
public class TokenStore {
    // A token starts with the id of its session, so one call can read the token and its session
    // 22 random characters out of 64: 2^132 possible ids, about 5.4 * 10^39
    private static final int SESSION_ID_LENGTH = 22;
    private static final String REPLACED = "replaced";

    /** A new token and how long it works. */
    public record Token(String value, Duration lifetime) { }

    /** The user of a token. Generation: the one of the account when the user signed in. Ending: the token should be replaced now. */
    public record Session(UUID userId, int generation, boolean ending) { }

    private record Keys(String token, String session, String replacedMark) { }

    private final StringRedisTemplate redis;
    private final TokenProperties properties;
    private final SecureRandom random = new SecureRandom();
    private final Pattern format;

    public TokenStore(StringRedisTemplate redis, TokenProperties properties) {
        this.redis = redis;
        this.properties = properties;
        this.format = Pattern.compile("[A-Za-z0-9_-]{" + properties.length() + "}");
    }

    /**
     * Starts a session: its tokens can be replaced until the session lifetime is over.
     *
     * @param generation the session generation of the account now; the session counts only while the account keeps it
     */
    public Token create(UUID userId, int generation) {
        String sessionId = randomText(SESSION_ID_LENGTH);
        long start = Instant.now().getEpochSecond();
        redis.opsForValue().set(sessionKey(sessionId), userId + " " + start + " " + generation, properties.sessionLifetime());
        return store(sessionId, start).orElseThrow();
    }

    public Optional<Session> find(String token) {
        return find(token, userId -> { });
    }

    /** As above; whenCopied gets the user of a session this ends because a copy of its token was used, once. */
    public Optional<Session> find(String token, Consumer<UUID> whenCopied) {
        Keys keys = keys(token);
        if (keys == null) {
            return Optional.empty();
        }

        List<String> stored = redis.opsForValue().multiGet(List.of(keys.token(), keys.session(), keys.replacedMark()));
        String end = stored.get(0);
        String session = stored.get(1);
        if (session == null) {
            return Optional.empty();
        }
        if (end == null) {
            // Used after its extra time: someone holds a copy of the token, so the session ends for everyone
            // Only the request that removes the session tells, so copies used at once tell once
            if (stored.get(2) != null && Boolean.TRUE.equals(redis.delete(keys.session()))) {
                whenCopied.accept(UUID.fromString(session.split(" ", -1)[0]));
            }
            return Optional.empty();
        }

        String[] fields = session.split(" ", -1);
        UUID userId = UUID.fromString(fields[0]);
        int generation = Integer.parseInt(fields[2]);
        if (end.equals(REPLACED)) {
            return Optional.of(new Session(userId, generation, false));
        }

        long secondsLeft = Long.parseLong(end) - Instant.now().getEpochSecond();
        // The margin: a token that ends with the session must not be replaced, however the times round
        boolean ending = secondsLeft < properties.lifetime().toSeconds() / 2
                && secondsLeft + properties.replacedLifetime().toSeconds() < lifetimeFrom(Long.parseLong(fields[1]));
        return Optional.of(new Session(userId, generation, ending));
    }

    /** A new token of the same session. The given one works a little longer. Empty when it was replaced before. */
    public Optional<Token> replace(String token) {
        Keys keys = keys(token);
        if (keys == null) {
            return Optional.empty();
        }

        List<String> stored = redis.opsForValue().multiGet(List.of(keys.token(), keys.session()));
        String end = stored.get(0);
        String session = stored.get(1);
        if (end == null || session == null || end.equals(REPLACED)) {
            return Optional.empty();
        }

        // Asked from Redis: the clock of this instance may differ from the one that stored the end
        Long left = redis.getExpire(keys.token());
        if (left == null || left <= 0) {
            return Optional.empty();
        }

        // Stored first: if this stops halfway, the old token still works
        Optional<Token> replacement = store(token.substring(0, SESSION_ID_LENGTH), sessionStart(session));
        if (replacement.isEmpty()) {
            return Optional.empty();
        }

        // Kept a full token lifetime, also for a token replaced in its last seconds: a copy used later is still noticed.
        // Stored before the token is marked: if this stops halfway, a copy is still noticed
        redis.opsForValue().set(keys.replacedMark(), "", properties.lifetime());
        // Never longer than the token had left
        Duration workingFor = Duration.ofSeconds(Math.min(properties.replacedLifetime().toSeconds(), left));
        // Only the request that still sees the unreplaced value replaces the token; the others keep using it
        Boolean marked = redis.opsForValue().set(keys.token(), REPLACED, spec -> spec.ifEquals().value(end).expire(workingFor));
        if (!Boolean.TRUE.equals(marked)) {
            redis.delete(keys(replacement.get().value()).token());
            return Optional.empty();
        }
        return replacement;
    }

    /** A name of the token's session that is no secret: it tells whether the session still runs, and signs nobody in. */
    public Optional<String> sessionName(String token) {
        return Optional.ofNullable(keys(token)).map(Keys::session);
    }

    /** Whether the session of that name was not ended, by a log-out or by its lifetime. */
    public boolean isRunning(String sessionName) {
        return Boolean.TRUE.equals(redis.hasKey(sessionName));
    }

    /** Ends the session of the token: none of its tokens works any more. */
    public void endSession(String token) {
        Keys keys = keys(token);
        if (keys != null) {
            redis.delete(keys.session());
        }
    }

    private Optional<Token> store(String sessionId, long sessionStart) {
        long lifetime = lifetimeFrom(sessionStart);
        if (lifetime <= 0) {
            return Optional.empty();
        }

        String token = sessionId + randomText(properties.length() - SESSION_ID_LENGTH);
        // The end is in the value, so finding a token is one call
        long end = Instant.now().getEpochSecond() + lifetime;
        redis.opsForValue().set(keys(token).token(), String.valueOf(end), Duration.ofSeconds(lifetime));
        return Optional.of(new Token(token, Duration.ofSeconds(lifetime)));
    }

    // In seconds: the lifetime of a token, or less when the session ends earlier
    private long lifetimeFrom(long sessionStart) {
        long sessionLeft = sessionStart + properties.sessionLifetime().toSeconds() - Instant.now().getEpochSecond();
        return Math.min(properties.lifetime().toSeconds(), sessionLeft);
    }

    private static long sessionStart(String session) {
        return Long.parseLong(session.split(" ", -1)[1]);
    }

    private String randomText(int length) {
        byte[] bytes = new byte[(length * 3 + 3) / 4];
        random.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes).substring(0, length);
    }

    // Null for a value that cannot be a token, so it is never hashed or looked up
    private Keys keys(String token) {
        if (token == null || !format.matcher(token).matches()) {
            return null;
        }
        String hash = RateLimiter.sha256Hex(token);
        return new Keys("token:" + hash, sessionKey(token.substring(0, SESSION_ID_LENGTH)), "replaced-token:" + hash);
    }

    private static String sessionKey(String sessionId) {
        return "session:" + RateLimiter.sha256Hex(sessionId);
    }
}
