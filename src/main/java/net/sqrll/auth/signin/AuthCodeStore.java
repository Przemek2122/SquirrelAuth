package net.sqrll.auth.signin;

import net.sqrll.auth.security.RateLimiter;
import org.springframework.data.redis.connection.ExpirationOptions;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.types.Expiration;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.HexFormat;
import java.util.Locale;
import java.util.Objects;
import java.util.function.Consumer;
import java.util.regex.Pattern;

@Component
public class AuthCodeStore {
    public static final Duration FLOW_LIFETIME = Duration.ofMinutes(10);

    private static final String CODE_CHARACTERS = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    private static final int CODE_LENGTH = 6;
    private static final int LONG_CODE_LENGTH = 9;
    private static final int WRONG_TRIES_BEFORE_LONG_CODE = 25;
    private static final Duration WRONG_TRIES_LIFETIME = Duration.ofDays(1);
    private static final int MAX_TRIES = 5;
    private static final int FLOW_ID_BYTES = 16;
    private static final Pattern FLOW_ID = Pattern.compile("[0-9a-f]{" + FLOW_ID_BYTES * 2 + "}");
    private static final Duration TRIES_OUTLIVE_FLOW = Duration.ofMinutes(1);
    private static final ExpirationOptions ONLY_WITHOUT_EXPIRY = ExpirationOptions.builder().nx().build();

    public enum Purpose { REGISTER, LOGIN, RESET }

    /** One try to sign in, register or reset a password: the id goes to the browser, the code to the mailbox. */
    public record Flow(String id, String code) { }

    /** What is stored for a flow, as one line. The email is last: of the three, only it can have a space in it. */
    private record StoredFlow(String codeHash, String sessionGeneration, String email) {
        String line() {
            return codeHash + " " + sessionGeneration + " " + email;
        }

        // A flow of an older version has no generation: read as no flow, it ends by its expiry
        static StoredFlow parse(String line) {
            String[] parts = line != null ? line.split(" ", 3) : new String[0];
            return parts.length == 3 && parts[1].matches("\\d+") ? new StoredFlow(parts[0], parts[1], parts[2]) : null;
        }

        // The email is compared in constant time, so the answer time does not show how much of it was right
        boolean isOf(String email, int sessionGeneration) {
            return MessageDigest.isEqual(this.email.getBytes(StandardCharsets.UTF_8), email.getBytes(StandardCharsets.UTF_8))
                    && this.sessionGeneration.equals(String.valueOf(sessionGeneration));
        }
    }

    private final StringRedisTemplate redis;
    private final PasswordEncoder encoder;
    private final SecureRandom random = new SecureRandom();
    private final String dummyHash;

    public AuthCodeStore(StringRedisTemplate redis, PasswordEncoder encoder) {
        this.redis = redis;
        this.encoder = encoder;
        this.dummyHash = encoder.encode(generateCode(CODE_LENGTH));
    }

    /**
     * Starts a flow with a new code and stores it (for 10 minutes). Other flows of the email stay as they are.
     * The code is longer while the email has many tries without a right code.
     */
    public Flow startFlow(Purpose purpose, String email) {
        return startFlow(purpose, email, 0);
    }

    /**
     * A flow of an account, tied to its session generation: when the sessions of the account are ended (logout
     * everywhere, password reset, disabling), the flows started before no longer finish.
     */
    public Flow startFlow(Purpose purpose, String email, int sessionGeneration) {
        byte[] id = new byte[FLOW_ID_BYTES];
        random.nextBytes(id);
        Flow flow = new Flow(HexFormat.of().formatHex(id), generateCode(manyWrongTries(email) ? LONG_CODE_LENGTH : CODE_LENGTH));

        String key = key(purpose, flow.id());
        String hashed = Objects.requireNonNull(encoder.encode(flow.code()));
        // Stored first and kept longer than the flow: counting a try must never make a key without an expiry
        redis.opsForValue().set(triesKey(key), "0", FLOW_LIFETIME.plus(TRIES_OUTLIVE_FLOW));
        redis.opsForValue().set(key, new StoredFlow(hashed, String.valueOf(sessionGeneration), email).line(), FLOW_LIFETIME);

        return flow;
    }

    /** Checks the code of a flow. The flow is removed by the right code and by the fifth wrong try. */
    public boolean verifyCode(Purpose purpose, String flowId, String email, String code) {
        return verifyCode(purpose, flowId, email, 0, code);
    }

    /** As above, and the flow must have been started under this session generation of the account. */
    public boolean verifyCode(Purpose purpose, String flowId, String email, int sessionGeneration, String code) {
        return verifyCode(purpose, flowId, email, sessionGeneration, code, flowEmail -> { });
    }

    /** As above; manyTries gets the email of the flow once, with the try after which its new codes are longer. */
    public boolean verifyCode(Purpose purpose, String flowId, String email, int sessionGeneration, String code,
                              Consumer<String> manyTries) {
        String key = flowId != null && FLOW_ID.matcher(flowId).matches() ? key(purpose, flowId) : null;
        StoredFlow stored = key != null ? StoredFlow.parse(redis.opsForValue().get(key)) : null;
        // Counted before the code is compared, so requests sent at once cannot get more tries
        long tries = stored != null ? redis.opsForValue().increment(triesKey(key)) : 0;

        boolean compared = stored != null && tries <= MAX_TRIES && countTryAndCheckIsStillCompared(stored.email(), code, manyTries);
        // Always one hash match, the slow part, whether a flow is stored or not
        boolean hashMatches = encoder.matches(code.toUpperCase(Locale.ROOT), compared ? stored.codeHash() : dummyHash);
        boolean matches = compared && hashMatches && stored.isOf(email, sessionGeneration);

        // The tries stay: a request that read the flow before this must not start counting again
        boolean removed = stored != null && (matches || tries >= MAX_TRIES) && Boolean.TRUE.equals(redis.delete(key));
        // Also for a right code that lost to the same code sent at once: its try was counted too
        if (matches) {
            redis.delete(wrongTriesKey(stored.email()));
        }
        // Only the request that removed the flow wins, so a right code sent twice at once works once
        return matches && removed;
    }

    // A short code of a flow started before the email got many tries is not compared any more
    private boolean countTryAndCheckIsStillCompared(String flowEmail, String code, Consumer<String> manyTries) {
        // Counted first, so short codes sent at once are not all compared
        long triesOfEmail = countTry(flowEmail);
        if (triesOfEmail == WRONG_TRIES_BEFORE_LONG_CODE) {
            manyTries.accept(flowEmail);
        }
        return code.length() >= LONG_CODE_LENGTH || triesOfEmail <= WRONG_TRIES_BEFORE_LONG_CODE;
    }

    private boolean manyWrongTries(String email) {
        String wrongTries = redis.opsForValue().get(wrongTriesKey(email));
        return wrongTries != null && Long.parseLong(wrongTries) >= WRONG_TRIES_BEFORE_LONG_CODE;
    }

    // Every try, a right one too until it clears the count, whoever sends it: it blocks nobody, the next codes are only longer
    private long countTry(String email) {
        String key = wrongTriesKey(email);
        long tries = redis.opsForValue().increment(key);
        redis.expire(key, Expiration.seconds(WRONG_TRIES_LIFETIME.toSeconds()), ONLY_WITHOUT_EXPIRY);
        return tries;
    }

    private String generateCode(int length) {
        StringBuilder code = new StringBuilder(length);
        for (int i = 0; i < length; i++) {
            code.append(CODE_CHARACTERS.charAt(random.nextInt(CODE_CHARACTERS.length())));
        }
        return code.toString();
    }

    // One key per purpose, so the flow of a registration cannot finish a login
    private static String key(Purpose purpose, String flowId) {
        return "flow:" + purpose.name().toLowerCase(Locale.ROOT) + ":" + flowId;
    }

    private static String wrongTriesKey(String email) {
        return "wrong-tries:" + RateLimiter.sha256Hex(email);
    }

    private static String triesKey(String key) {
        return key + ":tries";
    }

}
