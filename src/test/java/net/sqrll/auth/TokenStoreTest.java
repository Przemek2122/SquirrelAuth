package net.sqrll.auth;

import jakarta.validation.Validation;
import net.sqrll.auth.signin.TokenProperties;
import net.sqrll.auth.signin.TokenStore;
import net.sqrll.auth.signin.TokenStore.Session;
import net.sqrll.auth.signin.TokenStore.Token;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.data.redis.core.RedisCallback;
import org.springframework.data.redis.core.StringRedisTemplate;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;

@SpringBootTest
@Import(TestcontainersConfiguration.class)
class TokenStoreTest {
    private static final long LIFETIME = Duration.ofHours(24).toSeconds();
    private static final long SESSION_LIFETIME = Duration.ofDays(30).toSeconds();
    private static final long REPLACED_LIFETIME = 30;
    private static final UUID USER = UUID.fromString("7c9e6679-7425-40de-944b-e07fc1f90ae7");

    @Autowired
    TokenStore tokens;
    @Autowired
    TokenProperties properties;
    @Autowired
    StringRedisTemplate redis;

    @BeforeEach
    void emptyRedis() {
        redis.execute((RedisCallback<Void>) connection -> {
            connection.serverCommands().flushDb();
            return null;
        });
    }

    @Test
    void tokenHas128UrlSafeCharactersByDefault() {
        Token token = tokens.create(USER);

        assertThat(token.value()).matches("[A-Za-z0-9_-]{128}");
        assertThat(token.lifetime()).isEqualTo(Duration.ofHours(24));
    }

    @ParameterizedTest
    @ValueSource(ints = {43, 50, 127, 512})
    void tokenHasTheSetLength(int length) {
        TokenStore store = new TokenStore(redis, withLength(length));

        Token token = store.create(USER);

        assertThat(token.value()).matches("[A-Za-z0-9_-]{" + length + "}");
        assertThat(store.find(token.value())).map(Session::userId).contains(USER);
    }

    @Test
    void everyTokenIsDifferent() {
        assertThat(tokens.create(USER).value()).isNotEqualTo(tokens.create(USER).value());
    }

    // A copy of Redis must not sign anybody in
    @Test
    void redisHoldsOnlyAHashOfTheToken() {
        Token token = tokens.create(USER);

        assertThat(redis.keys("*")).containsExactly(keyOf(token.value()));
        assertThat(redis.opsForValue().get(keyOf(token.value()))).doesNotContain(token.value()).startsWith(USER + " ");
    }

    @Test
    void tokenExpiresAfterItsLifetime() {
        Token token = tokens.create(USER);

        assertThat(redis.getExpire(keyOf(token.value()))).isBetween(LIFETIME - 60, LIFETIME);
    }

    @Test
    void newTokenFindsItsUserAndIsNotEnding() {
        Token token = tokens.create(USER);

        assertThat(tokens.find(token.value())).contains(new Session(USER, false));
    }

    @Test
    void valueThatIsNotAStoredTokenFindsNobody() {
        String token = tokens.create(USER).value();
        String otherLastCharacter = token.endsWith("A") ? "B" : "A";

        assertThat(tokens.find(null)).isEmpty();
        assertThat(tokens.find("")).isEmpty();
        assertThat(tokens.find(token.substring(1))).isEmpty();
        assertThat(tokens.find(token + "A")).isEmpty();
        assertThat(tokens.find(token.substring(1) + "=")).isEmpty();
        assertThat(tokens.find(token.substring(0, 127) + otherLastCharacter)).isEmpty();
    }

    @Test
    void removedTokenFindsNobody() {
        String token = tokens.create(USER).value();

        redis.delete(keyOf(token));

        assertThat(tokens.find(token)).isEmpty();
        assertThat(tokens.replace(token)).isEmpty();
    }

    @Test
    void expiredTokenFindsNobody() throws Exception {
        String token = tokens.create(USER).value();

        redis.expire(keyOf(token), Duration.ofMillis(100));
        Thread.sleep(400);

        assertThat(tokens.find(token)).isEmpty();
    }

    @Test
    void tokenIsEndingOnlyWithLessThanHalfOfItsLifetimeLeft() {
        String token = tokens.create(USER).value();

        leave(redis, token, LIFETIME / 2 + 60);
        assertThat(tokens.find(token)).contains(new Session(USER, false));

        leave(redis, token, LIFETIME / 2 - 60);
        assertThat(tokens.find(token)).contains(new Session(USER, true));
    }

    @Test
    void replacingGivesANewTokenOfTheSameUser() {
        String token = tokens.create(USER).value();

        Token replacement = tokens.replace(token).orElseThrow();

        assertThat(replacement.value()).matches("[A-Za-z0-9_-]{128}").isNotEqualTo(token);
        assertThat(replacement.lifetime()).isEqualTo(Duration.ofHours(24));
        assertThat(tokens.find(replacement.value())).contains(new Session(USER, false));
        assertThat(redis.getExpire(keyOf(replacement.value()))).isBetween(LIFETIME - 60, LIFETIME);
    }

    // Requests sent before the new token arrived still carry the old one
    @Test
    void replacedTokenWorksForThirtySecondsMore() {
        String token = tokens.create(USER).value();

        assertThat(tokens.replace(token)).isPresent();

        assertThat(tokens.find(token)).contains(new Session(USER, false));
        assertThat(redis.getExpire(keyOf(token))).isBetween(REPLACED_LIFETIME - 5, REPLACED_LIFETIME);
    }

    @Test
    void replacedTokenWithLessTimeLeftIsNotExtended() {
        String token = tokens.create(USER).value();
        leave(redis, token, 10);

        assertThat(tokens.replace(token)).isPresent();

        assertThat(redis.getExpire(keyOf(token))).isBetween(1L, 10L);
    }

    // Or the replaced token would be stored without an end
    @Test
    void tokenWithNoTimeLeftInRedisIsNotReplaced() {
        String token = tokens.create(USER).value();
        redis.persist(keyOf(token));
        String stored = redis.opsForValue().get(keyOf(token));

        assertThat(tokens.replace(token)).isEmpty();

        assertThat(redis.keys("token:*")).containsExactly(keyOf(token));
        assertThat(redis.opsForValue().get(keyOf(token))).isEqualTo(stored);
    }

    // Or an old token would be worth a new one for ever
    @Test
    void replacedTokenIsNotReplacedAgain() {
        String token = tokens.create(USER).value();
        leave(redis, token, LIFETIME / 2 - 60);
        assertThat(tokens.replace(token)).isPresent();

        assertThat(tokens.find(token)).contains(new Session(USER, false));
        assertThat(tokens.replace(token)).isEmpty();
        assertThat(redis.keys("token:*")).hasSize(2);
        assertThat(redis.getExpire(keyOf(token))).isLessThanOrEqualTo(REPLACED_LIFETIME);
    }

    @Test
    void tokenReplacedAtOnceByManyRequestsGivesOneNewToken() throws Exception {
        String token = tokens.create(USER).value();
        int requests = 16;
        var start = new CountDownLatch(1);
        Callable<Optional<Token>> replace = () -> {
            start.await();
            return tokens.replace(token);
        };

        List<Optional<Token>> replacements;
        try (var executor = Executors.newFixedThreadPool(requests)) {
            List<Future<Optional<Token>>> running = Stream.generate(() -> executor.submit(replace))
                    .limit(requests).toList();
            start.countDown();
            replacements = new ArrayList<>();
            for (Future<Optional<Token>> result : running) {
                replacements.add(result.get());
            }
        }

        assertThat(replacements).filteredOn(Optional::isPresent).hasSize(1);
        // The old token and the new one: the tokens of the requests that lost are removed
        assertThat(redis.keys("token:*")).hasSize(2);
    }

    @Test
    void replacementKeepsTheStartOfTheSession() {
        String token = tokens.create(USER).value();
        long start = Instant.now().getEpochSecond() - Duration.ofDays(3).toSeconds();
        startSessionAt(token, start);

        Token replacement = tokens.replace(token).orElseThrow();

        assertThat(redis.opsForValue().get(keyOf(replacement.value()))).startsWith(USER + " " + start + " ");
    }

    @Test
    void tokenNearTheEndOfTheSessionWorksOnlyUntilThen() {
        String token = tokens.create(USER).value();
        startSessionAt(token, Instant.now().getEpochSecond() - SESSION_LIFETIME + 3600);

        Token replacement = tokens.replace(token).orElseThrow();

        assertThat(replacement.lifetime().toSeconds()).isBetween(3540L, 3600L);
        assertThat(redis.getExpire(keyOf(replacement.value()))).isBetween(3480L, 3600L);
    }

    // A new token would end with the session, at the same time as this one
    @Test
    void tokenThatLastsUntilTheEndOfTheSessionIsNotEnding() {
        String token = tokens.create(USER).value();
        startSessionAt(token, Instant.now().getEpochSecond() - SESSION_LIFETIME + 3600);
        Token last = tokens.replace(token).orElseThrow();

        assertThat(tokens.find(last.value())).contains(new Session(USER, false));

        // Clocks that round differently, or differ by some seconds, must not make it ending
        leave(redis, last.value(), last.lifetime().toSeconds() - 3);
        assertThat(tokens.find(last.value())).contains(new Session(USER, false));

        leave(redis, last.value(), last.lifetime().toSeconds() - 2 * REPLACED_LIFETIME);
        assertThat(tokens.find(last.value())).contains(new Session(USER, true));
    }

    @Test
    void tokenEndingBeforeTheSessionIsEndingNearTheEndOfTheSessionToo() {
        String token = tokens.create(USER).value();
        startSessionAt(token, Instant.now().getEpochSecond() - SESSION_LIFETIME + 3600);
        leave(redis, token, 600);

        assertThat(tokens.find(token)).contains(new Session(USER, true));
    }

    @Test
    void tokenIsNotReplacedAfterTheEndOfTheSession() {
        String token = tokens.create(USER).value();
        startSessionAt(token, Instant.now().getEpochSecond() - SESSION_LIFETIME - 60);
        String stored = redis.opsForValue().get(keyOf(token));

        assertThat(tokens.replace(token)).isEmpty();
        assertThat(tokens.find(token)).contains(new Session(USER, false));
        assertThat(redis.keys("token:*")).containsExactly(keyOf(token));
        assertThat(redis.opsForValue().get(keyOf(token))).isEqualTo(stored);
    }

    @ParameterizedTest
    @ValueSource(ints = {0, 42, 513})
    void lengthOutsideTheLimitsIsNotValid(int length) {
        try (var factory = Validation.buildDefaultValidatorFactory()) {
            assertThat(factory.getValidator().validate(withLength(length)))
                    .extracting(violation -> violation.getPropertyPath().toString()).containsExactly("length");
            assertThat(factory.getValidator().validate(withLength(43))).isEmpty();
            assertThat(factory.getValidator().validate(withLength(512))).isEmpty();
        }
    }

    // Or no token would ever count as ending, and every session would end with its first token
    @Test
    void replacedLifetimeOfHalfTheLifetimeOrMoreIsNotValid() {
        try (var factory = Validation.buildDefaultValidatorFactory()) {
            var half = new TokenProperties(128, Duration.ofHours(1), Duration.ofDays(30), Duration.ofMinutes(30));
            var under = new TokenProperties(128, Duration.ofHours(1), Duration.ofDays(30), Duration.ofMinutes(29));

            assertThat(factory.getValidator().validate(half)).hasSize(1);
            assertThat(factory.getValidator().validate(under)).isEmpty();
            assertThat(factory.getValidator().validate(properties)).isEmpty();
        }
    }

    private TokenProperties withLength(int length) {
        return new TokenProperties(length, properties.lifetime(), properties.sessionLifetime(), properties.replacedLifetime());
    }

    private void startSessionAt(String token, long start) {
        startSessionAt(redis, token, start);
    }

    // Keeps the time the token has left
    static void startSessionAt(StringRedisTemplate redis, String token, long start) {
        String key = keyOf(token);
        String[] stored = Objects.requireNonNull(redis.opsForValue().get(key)).split(" ");
        stored[1] = String.valueOf(start);
        redis.opsForValue().set(key, String.join(" ", stored), spec -> spec.keepTtl());
    }

    // As if the token had only this many seconds left
    static void leave(StringRedisTemplate redis, String token, long seconds) {
        String key = keyOf(token);
        String[] stored = Objects.requireNonNull(redis.opsForValue().get(key)).split(" ");
        stored[2] = String.valueOf(Instant.now().getEpochSecond() + seconds);
        redis.opsForValue().set(key, String.join(" ", stored), Duration.ofSeconds(seconds));
    }

    static String keyOf(String token) {
        try {
            byte[] hash = MessageDigest.getInstance("SHA-256").digest(token.getBytes(StandardCharsets.UTF_8));
            return "token:" + HexFormat.of().formatHex(hash);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
