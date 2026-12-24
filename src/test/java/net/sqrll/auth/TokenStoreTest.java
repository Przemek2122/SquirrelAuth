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
        Token token = tokens.create(USER, 0);

        assertThat(token.value()).matches("[A-Za-z0-9_-]{128}");
        assertThat(token.lifetime()).isEqualTo(Duration.ofHours(24));
    }

    @ParameterizedTest
    @ValueSource(ints = {43, 50, 127, 512})
    void tokenHasTheSetLength(int length) {
        TokenStore store = new TokenStore(redis, withLength(length));

        Token token = store.create(USER, 0);

        assertThat(token.value()).matches("[A-Za-z0-9_-]{" + length + "}");
        assertThat(store.find(token.value())).map(Session::userId).contains(USER);
    }

    @Test
    void everyTokenIsDifferent() {
        assertThat(tokens.create(USER, 0).value()).isNotEqualTo(tokens.create(USER, 0).value());
    }

    // A copy of Redis must not sign anybody in
    @Test
    void redisHoldsOnlyAHashOfTheToken() {
        Token token = tokens.create(USER, 0);

        assertThat(redis.keys("*")).containsExactlyInAnyOrder(keyOf(token.value()), sessionKeyOf(token.value()));
        for (String key : redis.keys("*")) {
            // Not the start of the token either: it names the session
            assertThat(key + " " + redis.opsForValue().get(key)).doesNotContain(token.value().substring(0, 22));
        }
    }

    @Test
    void tokenExpiresAfterItsLifetime() {
        Token token = tokens.create(USER, 0);

        assertThat(redis.getExpire(keyOf(token.value()))).isBetween(LIFETIME - 60, LIFETIME);
    }

    @Test
    void newTokenFindsItsUserAndIsNotEnding() {
        Token token = tokens.create(USER, 0);

        assertThat(find(token.value())).contains(new Found(USER, false));
    }

    @Test
    void valueThatIsNotAStoredTokenFindsNobody() {
        String token = tokens.create(USER, 0).value();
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
        String token = tokens.create(USER, 0).value();

        redis.delete(keyOf(token));

        assertThat(tokens.find(token)).isEmpty();
        assertThat(tokens.replace(token)).isEmpty();
    }

    @Test
    void expiredTokenFindsNobody() throws Exception {
        String token = tokens.create(USER, 0).value();

        redis.expire(keyOf(token), Duration.ofMillis(100));
        Thread.sleep(400);

        assertThat(tokens.find(token)).isEmpty();
    }

    @Test
    void tokenIsEndingOnlyWithLessThanHalfOfItsLifetimeLeft() {
        String token = tokens.create(USER, 0).value();

        leave(redis, token, LIFETIME / 2 + 60);
        assertThat(find(token)).contains(new Found(USER, false));

        leave(redis, token, LIFETIME / 2 - 60);
        assertThat(find(token)).contains(new Found(USER, true));
    }

    @Test
    void replacingGivesANewTokenOfTheSameUser() {
        String token = tokens.create(USER, 0).value();

        Token replacement = tokens.replace(token).orElseThrow();

        assertThat(replacement.value()).matches("[A-Za-z0-9_-]{128}").isNotEqualTo(token);
        assertThat(replacement.lifetime()).isEqualTo(Duration.ofHours(24));
        assertThat(find(replacement.value())).contains(new Found(USER, false));
        assertThat(redis.getExpire(keyOf(replacement.value()))).isBetween(LIFETIME - 60, LIFETIME);
    }

    // Requests sent before the new token arrived still carry the old one
    @Test
    void replacedTokenWorksForThirtySecondsMore() {
        String token = tokens.create(USER, 0).value();

        assertThat(tokens.replace(token)).isPresent();

        assertThat(find(token)).contains(new Found(USER, false));
        assertThat(redis.getExpire(keyOf(token))).isBetween(REPLACED_LIFETIME - 5, REPLACED_LIFETIME);
    }

    @Test
    void replacedTokenWithLessTimeLeftIsNotExtended() {
        String token = tokens.create(USER, 0).value();
        leave(redis, token, 10);

        assertThat(tokens.replace(token)).isPresent();

        assertThat(redis.getExpire(keyOf(token))).isBetween(1L, 10L);
    }

    // Or the replaced token would be stored without an end
    @Test
    void tokenWithNoTimeLeftInRedisIsNotReplaced() {
        String token = tokens.create(USER, 0).value();
        redis.persist(keyOf(token));
        String stored = redis.opsForValue().get(keyOf(token));

        assertThat(tokens.replace(token)).isEmpty();

        assertThat(redis.keys("token:*")).containsExactly(keyOf(token));
        assertThat(redis.opsForValue().get(keyOf(token))).isEqualTo(stored);
    }

    @Test
    void endingTheSessionEndsAllItsTokens() {
        String token = tokens.create(USER, 0).value();
        String replacement = tokens.replace(token).orElseThrow().value();

        tokens.endSession(replacement);

        assertThat(tokens.find(token)).isEmpty();
        assertThat(tokens.find(replacement)).isEmpty();
        assertThat(tokens.replace(replacement)).isEmpty();
    }

    @Test
    void endingASessionLeavesTheOtherSessionsOfTheUser() {
        String token = tokens.create(USER, 0).value();
        String other = tokens.create(USER, 0).value();

        tokens.endSession(token);

        assertThat(find(other)).contains(new Found(USER, false));
    }

    @Test
    void valueThatIsNotATokenEndsNoSession() {
        String token = tokens.create(USER, 0).value();

        tokens.endSession(null);
        tokens.endSession("");
        tokens.endSession(token.substring(1));

        assertThat(find(token)).contains(new Found(USER, false));
    }

    @Test
    void sessionKeepsTheGenerationItWasMadeUnder() {
        String token = tokens.create(USER, 7).value();
        String replacement = tokens.replace(token).orElseThrow().value();

        assertThat(tokens.find(token)).map(Session::generation).contains(7);
        assertThat(tokens.find(replacement)).map(Session::generation).contains(7);
    }

    // Only a copy of the token is still in use then: its owner got the new one long ago
    @Test
    void replacedTokenUsedAfterItsExtraTimeEndsTheSession() {
        String token = tokens.create(USER, 0).value();
        String replacement = tokens.replace(token).orElseThrow().value();
        endExtraTime(redis, token);

        assertThat(tokens.find(token)).isEmpty();

        assertThat(tokens.find(replacement)).isEmpty();
        assertThat(redis.keys("session:*")).isEmpty();
    }

    @Test
    void markOfATokenReplacedInItsLastSecondsStaysAFullTokenLifetime() {
        String token = tokens.create(USER, 0).value();
        leave(redis, token, 20);

        assertThat(tokens.replace(token)).isPresent();

        assertThat(redis.getExpire(keyOf(token).replace("token:", "replaced-token:"))).isBetween(LIFETIME - 60, LIFETIME);
    }

    // A token that ended on its own, or was never given, is no sign of a copy
    @Test
    void unknownTokenOfASessionDoesNotEndIt() {
        String token = tokens.create(USER, 0).value();
        String neverGiven = token.substring(0, 127) + (token.endsWith("A") ? "B" : "A");
        String other = tokens.create(USER, 0).value();
        String replacement = tokens.replace(token).orElseThrow().value();
        redis.delete(keyOf(other));

        assertThat(tokens.find(neverGiven)).isEmpty();
        assertThat(tokens.find(other)).isEmpty();

        assertThat(find(replacement)).contains(new Found(USER, false));
    }

    @Test
    void tokenOfARemovedSessionFindsNobody() {
        String token = tokens.create(USER, 0).value();

        redis.delete(sessionKeyOf(token));

        assertThat(tokens.find(token)).isEmpty();
        assertThat(tokens.replace(token)).isEmpty();
        assertThat(redis.keys("token:*")).containsExactly(keyOf(token));
    }

    @Test
    void sessionExpiresAfterTheSessionLifetime() {
        String token = tokens.create(USER, 0).value();

        assertThat(redis.getExpire(sessionKeyOf(token))).isBetween(SESSION_LIFETIME - 60, SESSION_LIFETIME);
    }

    // Or an old token would be worth a new one for ever
    @Test
    void replacedTokenIsNotReplacedAgain() {
        String token = tokens.create(USER, 0).value();
        leave(redis, token, LIFETIME / 2 - 60);
        assertThat(tokens.replace(token)).isPresent();

        assertThat(find(token)).contains(new Found(USER, false));
        assertThat(tokens.replace(token)).isEmpty();
        assertThat(redis.keys("token:*")).hasSize(2);
        assertThat(redis.getExpire(keyOf(token))).isLessThanOrEqualTo(REPLACED_LIFETIME);
    }

    @Test
    void tokenReplacedAtOnceByManyRequestsGivesOneNewToken() throws Exception {
        String token = tokens.create(USER, 0).value();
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
        String token = tokens.create(USER, 0).value();
        long start = Instant.now().getEpochSecond() - Duration.ofDays(3).toSeconds();
        startSessionAt(token, start);

        Token replacement = tokens.replace(token).orElseThrow();

        assertThat(sessionKeyOf(replacement.value())).isEqualTo(sessionKeyOf(token));
        assertThat(redis.opsForValue().get(sessionKeyOf(token))).isEqualTo(USER + " " + start + " 0");
    }

    @Test
    void tokenNearTheEndOfTheSessionWorksOnlyUntilThen() {
        String token = tokens.create(USER, 0).value();
        startSessionAt(token, Instant.now().getEpochSecond() - SESSION_LIFETIME + 3600);

        Token replacement = tokens.replace(token).orElseThrow();

        assertThat(replacement.lifetime().toSeconds()).isBetween(3540L, 3600L);
        assertThat(redis.getExpire(keyOf(replacement.value()))).isBetween(3480L, 3600L);
    }

    // A new token would end with the session, at the same time as this one
    @Test
    void tokenThatLastsUntilTheEndOfTheSessionIsNotEnding() {
        String token = tokens.create(USER, 0).value();
        startSessionAt(token, Instant.now().getEpochSecond() - SESSION_LIFETIME + 3600);
        Token last = tokens.replace(token).orElseThrow();

        assertThat(find(last.value())).contains(new Found(USER, false));

        // Clocks that round differently, or differ by some seconds, must not make it ending
        leave(redis, last.value(), last.lifetime().toSeconds() - 3);
        assertThat(find(last.value())).contains(new Found(USER, false));

        leave(redis, last.value(), last.lifetime().toSeconds() - 2 * REPLACED_LIFETIME);
        assertThat(find(last.value())).contains(new Found(USER, true));
    }

    @Test
    void tokenEndingBeforeTheSessionIsEndingNearTheEndOfTheSessionToo() {
        String token = tokens.create(USER, 0).value();
        startSessionAt(token, Instant.now().getEpochSecond() - SESSION_LIFETIME + 3600);
        leave(redis, token, 600);

        assertThat(find(token)).contains(new Found(USER, true));
    }

    @Test
    void tokenIsNotReplacedAfterTheEndOfTheSession() {
        String token = tokens.create(USER, 0).value();
        startSessionAt(token, Instant.now().getEpochSecond() - SESSION_LIFETIME - 60);
        String stored = redis.opsForValue().get(keyOf(token));

        assertThat(tokens.replace(token)).isEmpty();
        assertThat(find(token)).contains(new Found(USER, false));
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

    // Keeps the time the session has left
    static void startSessionAt(StringRedisTemplate redis, String token, long start) {
        String key = sessionKeyOf(token);
        String[] stored = Objects.requireNonNull(redis.opsForValue().get(key)).split(" ");
        stored[1] = String.valueOf(start);
        redis.opsForValue().set(key, String.join(" ", stored), spec -> spec.keepTtl());
    }

    // As if the token had only this many seconds left
    static void leave(StringRedisTemplate redis, String token, long seconds) {
        redis.opsForValue().set(keyOf(token), String.valueOf(Instant.now().getEpochSecond() + seconds), Duration.ofSeconds(seconds));
    }

    // As if the extra time of a replaced token were over: Redis has removed it and kept only its mark
    static void endExtraTime(StringRedisTemplate redis, String token) {
        redis.delete(keyOf(token));
    }

    private record Found(UUID userId, boolean ending) { }

    private Optional<Found> find(String token) {
        return tokens.find(token).map(session -> new Found(session.userId(), session.ending()));
    }

    static String sessionKeyOf(String token) {
        return "session:" + sha256(token.substring(0, 22));
    }

    static String keyOf(String token) {
        return "token:" + sha256(token);
    }

    private static String sha256(String text) {
        try {
            byte[] hash = MessageDigest.getInstance("SHA-256").digest(text.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(hash);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
