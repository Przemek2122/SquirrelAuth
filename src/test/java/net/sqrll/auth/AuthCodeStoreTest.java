package net.sqrll.auth;

import net.sqrll.auth.signin.AuthCodeStore;
import net.sqrll.auth.signin.AuthCodeStore.Flow;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.data.redis.core.RedisCallback;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.bean.override.mockito.MockitoSpyBean;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.Collectors;
import java.util.stream.IntStream;

import static net.sqrll.auth.signin.AuthCodeStore.Purpose.LOGIN;
import static net.sqrll.auth.signin.AuthCodeStore.Purpose.REGISTER;
import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assumptions.assumeFalse;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.clearInvocations;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;

@SpringBootTest
@Import(TestcontainersConfiguration.class)
class AuthCodeStoreTest {
    private static final String EMAIL = "flow@example.com";
    private static final String UNKNOWN_FLOW = "0123456789abcdef0123456789abcdef";

    @Autowired
    AuthCodeStore codes;
    @Autowired
    StringRedisTemplate redis;
    @MockitoSpyBean
    PasswordEncoder encoder;

    // The tests share one email, and its wrong tries would make the codes of later tests longer
    @BeforeEach
    void emptyRedis() {
        redis.execute((RedisCallback<Void>) connection -> {
            connection.serverCommands().flushDb();
            return null;
        });
    }

    @Test
    void codeWorksOnlyOnce() {
        Flow flow = codes.startFlow(REGISTER, EMAIL);

        assertThat(codes.verifyCode(REGISTER, flow.id(), EMAIL, flow.code())).isTrue();
        assertThat(codes.verifyCode(REGISTER, flow.id(), EMAIL, flow.code())).isFalse();
    }

    @Test
    void codeTypedInSmallLettersWorks() {
        Flow flow = codes.startFlow(REGISTER, EMAIL);

        assertThat(codes.verifyCode(REGISTER, flow.id(), EMAIL, flow.code().toLowerCase(Locale.ROOT))).isTrue();
    }

    @Test
    void codeWithoutItsFlowIsRejected() {
        Flow flow = codes.startFlow(REGISTER, EMAIL);

        assertThat(codes.verifyCode(REGISTER, null, EMAIL, flow.code())).isFalse();
        assertThat(codes.verifyCode(REGISTER, UNKNOWN_FLOW, EMAIL, flow.code())).isFalse();
        assertThat(codes.verifyCode(REGISTER, flow.id(), EMAIL, flow.code())).isTrue();
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "0123456789ABCDEF0123456789ABCDEF", "*"})
    void malformedFlowIdIsRejectedAndStoresNothing(String malformed) {
        int keysBefore = redis.keys("*").size();

        assertThat(codes.verifyCode(REGISTER, malformed, EMAIL, "000000")).isFalse();

        assertThat(redis.keys("*")).hasSize(keysBefore);
    }

    // Read as a flow id, the name of the tries key would let a client reset its own tries
    @Test
    void triesKeyCannotBeUsedAsAFlow() {
        Flow flow = codes.startFlow(REGISTER, EMAIL);
        int keysBefore = redis.keys("*").size();

        assertThat(codes.verifyCode(REGISTER, flow.id() + ":tries", EMAIL, "000000")).isFalse();

        assertThat(redis.keys("*")).hasSize(keysBefore);
    }

    @Test
    void unknownFlowStoresNothing() {
        int keysBefore = redis.keys("*").size();

        assertThat(codes.verifyCode(REGISTER, UNKNOWN_FLOW, EMAIL, "000000")).isFalse();

        assertThat(redis.keys("*")).hasSize(keysBefore);
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "00", "0000000", "abcdef", "FLUSHDB", "SHUTDOWN"})
    void malformedCodeIsRejectedAndKeepsTheFlow(String malformed) {
        Flow flow = codes.startFlow(REGISTER, EMAIL);

        assertThat(codes.verifyCode(REGISTER, flow.id(), EMAIL, malformed)).isFalse();
        assertThat(codes.verifyCode(REGISTER, flow.id(), EMAIL, flow.code())).isTrue();
    }

    @Test
    void almostRightCodeIsRejected() {
        Flow flow = codes.startFlow(REGISTER, EMAIL);

        assertThat(codes.verifyCode(REGISTER, flow.id(), EMAIL, flow.code().substring(0, 5))).isFalse();
        assertThat(codes.verifyCode(REGISTER, flow.id(), EMAIL, flow.code() + "0")).isFalse();
        assertThat(codes.verifyCode(REGISTER, flow.id(), EMAIL, flow.code())).isTrue();
    }

    @Test
    void fifthTryCanStillBeRight() {
        Flow flow = codes.startFlow(REGISTER, EMAIL);

        for (int wrongTry = 1; wrongTry <= 4; wrongTry++) {
            assertThat(codes.verifyCode(REGISTER, flow.id(), EMAIL, differentFrom(flow.code()))).isFalse();
        }

        assertThat(codes.verifyCode(REGISTER, flow.id(), EMAIL, flow.code())).isTrue();
    }

    @Test
    void fifthWrongTryRemovesTheFlow() {
        Flow flow = codes.startFlow(REGISTER, EMAIL);

        for (int wrongTry = 1; wrongTry <= 5; wrongTry++) {
            assertThat(codes.verifyCode(REGISTER, flow.id(), EMAIL, differentFrom(flow.code()))).isFalse();
        }

        assertThat(redis.keys("*" + flow.id())).isEmpty();
        assertThat(codes.verifyCode(REGISTER, flow.id(), EMAIL, flow.code())).isFalse();
    }

    // A request that read the flow just before it was removed would count from 1 again
    @Test
    void triesAreKeptWhenWrongTriesRemoveTheFlow() {
        Flow flow = codes.startFlow(REGISTER, EMAIL);

        for (int wrongTry = 1; wrongTry <= 5; wrongTry++) {
            codes.verifyCode(REGISTER, flow.id(), EMAIL, differentFrom(flow.code()));
        }

        assertThat(redis.keys("*" + flow.id() + "*")).singleElement()
                .satisfies(key -> assertThat(redis.opsForValue().get(key)).isEqualTo("5"));
    }

    @Test
    void triesAreKeptWhenTheRightCodeRemovesTheFlow() {
        Flow flow = codes.startFlow(REGISTER, EMAIL);

        codes.verifyCode(REGISTER, flow.id(), EMAIL, flow.code());

        assertThat(redis.keys("*" + flow.id() + "*")).singleElement()
                .satisfies(key -> assertThat(redis.opsForValue().get(key)).isEqualTo("1"));
    }

    @Test
    void wrongTriesSentAtOnceAreComparedFiveTimes() throws Exception {
        Flow flow = codes.startFlow(REGISTER, EMAIL);
        String storedHash = redis.opsForValue().get(redis.keys("*" + flow.id()).iterator().next()).split(" ")[0];

        List<Boolean> answers = atOnce(8, () -> codes.verifyCode(REGISTER, flow.id(), EMAIL, differentFrom(flow.code())));

        assertThat(answers).containsOnly(false);
        verify(encoder, times(5)).matches(any(), eq(storedHash));
        assertThat(codes.verifyCode(REGISTER, flow.id(), EMAIL, flow.code())).isFalse();
    }

    @Test
    void rightCodeSentAtOnceWorksOnce() throws Exception {
        Flow flow = codes.startFlow(REGISTER, EMAIL);

        List<Boolean> answers = atOnce(5, () -> codes.verifyCode(REGISTER, flow.id(), EMAIL, flow.code()));
        assertThat(redis.keys("wrong-tries:*")).as("no count is left").isEmpty();

        assertThat(answers).containsOnlyOnce(true);
    }

    @Test
    void codeIsLongerAfterTwentyFiveWrongTries() {
        wrongTries(EMAIL, 24);
        assertThat(codes.startFlow(REGISTER, EMAIL).code()).hasSize(6);

        wrongTries(EMAIL, 1);

        Flow flow = codes.startFlow(LOGIN, EMAIL);
        assertThat(flow.code()).matches("[A-Z0-9]{9}");
        assertThat(codes.verifyCode(LOGIN, flow.id(), EMAIL, flow.code())).isTrue();
    }

    // The security log gets it once a day per email, at the try that makes its codes longer
    @Test
    void manyTriesAreToldOnceAtTheTwentyFifthTry() {
        wrongTries(EMAIL, 24);
        List<String> told = new ArrayList<>();

        for (int wrongTry = 25; wrongTry <= 30; wrongTry++) {
            Flow flow = codes.startFlow(REGISTER, EMAIL);
            codes.verifyCode(REGISTER, flow.id(), EMAIL, 0, differentFrom(flow.code()), told::add);
            assertThat(told).as("after try %s", wrongTry).containsExactly(EMAIL);
        }
    }

    @Test
    void shortCodeOfAnEarlierFlowIsNotComparedAfterTwentyFiveWrongTries() {
        Flow earlier = codes.startFlow(REGISTER, EMAIL);
        String storedHash = redis.opsForValue().get(redis.keys("*" + earlier.id()).iterator().next()).split(" ", 2)[0];
        wrongTries(EMAIL, 25);

        assertThat(codes.verifyCode(REGISTER, earlier.id(), EMAIL, earlier.code())).isFalse();

        verify(encoder, never()).matches(any(), eq(storedHash));
        assertThat(redis.opsForValue().get(redis.keys("wrong-tries:*").iterator().next())).as("counted").isEqualTo("26");
    }

    @Test
    void shortCodesSentAtOnceAreComparedUpToTheTwentyFifthTry() throws Exception {
        List<Flow> flows = List.of(codes.startFlow(REGISTER, EMAIL), codes.startFlow(REGISTER, EMAIL));
        Set<String> storedHashes = flows.stream()
                .map(flow -> redis.opsForValue().get(redis.keys("*" + flow.id()).iterator().next()).split(" ", 2)[0])
                .collect(Collectors.toSet());
        wrongTries(EMAIL, 21);
        AtomicInteger next = new AtomicInteger();

        // 4 tries a flow, so no flow is removed and every try finds its flow
        atOnce(8, () -> {
            Flow flow = flows.get(next.getAndIncrement() % flows.size());
            return codes.verifyCode(REGISTER, flow.id(), EMAIL, differentFrom(flow.code()));
        });

        verify(encoder, times(4)).matches(any(), argThat(storedHashes::contains));
        assertThat(redis.opsForValue().get(redis.keys("wrong-tries:*").iterator().next())).isEqualTo("29");
    }

    @Test
    void rightShortCodeWorksAsTheTwentyFifthTry() {
        Flow earlier = codes.startFlow(REGISTER, EMAIL);
        wrongTries(EMAIL, 24);

        assertThat(codes.verifyCode(REGISTER, earlier.id(), EMAIL, earlier.code())).isTrue();
    }

    @Test
    void rightCodeMakesTheNextCodesShortAgain() {
        wrongTries(EMAIL, 25);
        Flow flow = codes.startFlow(REGISTER, EMAIL);
        assertThat(flow.code()).hasSize(9);

        codes.verifyCode(REGISTER, flow.id(), EMAIL, flow.code());

        assertThat(codes.startFlow(REGISTER, EMAIL).code()).hasSize(6);
    }

    @Test
    void wrongTriesOfAnotherEmailDoNotMakeTheCodeLonger() {
        wrongTries("other@example.com", 25);

        assertThat(codes.startFlow(REGISTER, EMAIL).code()).hasSize(6);
    }

    @Test
    void countOfWrongTriesExpiresWithinOneDayAndDoesNotHoldTheEmail() {
        wrongTries(EMAIL, 2);

        assertThat(redis.keys("wrong-tries:*")).singleElement().satisfies(key -> {
            assertThat(key).doesNotContain("flow@");
            assertThat(redis.opsForValue().get(key)).isEqualTo("2");
            assertThat(redis.getExpire(key, TimeUnit.SECONDS)).isBetween(86_340L, 86_400L);
        });
    }

    @Test
    void countOfWrongTriesLeftWithoutAnExpiryGetsOneWithTheNextWrongTry() {
        wrongTries(EMAIL, 1);
        String key = redis.keys("wrong-tries:*").iterator().next();
        redis.persist(key);

        wrongTries(EMAIL, 1);

        assertThat(redis.getExpire(key, TimeUnit.SECONDS)).isPositive();
    }

    @Test
    void triesOnARemovedFlowAreNotCounted() {
        Flow flow = codes.startFlow(REGISTER, EMAIL);

        for (int wrongTry = 1; wrongTry <= 7; wrongTry++) {
            codes.verifyCode(REGISTER, flow.id(), EMAIL, differentFrom(flow.code()));
        }

        assertThat(redis.opsForValue().get(redis.keys("wrong-tries:*").iterator().next())).isEqualTo("5");
    }

    // Without the hash match the answer would come sooner and show that no flow was compared
    @Test
    void tryWithoutAComparisonStillDoesOneHashMatch() {
        clearInvocations(encoder);
        codes.verifyCode(REGISTER, UNKNOWN_FLOW, EMAIL, "000000");
        verify(encoder, times(1)).matches(any(), any());

        Flow removed = codes.startFlow(REGISTER, EMAIL);
        wrongTriesOn(removed, 5);
        clearInvocations(encoder);
        codes.verifyCode(REGISTER, removed.id(), EMAIL, removed.code());
        verify(encoder, times(1)).matches(any(), any());

        Flow earlier = codes.startFlow(REGISTER, EMAIL);
        wrongTries(EMAIL, 25);
        clearInvocations(encoder);
        codes.verifyCode(REGISTER, earlier.id(), EMAIL, earlier.code());
        verify(encoder, times(1)).matches(any(), any());
    }

    // If the email in the request were counted, anyone could make another person's codes longer
    @Test
    void wrongTryIsCountedForTheEmailOfTheFlow() {
        Flow flow = codes.startFlow(REGISTER, "owner@example.com");

        codes.verifyCode(REGISTER, flow.id(), "other@example.com", flow.code());
        Set<String> counts = redis.keys("wrong-tries:*");
        assertThat(counts).hasSize(1);
        assertThat(redis.opsForValue().get(counts.iterator().next())).isEqualTo("1");
        wrongTries("other@example.com", 24);

        assertThat(codes.startFlow(REGISTER, "other@example.com").code()).hasSize(6);
    }

    // Removing every flow of the email would let anyone cancel another person's code
    @Test
    void wrongTriesInOneFlowLeaveOtherFlowsOfTheEmailOpen() {
        Flow attacked = codes.startFlow(REGISTER, EMAIL);
        Flow other = codes.startFlow(REGISTER, EMAIL);

        for (int wrongTry = 1; wrongTry <= 5; wrongTry++) {
            codes.verifyCode(REGISTER, attacked.id(), EMAIL, differentFrom(attacked.code()));
        }

        assertThat(codes.verifyCode(REGISTER, other.id(), EMAIL, other.code())).isTrue();
    }

    @Test
    void codeOfAnotherFlowIsRejected() {
        Flow first = codes.startFlow(REGISTER, EMAIL);
        Flow second = codes.startFlow(REGISTER, EMAIL);
        // One time in two billion both codes are the same
        assumeFalse(first.code().equals(second.code()));

        assertThat(codes.verifyCode(REGISTER, first.id(), EMAIL, second.code())).isFalse();
        assertThat(codes.verifyCode(REGISTER, first.id(), EMAIL, first.code())).isTrue();
        assertThat(codes.verifyCode(REGISTER, second.id(), EMAIL, second.code())).isTrue();
    }

    @Test
    void flowOfAnotherEmailIsRejected() {
        Flow flow = codes.startFlow(REGISTER, "owner@example.com");

        assertThat(codes.verifyCode(REGISTER, flow.id(), "other@example.com", flow.code())).isFalse();
        assertThat(codes.verifyCode(REGISTER, flow.id(), "owner@example.com", flow.code())).isTrue();
    }

    @Test
    void flowOfAnotherSessionGenerationIsRejected() {
        Flow flow = codes.startFlow(LOGIN, "owner@example.com", 3);

        assertThat(codes.verifyCode(LOGIN, flow.id(), "owner@example.com", 4, flow.code())).isFalse();
        assertThat(codes.verifyCode(LOGIN, flow.id(), "owner@example.com", flow.code())).isFalse();
        assertThat(codes.verifyCode(LOGIN, flow.id(), "owner@example.com", 3, flow.code())).isTrue();
    }

    // A quoted name may hold a space, and the stored flow is split at spaces
    @Test
    void emailWithASpaceWorks() {
        String email = "\"a b\"@example.com";
        Flow flow = codes.startFlow(LOGIN, email, 2);

        assertThat(codes.verifyCode(LOGIN, flow.id(), email, 2, flow.code())).isTrue();
    }

    // As stored by a version before flows had a generation: must be refused, not break the request
    @Test
    void flowStoredWithoutAGenerationIsRejected() {
        Flow flow = codes.startFlow(LOGIN, "owner@example.com");
        String key = "flow:login:" + flow.id();
        String stored = redis.opsForValue().get(key);
        String[] parts = stored.split(" ", 3);
        redis.opsForValue().set(key, parts[0] + " " + parts[2], AuthCodeStore.FLOW_LIFETIME);

        assertThat(codes.verifyCode(LOGIN, flow.id(), "owner@example.com", flow.code())).isFalse();
        // Read as no flow: no try is counted and it is left to expire
        assertThat(redis.opsForValue().get(key + ":tries")).isEqualTo("0");
        assertThat(redis.hasKey(key)).isTrue();
    }

    @Test
    void flowOfOnePurposeCannotFinishTheOther() {
        Flow login = codes.startFlow(LOGIN, EMAIL);

        assertThat(codes.verifyCode(REGISTER, login.id(), EMAIL, login.code())).isFalse();
        assertThat(codes.verifyCode(LOGIN, login.id(), EMAIL, login.code())).isTrue();
    }

    @Test
    void codeHasSixCapitalLettersOrDigits() {
        // Many codes at once, because one code alone could be all digits or all letters by chance
        String manyCodes = IntStream.range(0, 20)
                .mapToObj(i -> codes.startFlow(REGISTER, EMAIL).code())
                .collect(Collectors.joining());

        assertThat(manyCodes).matches("[A-Z0-9]{120}").containsPattern("[A-Z]").containsPattern("[0-9]");
    }

    @Test
    void flowIdIsNewEveryTime() {
        var ids = IntStream.range(0, 20).mapToObj(i -> codes.startFlow(REGISTER, EMAIL).id()).collect(Collectors.toSet());

        assertThat(ids).hasSize(20).allMatch(id -> id.matches("[0-9a-f]{32}"));
    }

    @Test
    void flowExpiresWithinTenMinutesAndItsTriesSoonAfter() {
        Flow flow = codes.startFlow(REGISTER, EMAIL);
        codes.verifyCode(REGISTER, flow.id(), EMAIL, differentFrom(flow.code()));

        assertThat(redis.keys("*" + flow.id())).singleElement()
                .satisfies(key -> assertThat(redis.getExpire(key, TimeUnit.SECONDS)).isBetween(540L, 600L));
        assertThat(redis.keys("*" + flow.id() + ":*")).singleElement()
                .satisfies(key -> assertThat(redis.getExpire(key, TimeUnit.SECONDS)).isBetween(601L, 660L));
    }

    @Test
    void wrongTryDoesNotExtendTheFlowOrItsTries() {
        Flow flow = codes.startFlow(REGISTER, EMAIL);
        Set<String> keys = redis.keys("*" + flow.id() + "*");
        keys.forEach(key -> redis.expire(key, Duration.ofSeconds(100)));

        codes.verifyCode(REGISTER, flow.id(), EMAIL, differentFrom(flow.code()));

        assertThat(keys).hasSize(2).allSatisfy(key -> assertThat(redis.getExpire(key, TimeUnit.SECONDS)).isBetween(1L, 100L));
    }

    @Test
    void codeIsNotStoredAsPlainText() {
        Flow flow = codes.startFlow(REGISTER, EMAIL);

        assertThat(redis.keys("*" + flow.id() + "*")).isNotEmpty().allSatisfy(key -> {
            assertThat(key).doesNotContain(flow.code());
            assertThat(redis.opsForValue().get(key)).isNotEmpty().doesNotContain(flow.code());
        });
    }

    private void wrongTries(String email, int count) {
        Flow flow = null;
        for (int wrongTry = 0; wrongTry < count; wrongTry++) {
            if (wrongTry % 5 == 0) {
                flow = codes.startFlow(REGISTER, email);
            }
            codes.verifyCode(REGISTER, flow.id(), email, differentFrom(flow.code()));
        }
    }

    private void wrongTriesOn(Flow flow, int count) {
        for (int wrongTry = 0; wrongTry < count; wrongTry++) {
            codes.verifyCode(REGISTER, flow.id(), EMAIL, differentFrom(flow.code()));
        }
    }

    private static List<Boolean> atOnce(int requests, Callable<Boolean> request) throws Exception {
        CountDownLatch start = new CountDownLatch(1);
        try (ExecutorService threads = Executors.newFixedThreadPool(requests)) {
            List<Future<Boolean>> results = new ArrayList<>();
            for (int i = 0; i < requests; i++) {
                results.add(threads.submit(() -> {
                    start.await();
                    return request.call();
                }));
            }
            start.countDown();

            List<Boolean> answers = new ArrayList<>();
            for (Future<Boolean> result : results) {
                answers.add(result.get(30, TimeUnit.SECONDS));
            }
            return answers;
        }
    }

    static String differentFrom(String code) {
        return code.equals("000000") ? "000001" : "000000";
    }
}
