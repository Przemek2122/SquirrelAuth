package net.sqrll.auth;

import net.sqrll.auth.signin.AuthCodeStore;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.data.redis.core.StringRedisTemplate;

import java.util.Locale;
import java.util.concurrent.TimeUnit;
import java.util.stream.Collectors;
import java.util.stream.IntStream;

import static net.sqrll.auth.signin.AuthCodeStore.Purpose.LOGIN;
import static net.sqrll.auth.signin.AuthCodeStore.Purpose.REGISTER;
import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assumptions.assumeFalse;

@SpringBootTest
@Import(TestcontainersConfiguration.class)
class AuthCodeStoreTest {
    @Autowired
    AuthCodeStore codes;
    @Autowired
    StringRedisTemplate redis;

    @Test
    void codeWorksOnlyOnce() {
        String code = codes.generateSignInCode(REGISTER, "only-once@example.com");

        assertThat(codes.verifySignInCode(REGISTER, "only-once@example.com", code)).isTrue();
        assertThat(codes.verifySignInCode(REGISTER, "only-once@example.com", code)).isFalse();
    }

    @Test
    void codeTypedInSmallLettersWorks() {
        String code = codes.generateSignInCode(REGISTER, "small-letters@example.com");

        assertThat(codes.verifySignInCode(REGISTER, "small-letters@example.com", code.toLowerCase(Locale.ROOT))).isTrue();
    }

    @Test
    void emailWithoutCodeIsRejected() {
        assertThat(codes.verifySignInCode(REGISTER, "no-code@example.com", "000000")).isFalse();
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "00", "0000000", "abcdef", "FLUSHDB", "SHUTDOWN"})
    void malformedCodeIsRejectedAndKeepsTheStoredCode(String malformed) {
        String code = codes.generateSignInCode(REGISTER, "malformed@example.com");

        assertThat(codes.verifySignInCode(REGISTER, "malformed@example.com", malformed)).isFalse();
        assertThat(codes.verifySignInCode(REGISTER, "malformed@example.com", code)).isTrue();
    }

    @Test
    void almostRightCodeIsRejected() {
        String code = codes.generateSignInCode(REGISTER, "almost@example.com");

        assertThat(codes.verifySignInCode(REGISTER, "almost@example.com", code.substring(0, 5))).isFalse();
        assertThat(codes.verifySignInCode(REGISTER, "almost@example.com", code + "0")).isFalse();
        assertThat(codes.verifySignInCode(REGISTER, "almost@example.com", code)).isTrue();
    }

    @Test
    void newCodeReplacesThePreviousOne() {
        String first = codes.generateSignInCode(REGISTER, "replaced@example.com");
        String second = codes.generateSignInCode(REGISTER, "replaced@example.com");
        // One time in two billion both codes are the same
        assumeFalse(first.equals(second));

        assertThat(codes.verifySignInCode(REGISTER, "replaced@example.com", first)).isFalse();
        assertThat(codes.verifySignInCode(REGISTER, "replaced@example.com", second)).isTrue();
    }

    @Test
    void codeOfAnotherEmailIsRejected() {
        String code = codes.generateSignInCode(REGISTER, "owner@example.com");
        String otherCode = codes.generateSignInCode(REGISTER, "other@example.com");
        // One time in two billion both codes are the same
        assumeFalse(code.equals(otherCode));

        assertThat(codes.verifySignInCode(REGISTER, "other@example.com", code)).isFalse();
        assertThat(codes.verifySignInCode(REGISTER, "owner@example.com", code)).isTrue();
    }

    @Test
    void codeOfOnePurposeDoesNotTouchTheOther() {
        String loginCode = codes.generateSignInCode(LOGIN, "purposes@example.com");
        String registerCode = codes.generateSignInCode(REGISTER, "purposes@example.com");
        // One time in two billion both codes are the same
        assumeFalse(loginCode.equals(registerCode));

        assertThat(codes.verifySignInCode(LOGIN, "purposes@example.com", registerCode)).isFalse();
        assertThat(codes.verifySignInCode(LOGIN, "purposes@example.com", loginCode)).isTrue();
        assertThat(codes.verifySignInCode(REGISTER, "purposes@example.com", registerCode)).isTrue();
    }

    @Test
    void codeHasSixCapitalLettersOrDigits() {
        // Many codes at once, because one code alone could be all digits or all letters by chance
        String manyCodes = IntStream.range(0, 20)
                .mapToObj(i -> codes.generateSignInCode(REGISTER, "format@example.com"))
                .collect(Collectors.joining());

        assertThat(manyCodes).matches("[A-Z0-9]{120}").containsPattern("[A-Z]").containsPattern("[0-9]");
    }

    @Test
    void codeExpiresWithinTenMinutes() {
        codes.generateSignInCode(REGISTER, "expiring@example.com");

        assertThat(redis.getExpire(storedKey("expiring@example.com"), TimeUnit.SECONDS)).isBetween(540L, 600L);
    }

    @Test
    void codeIsNotStoredAsPlainText() {
        String code = codes.generateSignInCode(REGISTER, "hashed@example.com");

        String key = storedKey("hashed@example.com");
        assertThat(key).doesNotContain(code);
        assertThat(redis.opsForValue().get(key)).isNotEmpty().doesNotContain(code);
    }

    // Found by the email, so the test still works if the key gets a prefix
    private String storedKey(String email) {
        var keys = redis.keys("*" + email + "*");
        assertThat(keys).hasSize(1);
        return keys.iterator().next();
    }
}
