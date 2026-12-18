package net.sqrll.auth;

import net.sqrll.auth.signin.AuthCodeStore;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.data.redis.core.StringRedisTemplate;

import java.util.concurrent.TimeUnit;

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
        String code = codes.generateSignInCode("only-once@example.com");

        assertThat(codes.verifySignInCode("only-once@example.com", code)).isTrue();
        assertThat(codes.verifySignInCode("only-once@example.com", code)).isFalse();
    }

    @Test
    void emailWithoutCodeIsRejected() {
        assertThat(codes.verifySignInCode("no-code@example.com", "000000")).isFalse();
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "00", "0000000", "abcdef", "FLUSHDB", "SHUTDOWN"})
    void malformedCodeIsRejectedAndKeepsTheStoredCode(String malformed) {
        String code = codes.generateSignInCode("malformed@example.com");

        assertThat(codes.verifySignInCode("malformed@example.com", malformed)).isFalse();
        assertThat(codes.verifySignInCode("malformed@example.com", code)).isTrue();
    }

    @Test
    void almostRightCodeIsRejected() {
        String code = codes.generateSignInCode("almost@example.com");

        assertThat(codes.verifySignInCode("almost@example.com", code.substring(0, 5))).isFalse();
        assertThat(codes.verifySignInCode("almost@example.com", code + "0")).isFalse();
        assertThat(codes.verifySignInCode("almost@example.com", code)).isTrue();
    }

    @Test
    void newCodeReplacesThePreviousOne() {
        String first = codes.generateSignInCode("replaced@example.com");
        String second = codes.generateSignInCode("replaced@example.com");
        // One time in a million both codes are the same
        assumeFalse(first.equals(second));

        assertThat(codes.verifySignInCode("replaced@example.com", first)).isFalse();
        assertThat(codes.verifySignInCode("replaced@example.com", second)).isTrue();
    }

    @Test
    void codeOfAnotherEmailIsRejected() {
        String code = codes.generateSignInCode("owner@example.com");
        String otherCode = codes.generateSignInCode("other@example.com");
        // One time in a million both codes are the same
        assumeFalse(code.equals(otherCode));

        assertThat(codes.verifySignInCode("other@example.com", code)).isFalse();
        assertThat(codes.verifySignInCode("owner@example.com", code)).isTrue();
    }

    @Test
    void codeExpiresWithinTenMinutes() {
        codes.generateSignInCode("expiring@example.com");

        assertThat(redis.getExpire(storedKey("expiring@example.com"), TimeUnit.SECONDS)).isBetween(540L, 600L);
    }

    @Test
    void codeIsNotStoredAsPlainText() {
        String code = codes.generateSignInCode("hashed@example.com");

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
