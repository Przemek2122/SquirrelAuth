package net.sqrll.auth;

import jakarta.servlet.http.Cookie;
import net.sqrll.auth.signin.AuthCodeStore;
import net.sqrll.auth.signin.AuthCodeStore.Flow;
import net.sqrll.auth.user.AppUser;
import net.sqrll.auth.user.UserRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Import;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.http.MediaType;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;
import org.springframework.validation.FieldError;
import org.springframework.web.bind.MethodArgumentNotValidException;

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

import static net.sqrll.auth.AuthCodeStoreTest.differentFrom;
import static net.sqrll.auth.signin.AuthCodeStore.Purpose.LOGIN;
import static net.sqrll.auth.signin.AuthCodeStore.Purpose.REGISTER;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.tuple;
import static org.hamcrest.Matchers.matchesPattern;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.cookie;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

// Each test uses its own email, because the tests share one database
@SpringBootTest
@AutoConfigureMockMvc
@Import(TestcontainersConfiguration.class)
class RegistrationTest {
    private static final String PASSWORD = "correct-horse-battery";
    static final String REGISTER_FLOW = "__Host-register_flow";
    static final String LOGIN_FLOW = "__Host-login_flow";
    // 256 characters in a valid form: one over the limit, so only the length limit rejects it
    static final String LONG_EMAIL = "a".repeat(64) + "@" + ("b".repeat(59) + ".").repeat(3) + "example.com";

    @Value("${app.mail.frontend-url}")
    String frontendUrl;
    @Autowired
    MockMvc mockMvc;
    @Autowired
    UserRepository users;
    @Autowired
    PasswordEncoder encoder;
    @Autowired
    AuthCodeStore codes;
    @Autowired
    StringRedisTemplate redis;
    @MockitoBean
    JavaMailSender mailSender;

    // Of the last start; sent with every finish
    private Cookie flowCookie;

    // The mail limit counts per client address alone, and every request here comes from the same one
    @BeforeEach
    void resetMailLimit() {
        redis.delete(redis.keys("mail:*"));
    }

    @Test
    void correctCodeCreatesAccount() throws Exception {
        String code = startAndReadCode("good-code@example.com");

        finish("good-code@example.com", code, PASSWORD, PASSWORD).andExpect(status().isCreated());

        var user = users.findByEmail("good-code@example.com").orElseThrow();
        assertThat(encoder.matches(PASSWORD, user.getPasswordHash())).isTrue();
    }

    @Test
    void wrongCodeCreatesNoAccount() throws Exception {
        String code = startAndReadCode("wrong-code@example.com");

        finish("wrong-code@example.com", differentFrom(code), PASSWORD, PASSWORD)
                .andExpect(status().isBadRequest())
                .andExpect(cookie().doesNotExist(REGISTER_FLOW));

        assertThat(users.existsByEmail("wrong-code@example.com")).isFalse();
    }

    @Test
    void mistypedPasswordDoesNotUseUpTheCode() throws Exception {
        String code = startAndReadCode("mistyped@example.com");

        finish("mistyped@example.com", code, PASSWORD, "something-else")
                .andExpect(status().isBadRequest())
                .andExpect(cookie().doesNotExist(REGISTER_FLOW));
        assertThat(users.existsByEmail("mistyped@example.com")).isFalse();

        finish("mistyped@example.com", code, PASSWORD, PASSWORD).andExpect(status().isCreated());
    }

    // The same status and body as for an email without an account, so it doesn't reveal that the account exists
    @Test
    void wrongCodeForExistingAccountIsRejectedToo() throws Exception {
        String code = startAndReadCode("existing@example.com");
        finish("existing@example.com", code, PASSWORD, PASSWORD).andExpect(status().isCreated());

        String wrongCode = differentFrom(code);
        String answerForNewEmail = finish("no-account@example.com", wrongCode, PASSWORD, PASSWORD)
                .andExpect(status().isBadRequest())
                .andReturn().getResponse().getContentAsString();
        finish("existing@example.com", wrongCode, PASSWORD, PASSWORD)
                .andExpect(status().isBadRequest())
                .andExpect(content().string(answerForNewEmail));
    }

    // register_start stores a code for an existing account too, so such an account can have a valid one
    @Test
    void correctCodeForExistingAccountIsRejectedToo() throws Exception {
        users.save(new AppUser("code-existing@example.com", encoder.encode(PASSWORD)));
        Flow flow = codes.startFlow(REGISTER, "code-existing@example.com");
        flowCookie = new Cookie(REGISTER_FLOW, flow.id());

        String answerForNewEmail = finish("code-new@example.com", flow.code(), PASSWORD, PASSWORD)
                .andExpect(status().isBadRequest())
                .andReturn().getResponse().getContentAsString();
        finish("code-existing@example.com", flow.code(), PASSWORD, PASSWORD)
                .andExpect(status().isBadRequest())
                .andExpect(content().string(answerForNewEmail));

        // Used up, so the request did check this code
        assertThat(codes.verifyCode(REGISTER, flow.id(), "code-existing@example.com", flow.code())).isFalse();
    }

    @Test
    void codeWithoutTheFlowCookieCreatesNoAccount() throws Exception {
        String code = startAndReadCode("no-cookie@example.com");
        flowCookie = null;

        finish("no-cookie@example.com", code, PASSWORD, PASSWORD).andExpect(status().isBadRequest());

        assertThat(users.existsByEmail("no-cookie@example.com")).isFalse();
    }

    // The same status and body as for a wrong code, so the answer does not say the flow is gone
    @Test
    void rightCodeAfterFiveWrongTriesCreatesNoAccount() throws Exception {
        String code = startAndReadCode("five-tries@example.com");

        String answerForWrongCode = "";
        for (int wrongTry = 1; wrongTry <= 5; wrongTry++) {
            answerForWrongCode = finish("five-tries@example.com", differentFrom(code), PASSWORD, PASSWORD)
                    .andExpect(status().isBadRequest())
                    .andReturn().getResponse().getContentAsString();
        }
        finish("five-tries@example.com", code, PASSWORD, PASSWORD)
                .andExpect(status().isBadRequest())
                .andExpect(content().string(answerForWrongCode));

        assertThat(users.existsByEmail("five-tries@example.com")).isFalse();
    }

    @Test
    void longCodeAfterManyWrongTriesCreatesAccount() throws Exception {
        for (int flow = 1; flow <= 5; flow++) {
            Flow guessed = codes.startFlow(REGISTER, "long-code@example.com");
            for (int wrongTry = 1; wrongTry <= 5; wrongTry++) {
                codes.verifyCode(REGISTER, guessed.id(), "long-code@example.com", differentFrom(guessed.code()));
            }
        }

        String code = startAndReadCode("long-code@example.com");
        assertThat(code).hasSize(9);

        finish("long-code@example.com", code, PASSWORD, PASSWORD).andExpect(status().isCreated());
    }

    // A second start, from this or another browser, must not cancel the first one
    @Test
    void laterStartForTheSameEmailKeepsTheEarlierFlow() throws Exception {
        Flow earlier = codes.startFlow(REGISTER, "two-flows@example.com");
        start("two-flows@example.com").andExpect(status().isAccepted());
        flowCookie = new Cookie(REGISTER_FLOW, earlier.id());

        finish("two-flows@example.com", earlier.code(), PASSWORD, PASSWORD).andExpect(status().isCreated());
    }

    @Test
    void startSetsAFlowCookieThatScriptsAndOtherSitesCannotUse() throws Exception {
        start("cookie@example.com")
                .andExpect(cookie().value(REGISTER_FLOW, matchesPattern("[0-9a-f]{32}")))
                .andExpect(cookie().httpOnly(REGISTER_FLOW, true))
                .andExpect(cookie().secure(REGISTER_FLOW, true))
                .andExpect(cookie().sameSite(REGISTER_FLOW, "Strict"))
                .andExpect(cookie().path(REGISTER_FLOW, "/"))
                .andExpect(cookie().maxAge(REGISTER_FLOW, 600));
    }

    // A cookie only for emails with an account would show which emails have one
    @Test
    void loginStartSetsTheSameFlowCookieWithAndWithoutAnAccount() throws Exception {
        users.save(new AppUser("login-known@example.com", encoder.encode(PASSWORD)));

        for (String email : List.of("login-known@example.com", "login-unknown@example.com")) {
            loginStart(email)
                    .andExpect(status().isAccepted())
                    .andExpect(cookie().value(LOGIN_FLOW, matchesPattern("[0-9a-f]{32}")))
                    .andExpect(cookie().httpOnly(LOGIN_FLOW, true))
                    .andExpect(cookie().secure(LOGIN_FLOW, true))
                    .andExpect(cookie().sameSite(LOGIN_FLOW, "Strict"))
                    .andExpect(cookie().path(LOGIN_FLOW, "/"))
                    .andExpect(cookie().maxAge(LOGIN_FLOW, 600));
        }
    }

    @Test
    void finishedRegistrationRemovesTheFlowCookie() throws Exception {
        String code = startAndReadCode("cookie-removed@example.com");

        finish("cookie-removed@example.com", code, PASSWORD, PASSWORD)
                .andExpect(status().isCreated())
                .andExpect(cookie().value(REGISTER_FLOW, ""))
                .andExpect(cookie().secure(REGISTER_FLOW, true))
                .andExpect(cookie().path(REGISTER_FLOW, "/"))
                .andExpect(cookie().maxAge(REGISTER_FLOW, 0));
    }

    @Test
    void loginFlowCannotFinishARegistration() throws Exception {
        users.save(new AppUser("login-code@example.com", encoder.encode(PASSWORD)));
        Cookie loginFlow = loginStart("login-code@example.com")
                .andExpect(status().isAccepted())
                .andReturn().getResponse().getCookie(LOGIN_FLOW);
        String loginCode = readMailedCode();
        flowCookie = new Cookie(REGISTER_FLOW, loginFlow.getValue());

        finish("login-code@example.com", loginCode, "another-password", "another-password")
                .andExpect(status().isBadRequest());

        // Still unused, so the registration did not read the login flow
        assertThat(codes.verifyCode(LOGIN, loginFlow.getValue(), "login-code@example.com", loginCode)).isTrue();
        var user = users.findByEmail("login-code@example.com").orElseThrow();
        assertThat(encoder.matches(PASSWORD, user.getPasswordHash())).isTrue();
    }

    @Test
    void startAnswersTheSameForNewAndExistingEmail() throws Exception {
        users.save(new AppUser("has-account@example.com", encoder.encode(PASSWORD)));

        String answerForNewEmail = start("never-seen@example.com")
                .andExpect(status().isAccepted())
                .andExpect(cookie().exists(REGISTER_FLOW))
                .andReturn().getResponse().getContentAsString();
        start("has-account@example.com")
                .andExpect(status().isAccepted())
                .andExpect(cookie().exists(REGISTER_FLOW))
                .andExpect(content().string(answerForNewEmail));
    }

    @Test
    void mismatchedPasswordsGetTheSameAnswerForNewAndExistingEmail() throws Exception {
        users.save(new AppUser("mismatch-existing@example.com", encoder.encode(PASSWORD)));

        String answerForNewEmail = finish("mismatch-new@example.com", "000000", PASSWORD, "something-else")
                .andExpect(status().isBadRequest())
                .andReturn().getResponse().getContentAsString();
        finish("mismatch-existing@example.com", "000000", PASSWORD, "something-else")
                .andExpect(status().isBadRequest())
                .andExpect(content().string(answerForNewEmail));
    }

    @Test
    void emailIsLowercasedBeforeUse() throws Exception {
        String code = startAndReadCode("Mixed-Case@Example.com");

        finish("mixed-case@EXAMPLE.com", code, PASSWORD, PASSWORD).andExpect(status().isCreated());

        assertThat(users.existsByEmail("mixed-case@example.com")).isTrue();
    }

    @Test
    void mailsLinkToTheFrontend() throws Exception {
        users.save(new AppUser("linked-account@example.com", encoder.encode(PASSWORD)));

        start("linked-new@example.com").andExpect(status().isAccepted());
        start("linked-account@example.com").andExpect(status().isAccepted());

        var mail = ArgumentCaptor.forClass(SimpleMailMessage.class);
        verify(mailSender, times(2)).send(mail.capture());
        assertThat(mail.getAllValues()).allSatisfy(sent -> assertThat(sent.getText()).contains(frontendUrl));
    }

    @Test
    void mailForExistingAccountHasNoCode() throws Exception {
        users.save(new AppUser("no-code-mail@example.com", encoder.encode(PASSWORD)));

        start("no-code-mail@example.com").andExpect(status().isAccepted());

        var mail = ArgumentCaptor.forClass(SimpleMailMessage.class);
        verify(mailSender).send(mail.capture());
        assertThat(mail.getValue().getTo()).containsExactly("no-code-mail@example.com");
        assertThat(mail.getValue().getText()).doesNotContain("Your code:");
    }

    @Test
    void startRejectsInvalidEmail() throws Exception {
        expectInvalid(start("not-an-email"), "email", "Email");
        expectInvalid(start(""), "email", "NotBlank");
        expectInvalid(start(LONG_EMAIL), "email", "Size");
    }

    @Test
    void finishRejectsFieldsOutsideTheirLimits() throws Exception {
        String tooLong = "x".repeat(256);

        expectInvalid(finish("not-an-email", "000000", PASSWORD, PASSWORD), "email", "Email");
        expectInvalid(finish(LONG_EMAIL, "000000", PASSWORD, PASSWORD), "email", "Size");
        expectInvalid(finish("limits@example.com", "00000", PASSWORD, PASSWORD), "code", "Size");
        expectInvalid(finish("limits@example.com", "0000000000", PASSWORD, PASSWORD), "code", "Size");
        expectInvalid(finish("limits@example.com", "000000", "1234567", PASSWORD), "password", "Password");
        expectInvalid(finish("limits@example.com", "000000", tooLong, PASSWORD), "password", "Password");
        expectInvalid(finish("limits@example.com", "000000", PASSWORD, "1234567"), "password_repeat", "Password");
        expectInvalid(finish("limits@example.com", "000000", PASSWORD, tooLong), "password_repeat", "Password");
        for (String field : List.of("email", "code", "password", "password_repeat")) {
            expectInvalid(finishWithout(field), field, "NotBlank");
        }
    }

    private ResultActions finishWithout(String missing) throws Exception {
        return mockMvc.perform(post("/api/auth/email/register_finish").contextPath("/api")
                .contentType(MediaType.APPLICATION_JSON)
                .content(finishBodyWithout(missing, PASSWORD)));
    }

    /** The body of a `_finish` request that sets a password, with one field left out. */
    static String finishBodyWithout(String missing, String password) {
        var fields = new HashMap<>(Map.of(
                "email", "limits@example.com", "code", "000000", "password", password, "password_repeat", password));
        fields.remove(missing);
        return fields.entrySet().stream()
                .map(field -> "\"%s\": \"%s\"".formatted(field.getKey(), field.getValue()))
                .collect(Collectors.joining(", ", "{", "}"));
    }

    // Names the field and the rule, so a 400 from the service or from another rule does not count
    static void expectInvalid(ResultActions result, String field, String rule) throws Exception {
        result.andExpect(status().isBadRequest()).andExpect(answer -> {
            assertThat(answer.getResolvedException()).isInstanceOf(MethodArgumentNotValidException.class);
            var errors = ((MethodArgumentNotValidException) answer.getResolvedException()).getFieldErrors();
            assertThat(errors).extracting(FieldError::getField, FieldError::getCode).containsExactly(tuple(field, rule));
        });
    }

    private ResultActions start(String email) throws Exception {
        ResultActions result = mockMvc.perform(post("/api/auth/email/register_start").contextPath("/api")
                .contentType(MediaType.APPLICATION_JSON)
                .content("""
                        {"email": "%s"}
                        """.formatted(email)));
        flowCookie = result.andReturn().getResponse().getCookie(REGISTER_FLOW);
        return result;
    }

    private ResultActions loginStart(String email) throws Exception {
        return mockMvc.perform(post("/api/auth/email/login_start").contextPath("/api")
                .contentType(MediaType.APPLICATION_JSON)
                .content("""
                        {"email": "%s", "password": "%s"}
                        """.formatted(email, PASSWORD)));
    }

    private String startAndReadCode(String email) throws Exception {
        start(email).andExpect(status().isAccepted());
        return readMailedCode();
    }

    private String readMailedCode() {
        var mail = ArgumentCaptor.forClass(SimpleMailMessage.class);
        verify(mailSender).send(mail.capture());
        var code = Pattern.compile("Your code: '([A-Z0-9]{6,9})'").matcher(mail.getValue().getText());
        assertThat(code.find()).as("the mail contains a code").isTrue();
        return code.group(1);
    }

    private ResultActions finish(String email, String code, String password, String repeated) throws Exception {
        var request = post("/api/auth/email/register_finish").contextPath("/api")
                .contentType(MediaType.APPLICATION_JSON)
                .content("""
                        {"email": "%s", "code": "%s", "password": "%s", "password_repeat": "%s"}
                        """.formatted(email, code, password, repeated));
        if (flowCookie != null) {
            request.cookie(flowCookie);
        }
        return mockMvc.perform(request);
    }
}
