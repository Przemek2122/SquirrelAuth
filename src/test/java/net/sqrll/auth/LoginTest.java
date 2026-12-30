package net.sqrll.auth;

import jakarta.servlet.http.Cookie;
import net.sqrll.auth.signin.AuthCodeStore;
import net.sqrll.auth.signin.AuthCodeStore.Flow;
import net.sqrll.auth.user.AppUser;
import net.sqrll.auth.user.UserRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.ArgumentCaptor;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Import;
import org.springframework.dao.OptimisticLockingFailureException;
import org.springframework.data.redis.core.RedisCallback;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.MailSendException;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.context.bean.override.mockito.MockitoSpyBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.ResultActions;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.test.web.servlet.request.RequestPostProcessor;

import org.springframework.web.bind.MethodArgumentNotValidException;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.regex.Pattern;
import java.util.stream.Stream;

import static net.sqrll.auth.AuthCodeStoreTest.differentFrom;
import static net.sqrll.auth.TokenStoreTest.keyOf;
import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.matchesPattern;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.Mockito.clearInvocations;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mockingDetails;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.cookie;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

// Each test uses its own email, because the tests share one database
@SpringBootTest(properties = {
        "app.rate-limit.user.limit=" + LoginTest.USER_LIMIT,
        "app.rate-limit.user.window=" + LoginTest.USER_WINDOW + "s",
        "app.rate-limit.logout.limit=" + LoginTest.LOGOUT_LIMIT,
})
@AutoConfigureMockMvc
@Import(TestcontainersConfiguration.class)
@ExtendWith(OutputCaptureExtension.class)
class LoginTest {
    // Above the number of requests of any other test, so only the limit tests reach it
    static final int USER_LIMIT = 8;
    static final int LOGOUT_LIMIT = 3;
    static final int USER_WINDOW = 90;

    private static final String PASSWORD = "correct-horse-battery";
    private static final String LOGIN_FLOW = "__Host-login_flow";
    private static final String CSRF_COOKIE = "__Host-XSRF-TOKEN";
    private static final String CSRF_HEADER = "X-XSRF-TOKEN";
    private static final String TOKEN = "__Host-token";
    private static final String TOKEN_FORMAT = "[A-Za-z0-9_-]{128}";
    private static final long LIFETIME = Duration.ofHours(24).toSeconds();

    @Value("${app.mail.frontend-url}")
    String frontendUrl;
    @Autowired
    MockMvc mockMvc;
    @MockitoSpyBean
    UserRepository users;
    @Autowired
    PasswordEncoder encoder;
    @Autowired
    StringRedisTemplate redis;
    @Autowired
    JdbcTemplate database;
    @MockitoSpyBean
    AuthCodeStore codes;
    @MockitoBean
    JavaMailSender mailSender;

    // Given with the last sign-in by signIn
    private Cookie csrf;

    // Of the last login_start, mailed or not
    private final AtomicReference<Flow> lastFlow = new AtomicReference<>();

    @BeforeEach
    void emptyRedisAndKeepFlows() {
        redis.execute((RedisCallback<Void>) connection -> {
            connection.serverCommands().flushDb();
            return null;
        });
        doAnswer(invocation -> {
            Flow flow = (Flow) invocation.callRealMethod();
            lastFlow.set(flow);
            return flow;
        }).when(codes).startFlow(any(), any(), anyInt());
    }

    @Test
    void rightPasswordAndCodeSignTheUserIn() throws Exception {
        AppUser user = account("signs-in@example.com");
        Cookie flow = loginStart("signs-in@example.com", PASSWORD);

        MvcResult finished = loginFinish("signs-in@example.com", readMailedCode(), flow)
                .andExpect(status().isOk())
                .andExpect(cookie().value(TOKEN, matchesPattern(TOKEN_FORMAT)))
                .andExpect(cookie().httpOnly(TOKEN, true))
                .andExpect(cookie().secure(TOKEN, true))
                .andExpect(cookie().sameSite(TOKEN, "Strict"))
                .andExpect(cookie().path(TOKEN, "/"))
                .andExpect(cookie().maxAge(TOKEN, (int) LIFETIME))
                // The token is only in the cookie, where scripts of a page cannot read it
                .andExpect(content().string(""))
                .andReturn();

        me(finished.getResponse().getCookie(TOKEN))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.public_id").value(user.getPublicId()))
                .andExpect(jsonPath("$.name").value(user.getName()))
                .andExpect(jsonPath("$.email").value("signs-in@example.com"))
                .andExpect(jsonPath("$.role").value("user"))
                .andExpect(jsonPath("$.length()").value(4));
    }

    @Test
    void finishedLoginRemovesTheFlowCookie() throws Exception {
        account("flow-removed@example.com");
        Cookie flow = loginStart("flow-removed@example.com", PASSWORD);

        loginFinish("flow-removed@example.com", readMailedCode(), flow)
                .andExpect(cookie().value(LOGIN_FLOW, ""))
                .andExpect(cookie().secure(LOGIN_FLOW, true))
                .andExpect(cookie().path(LOGIN_FLOW, "/"))
                .andExpect(cookie().maxAge(LOGIN_FLOW, 0));
    }

    @Test
    void emailInOtherLetterCaseSignsIn() throws Exception {
        account("letter-case@example.com");
        Cookie flow = loginStart("Letter-Case@Example.com", PASSWORD);

        loginFinish("LETTER-CASE@example.com", readMailedCode(), flow).andExpect(status().isOk());
    }

    // The only length check before the password is hashed
    @Test
    void loginStartRejectsAPasswordOutsideTheAllowedLength() throws Exception {
        account("password-length@example.com");
        int flows = redis.keys("flow:*").size();

        for (String password : List.of("1234567", "x".repeat(256), "")) {
            loginStartOf("password-length@example.com", password)
                    .andExpect(status().isBadRequest())
                    .andExpect(answer -> assertThat(answer.getResolvedException())
                            .isInstanceOf(MethodArgumentNotValidException.class));
        }
        assertThat(redis.keys("flow:*")).as("no flow was started").hasSize(flows);

        for (String password : List.of("12345678", "x".repeat(255))) {
            loginStartOf("password-length@example.com", password).andExpect(status().isAccepted());
        }
    }

    // Any difference would show which emails have an account, or that a guessed password was right
    @Test
    void loginStartAnswersTheSameForEveryAccountAndPassword() throws Exception {
        account("same-answer@example.com");
        account("same-answer-disabled@example.com");
        disable("same-answer-disabled@example.com");

        List<String> headersOfTheFirstAnswer = null;
        for (String[] sent : List.of(
                new String[] {"same-answer@example.com", PASSWORD},
                new String[] {"same-answer@example.com", "not-the-password"},
                new String[] {"same-answer-disabled@example.com", PASSWORD},
                new String[] {"same-answer-unknown@example.com", PASSWORD})) {
            MvcResult answer = mockMvc.perform(post("/api/auth/email/login_start").contextPath("/api")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("""
                                    {"email": "%s", "password": "%s"}
                                    """.formatted(sent[0], sent[1])))
                    .andExpect(status().isAccepted())
                    .andExpect(content().string(""))
                    .andExpect(cookie().value(LOGIN_FLOW, matchesPattern("[0-9a-f]{32}")))
                    .andExpect(cookie().httpOnly(LOGIN_FLOW, true))
                    .andExpect(cookie().secure(LOGIN_FLOW, true))
                    .andExpect(cookie().sameSite(LOGIN_FLOW, "Strict"))
                    .andExpect(cookie().path(LOGIN_FLOW, "/"))
                    .andExpect(cookie().maxAge(LOGIN_FLOW, 600))
                    .andReturn();

            List<String> headers = List.copyOf(answer.getResponse().getHeaderNames());
            headersOfTheFirstAnswer = headersOfTheFirstAnswer != null ? headersOfTheFirstAnswer : headers;
            assertThat(headers).as(sent[0] + " " + sent[1]).containsExactlyInAnyOrderElementsOf(headersOfTheFirstAnswer);
            assertThat(redis.getExpire("flow:login:" + answer.getResponse().getCookie(LOGIN_FLOW).getValue())).isBetween(590L, 600L);
        }
    }

    @Test
    void wrongPasswordSendsNoCode() throws Exception {
        account("wrong-password@example.com");

        loginStart("wrong-password@example.com", "not-the-password");

        verify(mailSender, never()).send(any(SimpleMailMessage.class));
    }

    // Only a right password sends a mail: an error of the mail server must not show it was right
    @Test
    void rightPasswordIsAnsweredTheSameWhenTheMailCannotBeSent() throws Exception {
        account("mail-down@example.com");
        doThrow(new MailSendException("down")).when(mailSender).send(any(SimpleMailMessage.class));

        loginStart("mail-down@example.com", PASSWORD);

        verify(mailSender).send(any(SimpleMailMessage.class));
    }

    // The password must be needed too: a code somebody guessed is not enough
    @Test
    void codeOfAFlowStartedWithAWrongPasswordSignsNobodyIn() throws Exception {
        account("guessed-code@example.com");
        Cookie flow = loginStart("guessed-code@example.com", "not-the-password");

        loginFinish("guessed-code@example.com", lastFlow.get().code(), flow)
                .andExpect(status().isBadRequest())
                .andExpect(cookie().doesNotExist(TOKEN));
    }

    @Test
    void mailLinksToTheFrontend() throws Exception {
        account("linked-login@example.com");

        loginStart("linked-login@example.com", PASSWORD);

        var mail = ArgumentCaptor.forClass(SimpleMailMessage.class);
        verify(mailSender).send(mail.capture());
        assertThat(mail.getValue().getText()).contains(frontendUrl);
    }

    @Test
    void emailWithoutAnAccountGetsNoCodeAndCannotSignIn() throws Exception {
        Cookie flow = loginStart("no-account@example.com", PASSWORD);

        verify(mailSender, never()).send(any(SimpleMailMessage.class));
        loginFinish("no-account@example.com", lastFlow.get().code(), flow)
                .andExpect(status().isBadRequest())
                .andExpect(cookie().doesNotExist(TOKEN));
    }

    @Test
    void disabledAccountGetsNoCode() throws Exception {
        account("disabled@example.com");
        disable("disabled@example.com");

        loginStart("disabled@example.com", PASSWORD);

        verify(mailSender, never()).send(any(SimpleMailMessage.class));
    }

    @Test
    void accountDisabledAfterTheCodeWasSentCannotSignIn() throws Exception {
        account("disabled-later@example.com");
        Cookie flow = loginStart("disabled-later@example.com", PASSWORD);
        String code = readMailedCode();
        disable("disabled-later@example.com");

        loginFinish("disabled-later@example.com", code, flow)
                .andExpect(status().isBadRequest())
                .andExpect(cookie().doesNotExist(TOKEN));
    }

    @Test
    void wrongCodeSignsNobodyInAndKeepsTheFlow() throws Exception {
        account("wrong-code-login@example.com");
        Cookie flow = loginStart("wrong-code-login@example.com", PASSWORD);
        String code = readMailedCode();

        loginFinish("wrong-code-login@example.com", differentFrom(code), flow)
                .andExpect(status().isBadRequest())
                .andExpect(cookie().doesNotExist(TOKEN))
                .andExpect(cookie().doesNotExist(LOGIN_FLOW));
        assertThat(redis.keys("token:*")).isEmpty();

        loginFinish("wrong-code-login@example.com", code, flow).andExpect(status().isOk());
    }

    @Test
    void rightCodeSignsInOnlyOnce() throws Exception {
        account("code-once@example.com");
        Cookie flow = loginStart("code-once@example.com", PASSWORD);
        String code = readMailedCode();

        loginFinish("code-once@example.com", code, flow).andExpect(status().isOk());
        loginFinish("code-once@example.com", code, flow)
                .andExpect(status().isBadRequest())
                .andExpect(cookie().doesNotExist(TOKEN));
    }

    // Somebody who read the mail but did not start the login has the code and no cookie
    @Test
    void rightCodeWithoutTheFlowCookieSignsNobodyIn() throws Exception {
        account("no-cookie-login@example.com");
        loginStart("no-cookie-login@example.com", PASSWORD);

        loginFinish("no-cookie-login@example.com", readMailedCode(), null)
                .andExpect(status().isBadRequest())
                .andExpect(cookie().doesNotExist(TOKEN));
    }

    @Test
    void codeOfOneAccountDoesNotSignInAnother() throws Exception {
        account("code-owner@example.com");
        account("code-target@example.com");
        Cookie flow = loginStart("code-owner@example.com", PASSWORD);

        loginFinish("code-target@example.com", readMailedCode(), flow)
                .andExpect(status().isBadRequest())
                .andExpect(cookie().doesNotExist(TOKEN));
    }

    @Test
    void registrationFlowCannotFinishALogin() throws Exception {
        account("register-flow@example.com");
        Flow registration = codes.startFlow(AuthCodeStore.Purpose.REGISTER, "register-flow@example.com");

        loginFinish("register-flow@example.com", registration.code(), new Cookie(LOGIN_FLOW, registration.id()))
                .andExpect(status().isBadRequest())
                .andExpect(cookie().doesNotExist(TOKEN));
    }

    @Test
    void requestWithoutATokenIsNotSignedIn() throws Exception {
        mockMvc.perform(get("/api/auth/me").contextPath("/api"))
                .andExpect(status().isUnauthorized())
                .andExpect(header().string(HttpHeaders.WWW_AUTHENTICATE, "Bearer"));
    }

    @Test
    void unknownTokenIsNotSignedIn() throws Exception {
        String token = signIn("unknown-token@example.com").getValue();
        String unknown = (token.startsWith("A") ? "B" : "A") + token.substring(1);

        me(new Cookie(TOKEN, unknown)).andExpect(status().isUnauthorized());
        meWithHeader(unknown).andExpect(status().isUnauthorized());
        me(new Cookie(TOKEN, token + "A")).andExpect(status().isUnauthorized());
    }

    // The password alone must not be enough anywhere: signing in takes the mailed code too
    @Test
    void emailAndPasswordInARequestDoNotSignIn() throws Exception {
        account("basic@example.com");

        mockMvc.perform(get("/api/auth/me").contextPath("/api").with(httpBasic("basic@example.com", PASSWORD)))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void tokenInTheAuthorizationHeaderSignsIn() throws Exception {
        String token = signIn("header@example.com").getValue();

        meWithHeader(token)
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.email").value("header@example.com"));
    }

    @Test
    void schemeInOtherLetterCaseSignsIn() throws Exception {
        String token = signIn("lower-case-scheme@example.com").getValue();

        mockMvc.perform(get("/api/auth/me").contextPath("/api").header(HttpHeaders.AUTHORIZATION, "bearer " + token))
                .andExpect(status().isOk());
    }

    // The header is the token of the request: a cookie the browser adds on its own must not stand in for it
    @Test
    void goodCookieDoesNotSaveABrokenTokenInTheHeader() throws Exception {
        Cookie token = signIn("header-wins@example.com");
        String broken = "Bearer " + "A".repeat(128);

        mockMvc.perform(get("/api/auth/me").contextPath("/api").cookie(token).header(HttpHeaders.AUTHORIZATION, broken))
                .andExpect(status().isUnauthorized());
        mockMvc.perform(post("/api/auth/refresh_with_bearer").contextPath("/api").cookie(token)
                        .header(HttpHeaders.AUTHORIZATION, broken))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.access_token").doesNotExist());

        assertThat(redis.keys("token:*")).containsExactly(keyOf(token.getValue()));
    }

    @Test
    void headerOfAnotherSchemeLeavesTheCookieInUse() throws Exception {
        Cookie token = signIn("other-scheme@example.com");

        mockMvc.perform(get("/api/auth/me").contextPath("/api").cookie(token).header(HttpHeaders.AUTHORIZATION, "Basic abc"))
                .andExpect(status().isOk());
        mockMvc.perform(post("/api/auth/refresh_with_bearer").contextPath("/api").cookie(token, csrf)
                        .header(CSRF_HEADER, csrf.getValue())
                        .header(HttpHeaders.AUTHORIZATION, "Basic abc"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.access_token").doesNotExist());
    }

    @Test
    void removedTokenIsNotSignedIn() throws Exception {
        Cookie token = signIn("removed-token@example.com");

        redis.delete(keyOf(token.getValue()));

        me(token).andExpect(status().isUnauthorized());
    }

    @Test
    void tokenOfADisabledOrRemovedAccountDoesNotShowTheAccount() throws Exception {
        Cookie disabled = signIn("disabled-signed-in@example.com");
        Cookie removed = signIn("removed-signed-in@example.com");

        disable("disabled-signed-in@example.com");
        database.update("DELETE FROM users WHERE email = ?", "removed-signed-in@example.com");

        me(disabled).andExpect(status().isUnauthorized());
        me(removed).andExpect(status().isUnauthorized());
    }

    @Test
    void tokenWithMostOfItsLifetimeLeftIsNotReplaced() throws Exception {
        Cookie token = signIn("fresh@example.com");

        me(token).andExpect(status().isOk()).andExpect(cookie().doesNotExist(TOKEN));

        assertThat(redis.keys("token:*")).containsExactly(keyOf(token.getValue()));
    }

    @Test
    void endingTokenIsReplacedByANewCookie() throws Exception {
        Cookie token = signIn("ending@example.com");
        endSoon(token.getValue());

        Cookie replacement = me(token)
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.email").value("ending@example.com"))
                .andExpect(cookie().value(TOKEN, matchesPattern(TOKEN_FORMAT)))
                .andExpect(cookie().httpOnly(TOKEN, true))
                .andExpect(cookie().secure(TOKEN, true))
                .andExpect(cookie().sameSite(TOKEN, "Strict"))
                .andExpect(cookie().path(TOKEN, "/"))
                .andExpect(cookie().maxAge(TOKEN, (int) LIFETIME))
                .andReturn().getResponse().getCookie(TOKEN);

        assertThat(replacement.getValue()).isNotEqualTo(token.getValue());
        me(replacement)
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.email").value("ending@example.com"))
                .andExpect(cookie().doesNotExist(TOKEN));
    }

    // Requests the page sent before it got the new cookie must still be served, and get no third token
    @Test
    void replacedTokenWorksForThirtySecondsAndIsNotReplacedAgain() throws Exception {
        Cookie token = signIn("replaced@example.com");
        endSoon(token.getValue());
        me(token).andExpect(cookie().exists(TOKEN));

        me(token).andExpect(status().isOk()).andExpect(cookie().doesNotExist(TOKEN));

        assertThat(redis.getExpire(keyOf(token.getValue()))).isBetween(20L, 30L);
        assertThat(redis.keys("token:*")).hasSize(2);
    }

    // A client with the header reads no cookies: it asks for its new token itself
    @Test
    void endingTokenInTheAuthorizationHeaderIsNotReplaced() throws Exception {
        String token = signIn("ending-header@example.com").getValue();
        endSoon(token);

        meWithHeader(token).andExpect(status().isOk()).andExpect(cookie().doesNotExist(TOKEN));

        assertThat(redis.keys("token:*")).containsExactly(keyOf(token));
    }

    @Test
    void requestsSentAtOnceWithAnEndingCookieAreAllServedAndGetOneNewToken() throws Exception {
        Cookie token = signIn("ending-at-once@example.com");
        endSoon(token.getValue());
        int requests = 6;
        var start = new CountDownLatch(1);
        Callable<MvcResult> request = () -> {
            start.await();
            return me(token).andReturn();
        };

        List<MvcResult> answers = new ArrayList<>();
        try (var executor = Executors.newFixedThreadPool(requests)) {
            List<Future<MvcResult>> running = Stream.generate(() -> executor.submit(request)).limit(requests).toList();
            start.countDown();
            for (Future<MvcResult> answer : running) {
                answers.add(answer.get());
            }
        }

        assertThat(answers).allSatisfy(answer -> assertThat(answer.getResponse().getStatus()).isEqualTo(200));
        assertThat(answers).filteredOn(answer -> answer.getResponse().getCookie(TOKEN) != null).hasSize(1);
        assertThat(redis.keys("token:*")).hasSize(2);
    }

    @Test
    void cookieReplacedNearTheEndOfTheSessionLastsOnlyUntilThenAndIsNotReplacedAgain() throws Exception {
        account("session-end@example.com");
        Cookie token = signIn("session-end@example.com");
        long start = Instant.now().getEpochSecond() - Duration.ofDays(30).toSeconds() + 3600;
        TokenStoreTest.startSessionAt(redis, token.getValue(), start);
        TokenStoreTest.leave(redis, token.getValue(), 600);

        Cookie last = me(token).andExpect(status().isOk()).andReturn().getResponse().getCookie(TOKEN);

        assertThat(last).isNotNull();
        assertThat(last.getMaxAge()).isBetween(3500, 3600);
        me(last).andExpect(status().isOk()).andExpect(cookie().doesNotExist(TOKEN));
        // Clocks that round differently must not make it ending
        TokenStoreTest.leave(redis, last.getValue(), last.getMaxAge() - 3);
        me(last).andExpect(status().isOk()).andExpect(cookie().doesNotExist(TOKEN));
    }

    @Test
    void cookieIsNotReplacedAfterTheEndOfTheSession() throws Exception {
        account("session-over@example.com");
        Cookie token = signIn("session-over@example.com");
        long start = Instant.now().getEpochSecond() - Duration.ofDays(30).toSeconds() - 60;
        TokenStoreTest.startSessionAt(redis, token.getValue(), start);
        TokenStoreTest.leave(redis, token.getValue(), 600);

        me(token).andExpect(status().isOk()).andExpect(cookie().doesNotExist(TOKEN));
        refresh(token.getValue()).andExpect(status().isConflict()).andExpect(jsonPath("$.access_token").doesNotExist());

        assertThat(redis.keys("token:*")).containsExactly(keyOf(token.getValue()));
    }

    @Test
    void refreshWithBearerGivesANewToken() throws Exception {
        String token = signIn("refresh@example.com").getValue();

        MvcResult refreshed = refresh(token)
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.access_token").value(matchesPattern(TOKEN_FORMAT)))
                .andExpect(jsonPath("$.token_type").value("Bearer"))
                .andExpect(jsonPath("$.expires_in").value((int) LIFETIME))
                .andExpect(jsonPath("$.length()").value(3))
                .andExpect(cookie().doesNotExist(TOKEN))
                .andReturn();

        String replacement = readField(refreshed, "access_token");
        assertThat(replacement).isNotEqualTo(token);
        meWithHeader(replacement).andExpect(status().isOk()).andExpect(jsonPath("$.email").value("refresh@example.com"));
        meWithHeader(token).andExpect(status().isOk());
        assertThat(redis.getExpire(keyOf(token))).isBetween(20L, 30L);
    }

    @Test
    void tokenIsRefreshedOnlyOnce() throws Exception {
        String token = signIn("refresh-once@example.com").getValue();
        refresh(token).andExpect(status().isOk());

        refresh(token).andExpect(status().isConflict()).andExpect(jsonPath("$.access_token").doesNotExist());

        assertThat(redis.keys("token:*")).hasSize(2);
    }

    // Answering a cookie would hand the token to the scripts of a page
    @Test
    void refreshWithBearerDoesNotAnswerACookie() throws Exception {
        Cookie token = signIn("refresh-cookie@example.com");

        mockMvc.perform(post("/api/auth/refresh_with_bearer").contextPath("/api")
                        .cookie(token, csrf).header(CSRF_HEADER, csrf.getValue()))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.access_token").doesNotExist());

        assertThat(redis.keys("token:*")).containsExactly(keyOf(token.getValue()));
    }

    @Test
    void refreshWithBearerNeedsAWorkingToken() throws Exception {
        String token = signIn("refresh-unknown@example.com").getValue();
        redis.delete(keyOf(token));

        refresh(token).andExpect(status().isUnauthorized());
        mockMvc.perform(post("/api/auth/refresh_with_bearer").contextPath("/api")).andExpect(status().isUnauthorized());
    }

    @Test
    void requestsOfAUserWithinTheLimitAreServedAndTheNextOneIsRejected() throws Exception {
        Cookie token = signIn("limited-user@example.com");

        for (int request = 1; request <= USER_LIMIT; request++) {
            me(token).andExpect(status().isOk());
        }

        me(token)
                .andExpect(status().isTooManyRequests())
                .andExpect(header().string(HttpHeaders.RETRY_AFTER, String.valueOf(USER_WINDOW)));
    }

    @Test
    void refreshWithBearerCountsForTheUserAndARejectedOneReplacesNothing() throws Exception {
        String token = signIn("limited-refresh@example.com").getValue();
        for (int request = 1; request <= USER_LIMIT; request++) {
            meWithHeader(token).andExpect(status().isOk());
        }

        refresh(token)
                .andExpect(status().isTooManyRequests())
                .andExpect(header().string(HttpHeaders.RETRY_AFTER, String.valueOf(USER_WINDOW)))
                .andExpect(jsonPath("$.access_token").doesNotExist());

        assertThat(redis.keys("token:*")).containsExactly(keyOf(token));
    }

    @Test
    void reachedLimitOfOneUserLeavesOtherUsersOpen() throws Exception {
        Cookie token = signIn("limit-reached@example.com");
        Cookie other = signIn("limit-open@example.com");

        reachLimit(token);

        me(other).andExpect(status().isOk());
    }

    // One counter for the account: more addresses or more sign-ins give no more requests
    @Test
    void addressesAndTokensOfOneUserShareTheLimit() throws Exception {
        Cookie token = signIn("shared-limit@example.com");
        String second = signIn("shared-limit@example.com").getValue();

        for (int request = 1; request <= USER_LIMIT; request++) {
            String address = request % 2 == 0 ? "203.0.113.10" : "203.0.113.20";
            var sent = request % 2 == 0 ? get("/api/auth/me").cookie(token) : get("/api/auth/me").header("Authorization", "Bearer " + second);
            mockMvc.perform(sent.contextPath("/api").with(from(address))).andExpect(status().isOk());
        }

        mockMvc.perform(get("/api/auth/me").contextPath("/api").cookie(token).with(from("203.0.113.30")))
                .andExpect(status().isTooManyRequests());
        meWithHeader(second).andExpect(status().isTooManyRequests());
    }

    // Or anybody could use up the limit of a user without a token of theirs
    @Test
    void requestsWithoutAWorkingTokenCountForNoUser() throws Exception {
        Cookie token = signIn("not-counted@example.com");
        String unknown = (token.getValue().startsWith("A") ? "B" : "A") + token.getValue().substring(1);

        for (int request = 1; request <= USER_LIMIT + 1; request++) {
            me(new Cookie(TOKEN, unknown)).andExpect(status().isUnauthorized());
        }

        assertThat(redis.keys("user:*")).isEmpty();
        me(token).andExpect(status().isOk());
    }

    @Test
    void counterOfAUserExpiresAfterTheWindow() throws Exception {
        AppUser user = account("counter@example.com");
        Cookie token = signIn("counter@example.com");

        me(token).andExpect(status().isOk());

        assertThat(redis.keys("user:*")).containsExactly("user:" + user.getId());
        assertThat(redis.getExpire("user:" + user.getId())).isBetween(USER_WINDOW - 10L, (long) USER_WINDOW);
    }

    @Test
    void rejectedRequestDoesNotReplaceTheToken() throws Exception {
        Cookie token = signIn("limit-no-replace@example.com");
        reachLimit(token);
        endSoon(token.getValue());

        me(token).andExpect(status().isTooManyRequests()).andExpect(cookie().doesNotExist(TOKEN));

        assertThat(redis.keys("token:*")).containsExactly(keyOf(token.getValue()));
    }

    // Signing in is counted by its own limits: a signed-out request has no user
    @Test
    void signingInDoesNotCountForTheUser() throws Exception {
        signIn("sign-in-not-counted@example.com");

        assertThat(redis.keys("user:*")).isEmpty();
    }

    @Test
    void browserWithoutTheCsrfCookieGetsOneThePagesCanRead() throws Exception {
        mockMvc.perform(get("/api/auth/me").contextPath("/api"))
                .andExpect(status().isUnauthorized())
                .andExpect(cookie().exists(CSRF_COOKIE))
                .andExpect(cookie().httpOnly(CSRF_COOKIE, false))
                .andExpect(cookie().secure(CSRF_COOKIE, true))
                .andExpect(cookie().sameSite(CSRF_COOKIE, "Strict"))
                .andExpect(cookie().path(CSRF_COOKIE, "/"))
                .andExpect(cookie().domain(CSRF_COOKIE, (String) null))
                .andExpect(cookie().maxAge(CSRF_COOKIE, 30 * 24 * 3600));
    }

    // How a browser that lost the cookie gets back in: its next try has the header
    @Test
    void requestRefusedWithoutTheCsrfCookieIsAnsweredWithANewOne() throws Exception {
        Cookie token = signIn("csrf-lost@example.com");

        Cookie given = loginStartWith("csrf-lost@example.com", token)
                .andExpect(status().isForbidden())
                .andReturn().getResponse().getCookie(CSRF_COOKIE);

        assertThat(given).isNotNull();
        loginStartWith("csrf-lost@example.com", token, given, CSRF_HEADER, given.getValue()).andExpect(status().isAccepted());
    }

    // The limit is counted first, so the answer says to wait, not that the header is missing
    @Test
    void userOverTheLimitIsToldToWaitAlsoWithoutTheCsrfHeader() throws Exception {
        Cookie token = signIn("csrf-limit@example.com");
        reachLimit(token);

        loginStartWith("csrf-limit@example.com", token, csrf).andExpect(status().isTooManyRequests());
    }

    // Requests sent at the same moment would refuse each other if each answer changed the token
    @Test
    void csrfCookieIsNotReplacedWhileTheBrowserHasOne() throws Exception {
        Cookie token = signIn("csrf-kept@example.com");

        mockMvc.perform(get("/api/auth/me").contextPath("/api").cookie(token, csrf))
                .andExpect(status().isOk())
                .andExpect(cookie().doesNotExist(CSRF_COOKIE));
    }

    // What another website can do: make the browser send the request with its cookies, but not fill in the header
    @Test
    void changingRequestSignedInByTheCookieNeedsTheCsrfHeader() throws Exception {
        Cookie token = signIn("csrf-needed@example.com");
        int flows = redis.keys("flow:*").size();

        loginStartWith("csrf-needed@example.com", token, csrf).andExpect(status().isForbidden());
        mockMvc.perform(post("/api/auth/refresh_with_bearer").contextPath("/api").cookie(token, csrf))
                .andExpect(status().isForbidden());

        assertThat(redis.keys("flow:*")).as("no flow was started").hasSize(flows);
    }

    @Test
    void changingRequestWithTheCsrfHeaderIsServed() throws Exception {
        Cookie token = signIn("csrf-sent@example.com");

        loginStartWith("csrf-sent@example.com", token, csrf, CSRF_HEADER, csrf.getValue()).andExpect(status().isAccepted());
    }

    @Test
    void csrfHeaderMustBeTheValueOfTheCsrfCookie() throws Exception {
        Cookie token = signIn("csrf-wrong@example.com");

        loginStartWith("csrf-wrong@example.com", token, csrf, CSRF_HEADER, "another-value").andExpect(status().isForbidden());
        loginStartWith("csrf-wrong@example.com", token, CSRF_HEADER, csrf.getValue()).andExpect(status().isForbidden());
        loginStartWith("csrf-wrong@example.com", token, csrf, CSRF_HEADER, "").andExpect(status().isForbidden());
    }

    // Another website cannot add a header, so the token in it is proof enough
    @Test
    void requestSignedInByTheHeaderNeedsNoCsrfHeader() throws Exception {
        Cookie token = signIn("csrf-bearer@example.com");

        mockMvc.perform(post("/api/auth/refresh_with_bearer").contextPath("/api").cookie(token)
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + token.getValue()))
                .andExpect(status().isOk());
    }

    // Or a browser left with the cookie of a token that ended could never sign in again
    @Test
    void cookieOfATokenThatDoesNotWorkNeedsNoCsrfHeader() throws Exception {
        Cookie token = signIn("csrf-ended@example.com");
        redis.delete(keyOf(token.getValue()));

        loginStartWith("csrf-ended@example.com", token).andExpect(status().isAccepted());
        loginStartWith("csrf-ended@example.com", new Cookie(TOKEN, "not-a-token")).andExpect(status().isAccepted());
    }

    @Test
    void logoutEndsTheSessionAndRemovesTheCookie() throws Exception {
        Cookie token = signIn("logout@example.com");

        logout("logout", token)
                .andExpect(status().isNoContent())
                .andExpect(cookie().value(TOKEN, ""))
                .andExpect(cookie().maxAge(TOKEN, 0));

        me(token).andExpect(status().isUnauthorized());
    }

    @Test
    void logoutEndsTheOlderTokensOfTheSessionToo() throws Exception {
        Cookie token = signIn("logout-replaced@example.com");
        endSoon(token.getValue());
        Cookie replacement = me(token).andReturn().getResponse().getCookie(TOKEN);

        logout("logout", replacement).andExpect(status().isNoContent());

        me(token).andExpect(status().isUnauthorized());
        me(replacement).andExpect(status().isUnauthorized());
    }

    @Test
    void logoutLeavesTheOtherSessionsOfTheUser() throws Exception {
        Cookie first = signIn("logout-one@example.com");
        Cookie second = signIn("logout-one@example.com");

        logout("logout", second).andExpect(status().isNoContent());

        me(first).andExpect(status().isOk());
    }

    @ParameterizedTest
    @ValueSource(strings = {"logout", "logout_all"})
    void logoutSignedInByTheCookieNeedsTheCsrfHeader(String path) throws Exception {
        Cookie token = signIn("logout-csrf@example.com");

        mockMvc.perform(post("/api/auth/" + path).contextPath("/api").cookie(token, csrf)).andExpect(status().isForbidden());

        me(token).andExpect(status().isOk());
    }

    @ParameterizedTest
    @ValueSource(strings = {"logout", "logout_all"})
    void logoutWithTheHeaderEndsTheSession(String path) throws Exception {
        String token = signIn("logout-header@example.com").getValue();

        mockMvc.perform(post("/api/auth/" + path).contextPath("/api").header(HttpHeaders.AUTHORIZATION, "Bearer " + token))
                .andExpect(status().isNoContent());

        meWithHeader(token).andExpect(status().isUnauthorized());
    }

    // Or someone with a copied token could use up the limit and keep the owner from logging out
    @ParameterizedTest
    @ValueSource(strings = {"logout", "logout_all"})
    void userOverTheLimitCanStillLogOut(String path) throws Exception {
        Cookie token = signIn("limit-then-" + path + "@example.com");
        reachLimit(token);
        me(token).andExpect(status().isTooManyRequests());

        logout(path, token).andExpect(status().isNoContent());
    }

    @Test
    void logoutIsCountedApartFromTheOtherRequestsOfTheUser() throws Exception {
        Cookie token = signIn("logout-counted@example.com");
        UUID user = account("logout-counted@example.com").getId();

        logout("logout", token).andExpect(status().isNoContent());

        assertThat(redis.keys("user:*")).isEmpty();
        assertThat(redis.keys("logout:*")).singleElement().asString().endsWith(":" + user);
    }

    // Or someone with a copied token could fill the limit of logout and stay signed in
    @Test
    void refusedLogoutRequestsAreNotCountedAsLogout() throws Exception {
        Cookie token = signIn("logout-refused@example.com");
        for (int request = 0; request <= LOGOUT_LIMIT; request++) {
            mockMvc.perform(get("/api/auth/logout_all").contextPath("/api").cookie(token)).andExpect(status().isMethodNotAllowed());
            mockMvc.perform(post("/api/auth/logout_all").contextPath("/api").cookie(token, csrf)).andExpect(status().isForbidden());
        }

        assertThat(redis.keys("logout:*")).isEmpty();
        logout("logout_all", token).andExpect(status().isNoContent());
    }

    // Disabling ends the flows for good: enabling the account again does not bring them back
    @Test
    void loginStartedBeforeTheAccountWasDisabledAndEnabledAgainCannotFinish() throws Exception {
        account("pending-enabled-again@example.com");
        Cookie pending = loginStart("pending-enabled-again@example.com", PASSWORD);
        String pendingCode = lastFlow.get().code();
        disable("pending-enabled-again@example.com");
        enable("pending-enabled-again@example.com");
        assertThat(users.findByEmail("pending-enabled-again@example.com").orElseThrow().isEnabled()).isTrue();

        loginFinish("pending-enabled-again@example.com", pendingCode, pending)
                .andExpect(status().isBadRequest())
                .andExpect(cookie().doesNotExist(TOKEN));

        Cookie flow = loginStart("pending-enabled-again@example.com", PASSWORD);
        loginFinish("pending-enabled-again@example.com", lastFlow.get().code(), flow)
                .andExpect(status().isOk())
                .andExpect(cookie().exists(TOKEN));
    }

    // "Log out everywhere" is what a user does when the password may have leaked
    @Test
    void loginStartedBeforeLogoutAllCannotFinish() throws Exception {
        Cookie token = signIn("pending-login@example.com");
        Cookie pending = loginStart("pending-login@example.com", PASSWORD);
        String pendingCode = lastFlow.get().code();

        logout("logout_all", token).andExpect(status().isNoContent());

        loginFinish("pending-login@example.com", pendingCode, pending)
                .andExpect(status().isBadRequest())
                .andExpect(cookie().doesNotExist(TOKEN));
    }

    @Test
    void logoutAllRepeatsWhenTheAccountChangesMeanwhile() throws Exception {
        Cookie token = signIn("logout-all-meanwhile@example.com");
        int generation = users.findByEmail("logout-all-meanwhile@example.com").orElseThrow().getSessionGeneration();
        beforeTheFirstSave("UPDATE users SET email = email WHERE email = ?", "logout-all-meanwhile@example.com");

        logout("logout_all", token).andExpect(status().isNoContent());

        verify(users, times(2)).saveAndFlush(any());
        assertThat(users.findByEmail("logout-all-meanwhile@example.com").orElseThrow().getSessionGeneration())
                .isEqualTo(generation + 1);
        me(token).andExpect(status().isUnauthorized());
    }

    // As when several of them arrive at once: none fails, and the sessions are ended once
    @Test
    void logoutAllStopsWhenTheSessionsWereEndedMeanwhile() throws Exception {
        Cookie token = signIn("logout-all-twice@example.com");
        int generation = users.findByEmail("logout-all-twice@example.com").orElseThrow().getSessionGeneration();
        beforeTheFirstSave("UPDATE users SET session_generation = session_generation + 1 WHERE email = ?",
                "logout-all-twice@example.com");

        logout("logout_all", token).andExpect(status().isNoContent());

        verify(users, times(1)).saveAndFlush(any());
        assertThat(users.findByEmail("logout-all-twice@example.com").orElseThrow().getSessionGeneration())
                .isEqualTo(generation + 1);
        me(token).andExpect(status().isUnauthorized());
    }

    // Every request has read the account before any of them saves it, so all but one save fail
    @Test
    void logoutAllSentAtOnceEndsTheSessionsOnceAndNoneFails() throws Exception {
        Cookie token = signIn("logout-all-at-once@example.com");
        int generation = users.findByEmail("logout-all-at-once@example.com").orElseThrow().getSessionGeneration();
        int requests = LOGOUT_LIMIT;
        var allHaveRead = new CyclicBarrier(requests);
        var passedOn = mockingDetails(users).getMockCreationSettings().getDefaultAnswer();
        var failedSaves = new AtomicInteger();
        doAnswer(invocation -> {
            allHaveRead.await(10, TimeUnit.SECONDS);
            try {
                return passedOn.answer(invocation);
            } catch (OptimisticLockingFailureException e) {
                failedSaves.incrementAndGet();
                throw e;
            }
        }).when(users).saveAndFlush(any());
        Callable<Integer> request = () -> logout("logout_all", token).andReturn().getResponse().getStatus();

        List<Integer> answers = new ArrayList<>();
        try (var executor = Executors.newFixedThreadPool(requests)) {
            List<Future<Integer>> running = Stream.generate(() -> executor.submit(request)).limit(requests).toList();
            for (Future<Integer> answer : running) {
                answers.add(answer.get());
            }
        }

        assertThat(answers).hasSize(requests).containsOnly(204);
        verify(users, times(requests)).saveAndFlush(any());
        assertThat(failedSaves).hasValue(requests - 1);
        assertThat(users.findByEmail("logout-all-at-once@example.com").orElseThrow().getSessionGeneration())
                .isEqualTo(generation + 1);
        me(token).andExpect(status().isUnauthorized());
    }

    @Test
    void logoutHasItsOwnLimit() throws Exception {
        List<Cookie> sessions = new ArrayList<>();
        for (int session = 0; session <= LOGOUT_LIMIT; session++) {
            sessions.add(signIn("logout-limit@example.com"));
        }
        for (int request = 0; request < LOGOUT_LIMIT; request++) {
            logout("logout", sessions.get(request)).andExpect(status().isNoContent());
        }

        logout("logout", sessions.getLast())
                .andExpect(status().isTooManyRequests())
                .andExpect(header().string(HttpHeaders.RETRY_AFTER, "60"));

        me(sessions.getLast()).andExpect(status().isOk());
    }

    // Many logouts sent at once with a copied token fill only the limit of the address they come from
    @Test
    void logoutLimitOfOneAddressDoesNotStopAnother() throws Exception {
        List<Cookie> sessions = new ArrayList<>();
        for (int session = 0; session <= LOGOUT_LIMIT; session++) {
            sessions.add(signIn("logout-address@example.com"));
        }
        for (int request = 0; request < LOGOUT_LIMIT; request++) {
            logout("logout", sessions.get(request)).andExpect(status().isNoContent());
        }
        logout("logout_all", sessions.getLast()).andExpect(status().isTooManyRequests());

        mockMvc.perform(post("/api/auth/logout_all").contextPath("/api").with(from("203.0.113.77"))
                        .cookie(sessions.getLast(), csrf).header(CSRF_HEADER, csrf.getValue()))
                .andExpect(status().isNoContent());
    }

    // The cookie may be of another session, which stays signed in
    @ParameterizedTest
    @ValueSource(strings = {"logout", "logout_all"})
    void logoutWithTheHeaderLeavesTheCookieOfAnotherSession(String path) throws Exception {
        String ended = signIn("logout-header-first@example.com").getValue();
        Cookie kept = signIn("logout-header-second@example.com");

        mockMvc.perform(post("/api/auth/" + path).contextPath("/api").cookie(kept)
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + ended))
                .andExpect(status().isNoContent())
                .andExpect(cookie().doesNotExist(TOKEN));

        meWithHeader(ended).andExpect(status().isUnauthorized());
        me(kept).andExpect(status().isOk());
    }

    @ParameterizedTest
    @ValueSource(strings = {"logout", "logout_all"})
    void logoutWithoutAWorkingTokenIsRefused(String path) throws Exception {
        mockMvc.perform(post("/api/auth/" + path).contextPath("/api")).andExpect(status().isUnauthorized());
    }

    @Test
    void logoutAllEndsEverySessionOfTheUserAndOfNobodyElse() throws Exception {
        Cookie first = signIn("logout-all@example.com");
        Cookie second = signIn("logout-all@example.com");
        Cookie other = signIn("logout-all-other@example.com");

        logout("logout_all", second)
                .andExpect(status().isNoContent())
                .andExpect(cookie().maxAge(TOKEN, 0));

        me(first).andExpect(status().isUnauthorized());
        me(second).andExpect(status().isUnauthorized());
        me(other).andExpect(status().isOk());
    }

    // The owner sees where each sign-in came from; there are many, so the security log does not get them
    @Test
    void signInIsRecordedWithTheAddressAndBrowser(CapturedOutput log) throws Exception {
        UUID id = account("signed-in-event@example.com").getId();
        Cookie flow = loginStart("signed-in-event@example.com", PASSWORD);

        finishFrom("203.0.113.44", "Mozilla/5.0 (Windows NT 10.0) Firefox/140.0", "signed-in-event@example.com", flow)
                .andExpect(status().isOk());

        assertThat(database.queryForList("SELECT event || ' ' || client || ' ' || user_agent FROM security_events "
                + "WHERE user_id = ?", String.class, id))
                .containsExactly("SIGNED_IN 203.0.113.44 Mozilla/5.0 (Windows NT 10.0) Firefox/140.0");
        assertThat(log.getOut()).doesNotContain("event=signed_in");
    }

    // Guesses from many addresses: each sends one wrong code, so no limit stops them
    @Test
    void manyWrongCodesAreLoggedOnceWithTheUser(CapturedOutput log) throws Exception {
        UUID id = account("many-wrong-codes@example.com").getId();

        wrongCodeFromManyAddresses("many-wrong-codes@example.com", PASSWORD);

        assertThat(log.getOut()).containsOnlyOnce("event=many_code_tries")
                .contains("event=many_code_tries user=" + id + " client=203.0.113.125");
    }

    // Such a flow has no email: its code never works, and its tries are of nobody
    @Test
    void wrongCodesOfLoginsWithAWrongPasswordAreNotLogged(CapturedOutput log) throws Exception {
        account("wrong-password-codes@example.com");

        wrongCodeFromManyAddresses("wrong-password-codes@example.com", "not-the-password");

        assertThat(log.getOut()).doesNotContain("event=many_code_tries");
    }

    // The column holds 255 characters: a longer header must not stop the event from being saved
    @Test
    void userAgentIsCutTo255CharactersAndMayBeMissing() throws Exception {
        UUID id = account("user-agent-length@example.com").getId();
        String longest = "Mozilla/5.0 " + "x".repeat(288);
        finishFrom("203.0.113.45", longest, "user-agent-length@example.com",
                loginStart("user-agent-length@example.com", PASSWORD)).andExpect(status().isOk());
        finishFrom("203.0.113.46", null, "user-agent-length@example.com",
                loginStart("user-agent-length@example.com", PASSWORD)).andExpect(status().isOk());

        assertThat(database.queryForList("SELECT coalesce(user_agent, 'none') FROM security_events WHERE user_id = ? "
                + "ORDER BY created_at", String.class, id)).containsExactly(longest.substring(0, 255), "none");
    }

    @Test
    void logoutAllIsRecordedForTheOwner(CapturedOutput log) throws Exception {
        Cookie token = signIn("logout-all-event@example.com");
        UUID id = users.findByEmail("logout-all-event@example.com").orElseThrow().getId();

        // The client writes this header: it is kept for the owner, never in the log
        mockMvc.perform(post("/api/auth/logout_all").contextPath("/api").cookie(token, csrf).header(CSRF_HEADER, csrf.getValue())
                        .header(HttpHeaders.USER_AGENT, "Unusual-Agent/1.0 (marker)"))
                .andExpect(status().isNoContent());

        assertThat(eventsOf(id)).containsExactly("SIGNED_IN 127.0.0.1", "LOGOUT_ALL 127.0.0.1");
        assertThat(database.queryForObject("SELECT user_agent FROM security_events WHERE user_id = ? AND event = 'LOGOUT_ALL'",
                String.class, id)).isEqualTo("Unusual-Agent/1.0 (marker)");
        assertThat(log.getOut()).contains("event=logout_all user=" + id + " provider=null client=127.0.0.1")
                .doesNotContain("Unusual-Agent");
    }

    @Test
    void userSignsInAgainAfterLogoutAll() throws Exception {
        logout("logout_all", signIn("logout-all-again@example.com")).andExpect(status().isNoContent());

        me(signIn("logout-all-again@example.com")).andExpect(status().isOk());
    }

    // Not only /auth/me: the token itself stops working, so it cannot be replaced either
    @Test
    void tokenOfADisabledAccountSignsNoRequestIn() throws Exception {
        Cookie token = signIn("disabled-with-token@example.com");

        disable("disabled-with-token@example.com");

        me(token).andExpect(status().isUnauthorized());
        refresh(token.getValue()).andExpect(status().isUnauthorized());
        assertThat(redis.keys("user:*")).isEmpty();
    }

    @Test
    void accountEnabledAgainDoesNotGetItsSessionsBack() throws Exception {
        Cookie token = signIn("enabled-again@example.com");

        disable("enabled-again@example.com");
        enable("enabled-again@example.com");

        me(token).andExpect(status().isUnauthorized());
        me(signIn("enabled-again@example.com")).andExpect(status().isOk());
    }

    @Test
    void tokenOfARemovedAccountSignsNoRequestIn() throws Exception {
        Cookie token = signIn("removed-with-token@example.com");

        assertThat(database.update("DELETE FROM users WHERE email = ?", "removed-with-token@example.com")).isEqualTo(1);

        refresh(token.getValue()).andExpect(status().isUnauthorized());
        assertThat(redis.keys("user:*")).isEmpty();
    }

    // The filter gives a new cookie first; the removal must be the one the browser keeps
    @Test
    void logoutWithAnEndingCookieStillRemovesIt() throws Exception {
        Cookie token = signIn("logout-ending@example.com");
        endSoon(token.getValue());

        List<String> cookies = logout("logout", token).andExpect(status().isNoContent())
                .andReturn().getResponse().getHeaders(HttpHeaders.SET_COOKIE).stream()
                .filter(header -> header.startsWith(TOKEN + "=")).toList();

        assertThat(cookies).hasSize(2);
        assertThat(cookies.getLast()).startsWith(TOKEN + "=;").contains("Max-Age=0");
        String replacement = cookies.getFirst().substring(TOKEN.length() + 1, cookies.getFirst().indexOf(';'));
        meWithHeader(replacement).andExpect(status().isUnauthorized());
    }

    // Only a copy of the cookie is still in use then, so the session ends for whoever holds the new one too
    @Test
    void cookieUsedAfterItsExtraTimeEndsTheSession() throws Exception {
        Cookie token = signIn("copied@example.com");
        endSoon(token.getValue());
        Cookie replacement = me(token).andReturn().getResponse().getCookie(TOKEN);
        TokenStoreTest.endExtraTime(redis, token.getValue());

        me(token).andExpect(status().isUnauthorized());

        me(replacement).andExpect(status().isUnauthorized());
    }

    // Whoever holds the new token is told: the copy may be theirs, or someone else's
    @Test
    void copiedTokenIsRecordedAndMailedOnce(CapturedOutput log) throws Exception {
        Cookie token = signIn("copied-event@example.com");
        UUID id = users.findByEmail("copied-event@example.com").orElseThrow().getId();
        endSoon(token.getValue());
        me(token).andExpect(cookie().exists(TOKEN));
        TokenStoreTest.endExtraTime(redis, token.getValue());
        clearInvocations(mailSender);

        me(token).andExpect(status().isUnauthorized());
        // The session is gone now: a second use of the copy tells nobody again
        me(token).andExpect(status().isUnauthorized());

        assertThat(eventsOf(id)).containsExactly("SIGNED_IN 127.0.0.1", "COPIED_TOKEN 127.0.0.1");
        assertThat(log.getOut()).containsOnlyOnce("event=copied_token user=" + id + " provider=null client=127.0.0.1");
        var mail = ArgumentCaptor.forClass(SimpleMailMessage.class);
        verify(mailSender).send(mail.capture());
        assertThat(mail.getValue().getTo()).containsExactly("copied-event@example.com");
        assertThat(mail.getValue().getSubject()).isEqualTo("A session was ended");
    }

    // Spring's own logout would answer here, remove the CSRF cookie and leave the token working
    @Test
    void springsOwnLogoutIsOff() throws Exception {
        Cookie token = signIn("no-logout@example.com");

        mockMvc.perform(post("/api/logout").contextPath("/api").cookie(token, csrf).header(CSRF_HEADER, csrf.getValue()))
                .andExpect(status().isNotFound())
                .andExpect(cookie().doesNotExist(CSRF_COOKIE));
        mockMvc.perform(get("/api/auth/me").contextPath("/api").cookie(token)).andExpect(status().isOk());
    }

    @Test
    void requestRefusedForItsCsrfHeaderCountsForTheUser() throws Exception {
        Cookie token = signIn("csrf-counted@example.com");

        loginStartWith("csrf-counted@example.com", token, csrf).andExpect(status().isForbidden());

        assertThat(redis.keys("user:*")).hasSize(1);
    }

    private ResultActions loginStartOf(String email, String password) throws Exception {
        return mockMvc.perform(post("/api/auth/email/login_start").contextPath("/api")
                .contentType(MediaType.APPLICATION_JSON)
                .content("""
                        {"email": "%s", "password": "%s"}
                        """.formatted(email, password)));
    }

    /** login_start with the right password; the rest is cookies, and header names each followed by its value. */
    private ResultActions loginStartWith(String email, Object... cookiesAndHeaders) throws Exception {
        MockHttpServletRequestBuilder request = post("/api/auth/email/login_start").contextPath("/api")
                .contentType(MediaType.APPLICATION_JSON)
                .content("""
                        {"email": "%s", "password": "%s"}
                        """.formatted(email, PASSWORD));
        for (int i = 0; i < cookiesAndHeaders.length; i++) {
            if (cookiesAndHeaders[i] instanceof Cookie cookie) {
                request.cookie(cookie);
            } else {
                request.header((String) cookiesAndHeaders[i], cookiesAndHeaders[++i]);
            }
        }
        return mockMvc.perform(request);
    }

    private void reachLimit(Cookie token) throws Exception {
        for (int request = 1; request <= USER_LIMIT; request++) {
            me(token).andExpect(status().isOk());
        }
        me(token).andExpect(status().isTooManyRequests());
    }

    // login_finish of the last login_start, from that address and with that User-Agent header (none when null)
    private ResultActions finishFrom(String address, String userAgent, String email, Cookie flow) throws Exception {
        MockHttpServletRequestBuilder request = post("/api/auth/email/login_finish").contextPath("/api")
                .with(from(address))
                .cookie(flow)
                .contentType(MediaType.APPLICATION_JSON)
                .content("""
                        {"email": "%s", "code": "%s"}
                        """.formatted(email, lastFlow.get().code()));
        if (userAgent != null) {
            request.header(HttpHeaders.USER_AGENT, userAgent);
        }
        return mockMvc.perform(request);
    }

    // 26 logins, each from its own address with one wrong code: the 25th makes the codes of the email longer
    private void wrongCodeFromManyAddresses(String email, String password) throws Exception {
        for (int attempt = 1; attempt <= 26; attempt++) {
            String address = "203.0.113." + (100 + attempt);
            Cookie flow = mockMvc.perform(post("/api/auth/email/login_start").contextPath("/api").with(from(address))
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("""
                                    {"email": "%s", "password": "%s"}
                                    """.formatted(email, password)))
                    .andExpect(status().isAccepted())
                    .andReturn().getResponse().getCookie(LOGIN_FLOW);
            mockMvc.perform(post("/api/auth/email/login_finish").contextPath("/api").with(from(address)).cookie(flow)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("""
                                    {"email": "%s", "code": "%s"}
                                    """.formatted(email, differentFrom(lastFlow.get().code()))))
                    .andExpect(status().isBadRequest());
        }
    }

    private List<String> eventsOf(UUID userId) {
        return database.queryForList("SELECT event || ' ' || client FROM security_events WHERE user_id = ? ORDER BY created_at",
                String.class, userId);
    }

    private AppUser account(String email) {
        return users.findByEmail(email).orElseGet(() -> users.save(new AppUser(email, encoder.encode(PASSWORD))));
    }

    private void disable(String email) {
        assertThat(database.update("UPDATE users SET enabled = FALSE WHERE email = ?", email)).isEqualTo(1);
    }

    private void enable(String email) {
        assertThat(database.update("UPDATE users SET enabled = TRUE WHERE email = ?", email)).isEqualTo(1);
    }

    /** Makes the account if needed, signs it in and returns the token cookie. */
    private Cookie signIn(String email) throws Exception {
        account(email);
        Cookie flow = loginStart(email, PASSWORD);
        MockHttpServletResponse answer = loginFinish(email, lastFlow.get().code(), flow)
                .andExpect(status().isOk())
                .andReturn().getResponse();
        csrf = answer.getCookie(CSRF_COOKIE);
        return answer.getCookie(TOKEN);
    }

    // Under half of the lifetime: the next request with the cookie replaces the token
    private void endSoon(String token) {
        TokenStoreTest.leave(redis, token, LIFETIME / 2 - 60);
    }

    private Cookie loginStart(String email, String password) throws Exception {
        return mockMvc.perform(post("/api/auth/email/login_start").contextPath("/api")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"email": "%s", "password": "%s"}
                                """.formatted(email, password)))
                .andExpect(status().isAccepted())
                .andExpect(cookie().exists(LOGIN_FLOW))
                .andReturn().getResponse().getCookie(LOGIN_FLOW);
    }

    private ResultActions loginFinish(String email, String code, Cookie flow) throws Exception {
        MockHttpServletRequestBuilder request = post("/api/auth/email/login_finish").contextPath("/api")
                .contentType(MediaType.APPLICATION_JSON)
                .content("""
                        {"email": "%s", "code": "%s"}
                        """.formatted(email, code));
        if (flow != null) {
            request.cookie(flow);
        }
        return mockMvc.perform(request);
    }

    // A change of the account by plain SQL, after it was read and before it is saved
    private void beforeTheFirstSave(String sql, String email) {
        var passedOn = mockingDetails(users).getMockCreationSettings().getDefaultAnswer();
        doAnswer(invocation -> {
            database.update(sql, email);
            return passedOn.answer(invocation);
        }).doAnswer(passedOn).when(users).saveAndFlush(any());
    }

    private ResultActions logout(String path, Cookie token) throws Exception {
        return mockMvc.perform(post("/api/auth/" + path).contextPath("/api").cookie(token, csrf).header(CSRF_HEADER, csrf.getValue()));
    }

    private ResultActions me(Cookie token) throws Exception {
        return mockMvc.perform(get("/api/auth/me").contextPath("/api").cookie(token));
    }

    private ResultActions meWithHeader(String token) throws Exception {
        return mockMvc.perform(get("/api/auth/me").contextPath("/api").header(HttpHeaders.AUTHORIZATION, "Bearer " + token));
    }

    private ResultActions refresh(String token) throws Exception {
        return mockMvc.perform(post("/api/auth/refresh_with_bearer").contextPath("/api")
                .header(HttpHeaders.AUTHORIZATION, "Bearer " + token));
    }

    private String readMailedCode() {
        var mail = ArgumentCaptor.forClass(SimpleMailMessage.class);
        verify(mailSender).send(mail.capture());
        var code = Pattern.compile("Your code: '([A-Z0-9]{6,9})'").matcher(mail.getValue().getText());
        assertThat(code.find()).as("the mail contains a code").isTrue();
        return code.group(1);
    }

    private static String readField(MvcResult result, String field) throws Exception {
        var value = Pattern.compile("\"" + field + "\":\"([^\"]+)\"").matcher(result.getResponse().getContentAsString());
        assertThat(value.find()).as("the answer has " + field).isTrue();
        return value.group(1);
    }

    private static RequestPostProcessor from(String address) {
        return request -> {
            request.setRemoteAddr(address);
            return request;
        };
    }
}
