package net.sqrll.auth;

import jakarta.servlet.http.Cookie;
import net.sqrll.auth.activity.SecurityEventRepository;
import net.sqrll.auth.signin.AuthCodeStore;
import net.sqrll.auth.signin.AuthCodeStore.Flow;
import net.sqrll.auth.user.AppUser;
import net.sqrll.auth.user.UserRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Import;
import org.springframework.data.redis.core.RedisCallback;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.mail.MailSendException;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.context.bean.override.mockito.MockitoSpyBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;
import org.springframework.transaction.CannotCreateTransactionException;

import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.atomic.AtomicReference;

import static net.sqrll.auth.AuthCodeStoreTest.differentFrom;
import static net.sqrll.auth.RegistrationTest.LONG_EMAIL;
import static net.sqrll.auth.RegistrationTest.expectInvalid;
import static net.sqrll.auth.RegistrationTest.finishBodyWithout;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.Mockito.atLeastOnce;
import static org.hamcrest.Matchers.matchesPattern;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.cookie;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

// Each test uses its own email, because the tests share one database
@SpringBootTest
@AutoConfigureMockMvc
@Import(TestcontainersConfiguration.class)
@ExtendWith(OutputCaptureExtension.class)
class PasswordResetTest {
    static final String RESET_FLOW = "__Host-reset_flow";
    private static final String LOGIN_FLOW = "__Host-login_flow";
    private static final String TOKEN = "__Host-token";
    private static final String OLD_PASSWORD = "correct-horse-battery";
    private static final String NEW_PASSWORD = "staple-battery-horse";

    @Autowired
    MockMvc mockMvc;
    @Autowired
    UserRepository users;
    @Autowired
    PasswordEncoder encoder;
    @Autowired
    JdbcTemplate database;
    @Autowired
    StringRedisTemplate redis;
    @MockitoSpyBean
    AuthCodeStore codes;
    @MockitoBean
    JavaMailSender mailSender;
    @MockitoSpyBean
    SecurityEventRepository securityEvents;

    // Of the last start of any kind, mailed or not
    private final AtomicReference<Flow> lastFlow = new AtomicReference<>();

    // Emptied, or the requests of all tests together would reach the limit of one client address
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
    void rightCodeSetsTheNewPassword() throws Exception {
        account("resets@example.com");
        Cookie flow = start("resets@example.com");

        finish("resets@example.com", lastFlow.get().code(), NEW_PASSWORD, NEW_PASSWORD, flow)
                .andExpect(status().isNoContent())
                .andExpect(cookie().maxAge(RESET_FLOW, 0));

        String hash = users.findByEmail("resets@example.com").orElseThrow().getPasswordHash();
        assertThat(encoder.matches(NEW_PASSWORD, hash)).isTrue();
        assertThat(encoder.matches(OLD_PASSWORD, hash)).isFalse();
    }

    // The owner can see it on the account page, and it is in the security log
    @Test
    void changedPasswordIsRecordedForTheOwner(CapturedOutput log) throws Exception {
        UUID id = users.save(new AppUser("reset-event@example.com", encoder.encode(OLD_PASSWORD))).getId();

        reset("reset-event@example.com");

        assertThat(database.queryForList("SELECT event || ' ' || client FROM security_events WHERE user_id = ?",
                String.class, id)).containsExactly("PASSWORD_CHANGED 127.0.0.1");
        assertThat(log.getOut()).contains("event=password_changed user=" + id + " provider=null client=127.0.0.1");
    }

    // What is recorded has happened already: an event that cannot be saved changes no answer
    @Test
    void eventThatCannotBeSavedChangesNoAnswer() throws Exception {
        account("event-not-saved@example.com");
        // What a database that cannot be reached throws
        doThrow(new CannotCreateTransactionException("down")).when(securityEvents).save(any());
        Cookie token = signIn("event-not-saved@example.com");

        mockMvc.perform(post("/api/auth/logout_all").contextPath("/api")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + token.getValue()))
                .andExpect(status().isNoContent())
                .andExpect(content().string(""));
        Cookie flow = start("event-not-saved@example.com");
        finish("event-not-saved@example.com", lastFlow.get().code(), NEW_PASSWORD, NEW_PASSWORD, flow)
                .andExpect(status().isNoContent())
                .andExpect(content().string(""));

        assertThat(encoder.matches(NEW_PASSWORD, hashOf("event-not-saved@example.com"))).isTrue();
        // The sign-in, logout_all and the reset
        verify(securityEvents, times(3)).save(any());
    }

    @Test
    void mailOfAnAccountCarriesTheCodeAndTheLink() throws Exception {
        account("reset-mail@example.com");

        start("reset-mail@example.com");

        SimpleMailMessage mail = lastMail();
        assertThat(mail.getTo()).containsExactly("reset-mail@example.com");
        assertThat(mail.getSubject()).isEqualTo("Reset password");
        String code = lastFlow.get().code();
        assertThat(mail.getText()).contains("Your code: '" + code + "'.", "/reset.html#code=" + code);
    }

    @Test
    void newPasswordSignsInAndTheOldOneDoesNot() throws Exception {
        account("new-password@example.com");
        reset("new-password@example.com");

        Cookie oldFlow = loginStart("new-password@example.com", OLD_PASSWORD);
        loginFinish("new-password@example.com", lastFlow.get().code(), oldFlow).andExpect(status().isBadRequest());

        Cookie newFlow = loginStart("new-password@example.com", NEW_PASSWORD);
        loginFinish("new-password@example.com", lastFlow.get().code(), newFlow)
                .andExpect(status().isOk())
                .andExpect(cookie().exists(TOKEN));
    }

    @Test
    void resetEndsEverySession() throws Exception {
        account("reset-sessions@example.com");
        Cookie first = signIn("reset-sessions@example.com");
        Cookie second = signIn("reset-sessions@example.com");
        me(first).andExpect(status().isOk());

        reset("reset-sessions@example.com");

        me(first).andExpect(status().isUnauthorized());
        me(second).andExpect(status().isUnauthorized());
    }

    // Whoever knew the old password may have a login waiting for its code
    @Test
    void loginStartedBeforeTheResetCannotFinish() throws Exception {
        account("reset-ends-login@example.com");
        Cookie loginFlow = loginStart("reset-ends-login@example.com", OLD_PASSWORD);
        String loginCode = lastFlow.get().code();

        reset("reset-ends-login@example.com");

        loginFinish("reset-ends-login@example.com", loginCode, loginFlow)
                .andExpect(status().isBadRequest())
                .andExpect(cookie().doesNotExist(TOKEN));
    }

    @Test
    void otherResetStartedBeforeTheResetCannotFinish() throws Exception {
        account("reset-ends-reset@example.com");
        Cookie otherFlow = start("reset-ends-reset@example.com");
        String otherCode = lastFlow.get().code();

        reset("reset-ends-reset@example.com");

        finish("reset-ends-reset@example.com", otherCode, "another-password-1", "another-password-1", otherFlow)
                .andExpect(status().isBadRequest());
        assertThat(encoder.matches(NEW_PASSWORD, hashOf("reset-ends-reset@example.com"))).isTrue();
    }

    @Test
    void resetMailsThatThePasswordWasChanged() throws Exception {
        account("reset-done-mail@example.com");

        reset("reset-done-mail@example.com");

        SimpleMailMessage mail = lastMail();
        assertThat(mail.getTo()).containsExactly("reset-done-mail@example.com");
        assertThat(mail.getSubject()).isEqualTo("Password changed");
        assertThat(mail.getText()).doesNotContain("Your code:");
    }

    @Test
    void resetSucceedsWhenTheMailAboutItCannotBeSent() throws Exception {
        account("reset-mail-down@example.com");
        Cookie flow = start("reset-mail-down@example.com");
        doThrow(new MailSendException("down")).when(mailSender).send(any(SimpleMailMessage.class));

        finish("reset-mail-down@example.com", lastFlow.get().code(), NEW_PASSWORD, NEW_PASSWORD, flow)
                .andExpect(status().isNoContent());

        assertThat(encoder.matches(NEW_PASSWORD, hashOf("reset-mail-down@example.com"))).isTrue();
    }

    @Test
    void resetSignsNobodyIn() throws Exception {
        account("reset-no-token@example.com");
        Cookie flow = start("reset-no-token@example.com");

        finish("reset-no-token@example.com", lastFlow.get().code(), NEW_PASSWORD, NEW_PASSWORD, flow)
                .andExpect(status().isNoContent())
                .andExpect(cookie().doesNotExist(TOKEN));
    }

    // The same status and body as a wrong code for an account, so the answer does not reveal whether one exists
    @Test
    void emailWithoutAnAccountGetsTheSameAnswers() throws Exception {
        account("reset-known@example.com");
        Cookie knownFlow = start("reset-known@example.com");
        MockHttpServletResponse knownAnswer = finish("reset-known@example.com", differentFrom(lastFlow.get().code()),
                NEW_PASSWORD, NEW_PASSWORD, knownFlow).andExpect(status().isBadRequest()).andReturn().getResponse();

        Cookie unknownFlow = start("reset-unknown@example.com");
        // The right code of its own flow: only the missing account rejects it
        MockHttpServletResponse unknownAnswer = finish("reset-unknown@example.com", lastFlow.get().code(),
                NEW_PASSWORD, NEW_PASSWORD, unknownFlow).andExpect(status().isBadRequest()).andReturn().getResponse();

        assertThat(unknownAnswer.getContentAsString()).isEqualTo(knownAnswer.getContentAsString());
        assertThat(unknownAnswer.getCookie(RESET_FLOW)).isNull();
        assertThat(knownAnswer.getCookie(RESET_FLOW)).isNull();
        assertThat(users.existsByEmail("reset-unknown@example.com")).isFalse();
    }

    // Any difference would show which emails have an account
    @Test
    void startAnswersTheSameForEveryEmail() throws Exception {
        account("reset-same@example.com");
        account("reset-same-disabled@example.com");
        disable("reset-same-disabled@example.com");

        List<String> headersOfTheFirstAnswer = null;
        for (String email : List.of("reset-same@example.com", "reset-same-disabled@example.com", "reset-same-unknown@example.com")) {
            MockHttpServletResponse answer = startWith(email)
                    .andExpect(status().isAccepted())
                    .andExpect(content().string(""))
                    .andExpect(cookie().value(RESET_FLOW, matchesPattern("[0-9a-f]{32}")))
                    .andExpect(cookie().httpOnly(RESET_FLOW, true))
                    .andExpect(cookie().secure(RESET_FLOW, true))
                    .andExpect(cookie().sameSite(RESET_FLOW, "Strict"))
                    .andExpect(cookie().path(RESET_FLOW, "/"))
                    .andExpect(cookie().maxAge(RESET_FLOW, 600))
                    .andReturn().getResponse();

            List<String> headers = List.copyOf(answer.getHeaderNames());
            headersOfTheFirstAnswer = headersOfTheFirstAnswer != null ? headersOfTheFirstAnswer : headers;
            assertThat(headers).as(email).containsExactlyInAnyOrderElementsOf(headersOfTheFirstAnswer);
        }
        verify(mailSender, times(3)).send(any(SimpleMailMessage.class));
    }

    @Test
    void emailWithoutAnAccountGetsAMailWithoutACode() throws Exception {
        start("reset-nobody@example.com");

        SimpleMailMessage mail = lastMail();
        assertThat(mail.getTo()).containsExactly("reset-nobody@example.com");
        assertThat(mail.getText()).doesNotContain("Your code:", lastFlow.get().code());
    }

    @Test
    void disabledAccountIsNotReset() throws Exception {
        account("reset-disabled@example.com");
        disable("reset-disabled@example.com");
        Cookie flow = start("reset-disabled@example.com");

        assertThat(lastMail().getText()).doesNotContain("Your code:");
        finish("reset-disabled@example.com", lastFlow.get().code(), NEW_PASSWORD, NEW_PASSWORD, flow)
                .andExpect(status().isBadRequest());

        assertThat(encoder.matches(OLD_PASSWORD, hashOf("reset-disabled@example.com"))).isTrue();
    }

    @Test
    void accountDisabledAfterTheStartIsNotReset() throws Exception {
        account("reset-disabled-later@example.com");
        Cookie flow = start("reset-disabled-later@example.com");
        disable("reset-disabled-later@example.com");

        finish("reset-disabled-later@example.com", lastFlow.get().code(), NEW_PASSWORD, NEW_PASSWORD, flow)
                .andExpect(status().isBadRequest());

        assertThat(encoder.matches(OLD_PASSWORD, hashOf("reset-disabled-later@example.com"))).isTrue();
    }

    // Disabling ends the flows for good: enabling the account again does not bring them back
    @Test
    void resetStartedBeforeTheAccountWasDisabledAndEnabledAgainCannotFinish() throws Exception {
        account("reset-enabled-again@example.com");
        Cookie flow = start("reset-enabled-again@example.com");
        String code = lastFlow.get().code();
        disable("reset-enabled-again@example.com");
        enable("reset-enabled-again@example.com");

        finish("reset-enabled-again@example.com", code, NEW_PASSWORD, NEW_PASSWORD, flow)
                .andExpect(status().isBadRequest());
        assertThat(encoder.matches(OLD_PASSWORD, hashOf("reset-enabled-again@example.com"))).isTrue();

        reset("reset-enabled-again@example.com");
        assertThat(encoder.matches(NEW_PASSWORD, hashOf("reset-enabled-again@example.com"))).isTrue();
    }

    @Test
    void resetsSentAtOnceChangeThePasswordOnce() throws Exception {
        account("reset-at-once@example.com");
        int requests = 4;
        var start = new CountDownLatch(1);
        List<Callable<Integer>> resets = new ArrayList<>();
        for (int request = 0; request < requests; request++) {
            Cookie flow = start("reset-at-once@example.com");
            String code = lastFlow.get().code();
            String password = "password-of-reset-" + request;
            resets.add(() -> {
                start.await();
                return finish("reset-at-once@example.com", code, password, password, flow).andReturn().getResponse().getStatus();
            });
        }

        List<Integer> answers = new ArrayList<>();
        try (var executor = Executors.newFixedThreadPool(requests)) {
            List<Future<Integer>> running = resets.stream().map(executor::submit).toList();
            start.countDown();
            for (Future<Integer> answer : running) {
                answers.add(answer.get());
            }
        }

        assertThat(answers).containsExactlyInAnyOrder(204, 400, 400, 400);
        String password = "password-of-reset-" + answers.indexOf(204);
        assertThat(encoder.matches(password, hashOf("reset-at-once@example.com"))).isTrue();
        assertThat(users.findByEmail("reset-at-once@example.com").orElseThrow().getSessionGeneration()).isEqualTo(1);
    }

    @Test
    void accountDisabledWhileTheResetRunsIsNotReset() throws Exception {
        account("reset-disabled-meanwhile@example.com");
        Cookie flow = start("reset-disabled-meanwhile@example.com");
        duringTheCodeCheck(() -> disable("reset-disabled-meanwhile@example.com"));

        finish("reset-disabled-meanwhile@example.com", lastFlow.get().code(), NEW_PASSWORD, NEW_PASSWORD, flow)
                .andExpect(status().isBadRequest());

        assertThat(encoder.matches(OLD_PASSWORD, hashOf("reset-disabled-meanwhile@example.com"))).isTrue();
        assertThat(users.findByEmail("reset-disabled-meanwhile@example.com").orElseThrow().isEnabled()).isFalse();
    }

    @Test
    void sessionsEndedWhileTheResetRunsStopIt() throws Exception {
        account("reset-ended-meanwhile@example.com");
        Cookie flow = start("reset-ended-meanwhile@example.com");
        duringTheCodeCheck(() -> {
            AppUser user = users.findByEmail("reset-ended-meanwhile@example.com").orElseThrow();
            user.endSessions();
            users.saveAndFlush(user);
        });

        finish("reset-ended-meanwhile@example.com", lastFlow.get().code(), NEW_PASSWORD, NEW_PASSWORD, flow)
                .andExpect(status().isBadRequest());

        assertThat(encoder.matches(OLD_PASSWORD, hashOf("reset-ended-meanwhile@example.com"))).isTrue();
    }

    @Test
    void wrongCodeChangesNothing() throws Exception {
        account("reset-wrong-code@example.com");
        Cookie session = signIn("reset-wrong-code@example.com");
        Cookie flow = start("reset-wrong-code@example.com");

        finish("reset-wrong-code@example.com", differentFrom(lastFlow.get().code()), NEW_PASSWORD, NEW_PASSWORD, flow)
                .andExpect(status().isBadRequest());

        assertThat(encoder.matches(OLD_PASSWORD, hashOf("reset-wrong-code@example.com"))).isTrue();
        me(session).andExpect(status().isOk());
    }

    @Test
    void codeWorksOnce() throws Exception {
        account("reset-once@example.com");
        Cookie flow = start("reset-once@example.com");
        String code = lastFlow.get().code();
        finish("reset-once@example.com", code, NEW_PASSWORD, NEW_PASSWORD, flow).andExpect(status().isNoContent());

        finish("reset-once@example.com", code, "another-password-1", "another-password-1", flow)
                .andExpect(status().isBadRequest());

        assertThat(encoder.matches(NEW_PASSWORD, hashOf("reset-once@example.com"))).isTrue();
    }

    @Test
    void mistypedPasswordDoesNotUseUpTheCode() throws Exception {
        account("reset-mistyped@example.com");
        Cookie flow = start("reset-mistyped@example.com");
        String code = lastFlow.get().code();

        finish("reset-mistyped@example.com", code, NEW_PASSWORD, "something-else", flow).andExpect(status().isBadRequest());
        assertThat(encoder.matches(OLD_PASSWORD, hashOf("reset-mistyped@example.com"))).isTrue();

        finish("reset-mistyped@example.com", code, NEW_PASSWORD, NEW_PASSWORD, flow).andExpect(status().isNoContent());
    }

    @Test
    void codeWithoutTheFlowCookieIsRejected() throws Exception {
        account("reset-no-cookie@example.com");
        start("reset-no-cookie@example.com");

        finish("reset-no-cookie@example.com", lastFlow.get().code(), NEW_PASSWORD, NEW_PASSWORD, null)
                .andExpect(status().isBadRequest());

        assertThat(encoder.matches(OLD_PASSWORD, hashOf("reset-no-cookie@example.com"))).isTrue();
    }

    @Test
    void codeOfAnotherEmailIsRejected() throws Exception {
        account("reset-victim@example.com");
        account("reset-attacker@example.com");
        Cookie flow = start("reset-attacker@example.com");

        finish("reset-victim@example.com", lastFlow.get().code(), NEW_PASSWORD, NEW_PASSWORD, flow)
                .andExpect(status().isBadRequest());

        assertThat(encoder.matches(OLD_PASSWORD, hashOf("reset-victim@example.com"))).isTrue();
    }

    // The code of a login is mailed only after the right password; it must not be worth a new password too
    @Test
    void codeOfALoginCannotResetThePassword() throws Exception {
        account("reset-by-login@example.com");
        Cookie loginFlow = loginStart("reset-by-login@example.com", OLD_PASSWORD);

        finish("reset-by-login@example.com", lastFlow.get().code(), NEW_PASSWORD, NEW_PASSWORD,
                new Cookie(RESET_FLOW, loginFlow.getValue())).andExpect(status().isBadRequest());

        assertThat(encoder.matches(OLD_PASSWORD, hashOf("reset-by-login@example.com"))).isTrue();
    }

    @Test
    void codeOfAResetCannotSignIn() throws Exception {
        account("login-by-reset@example.com");
        Cookie resetFlow = start("login-by-reset@example.com");

        loginFinish("login-by-reset@example.com", lastFlow.get().code(), new Cookie(LOGIN_FLOW, resetFlow.getValue()))
                .andExpect(status().isBadRequest())
                .andExpect(cookie().doesNotExist(TOKEN));
    }

    @Test
    void emailIsLowercasedBeforeUse() throws Exception {
        account("reset-case@example.com");
        Cookie flow = start("Reset-Case@Example.com");

        finish("reset-case@EXAMPLE.com", lastFlow.get().code(), NEW_PASSWORD, NEW_PASSWORD, flow)
                .andExpect(status().isNoContent());

        assertThat(encoder.matches(NEW_PASSWORD, hashOf("reset-case@example.com"))).isTrue();
    }

    @Test
    void requestsOutsideTheLimitsAreRejected() throws Exception {
        expectInvalid(startWith("not-an-email"), "email", "Email");
        expectInvalid(startWith(""), "email", "NotBlank");
        expectInvalid(mockMvc.perform(post("/api/auth/email/reset_start").contextPath("/api")
                .contentType(MediaType.APPLICATION_JSON)
                .content("{}")), "email", "NotBlank");
        expectInvalid(startWith(LONG_EMAIL), "email", "Size");

        expectInvalid(finish("not-an-email", "000000", NEW_PASSWORD, NEW_PASSWORD, null), "email", "Email");
        expectInvalid(finish(LONG_EMAIL, "000000", NEW_PASSWORD, NEW_PASSWORD, null), "email", "Size");
        expectInvalid(finish("limits@example.com", "00000", NEW_PASSWORD, NEW_PASSWORD, null), "code", "Size");
        expectInvalid(finish("limits@example.com", "0000000000", NEW_PASSWORD, NEW_PASSWORD, null), "code", "Size");
        expectInvalid(finish("limits@example.com", "000000", "1234567", NEW_PASSWORD, null), "password", "Password");
        expectInvalid(finish("limits@example.com", "000000", "x".repeat(256), NEW_PASSWORD, null), "password", "Password");
        expectInvalid(finish("limits@example.com", "000000", NEW_PASSWORD, "1234567", null), "password_repeat", "Password");
        expectInvalid(finish("limits@example.com", "000000", NEW_PASSWORD, "x".repeat(256), null), "password_repeat", "Password");
        for (String field : List.of("email", "code", "password", "password_repeat")) {
            expectInvalid(finishWithout(field), field, "NotBlank");
        }
    }

    private ResultActions finishWithout(String missing) throws Exception {
        return mockMvc.perform(post("/api/auth/email/reset_finish").contextPath("/api")
                .contentType(MediaType.APPLICATION_JSON)
                .content(finishBodyWithout(missing, NEW_PASSWORD)));
    }

    @Test
    void passwordsOfTheShortestAndLongestLengthAreTaken() throws Exception {
        account("reset-lengths@example.com");
        for (String password : new String[] {"12345678", "x".repeat(255)}) {
            Cookie flow = start("reset-lengths@example.com");
            finish("reset-lengths@example.com", lastFlow.get().code(), password, password, flow)
                    .andExpect(status().isNoContent());
        }
    }

    private void account(String email) {
        users.save(new AppUser(email, encoder.encode(OLD_PASSWORD)));
    }

    // After reset_finish has read the account and before it saves it
    private void duringTheCodeCheck(Runnable change) {
        doAnswer(invocation -> {
            Object valid = invocation.callRealMethod();
            change.run();
            return valid;
        }).when(codes).verifyCode(any(), any(), any(), anyInt(), any(), any());
    }

    private void disable(String email) {
        assertThat(database.update("UPDATE users SET enabled = FALSE WHERE email = ?", email)).isEqualTo(1);
    }

    private void enable(String email) {
        assertThat(database.update("UPDATE users SET enabled = TRUE WHERE email = ?", email)).isEqualTo(1);
    }

    private String hashOf(String email) {
        return users.findByEmail(email).orElseThrow().getPasswordHash();
    }

    private SimpleMailMessage lastMail() {
        var mail = ArgumentCaptor.forClass(SimpleMailMessage.class);
        verify(mailSender, atLeastOnce()).send(mail.capture());
        return mail.getValue();
    }

    /** A whole reset to NEW_PASSWORD. */
    private void reset(String email) throws Exception {
        Cookie flow = start(email);
        finish(email, lastFlow.get().code(), NEW_PASSWORD, NEW_PASSWORD, flow).andExpect(status().isNoContent());
    }

    private ResultActions startWith(String email) throws Exception {
        return mockMvc.perform(post("/api/auth/email/reset_start").contextPath("/api")
                .contentType(MediaType.APPLICATION_JSON)
                .content("""
                        {"email": "%s"}
                        """.formatted(email)));
    }

    private Cookie start(String email) throws Exception {
        return startWith(email)
                .andExpect(status().isAccepted())
                .andExpect(cookie().exists(RESET_FLOW))
                .andReturn().getResponse().getCookie(RESET_FLOW);
    }

    private ResultActions finish(String email, String code, String password, String repeated, Cookie flow) throws Exception {
        var request = post("/api/auth/email/reset_finish").contextPath("/api")
                .contentType(MediaType.APPLICATION_JSON)
                .content("""
                        {"email": "%s", "code": "%s", "password": "%s", "password_repeat": "%s"}
                        """.formatted(email, code, password, repeated));
        if (flow != null) {
            request.cookie(flow);
        }
        return mockMvc.perform(request);
    }

    /** Signs the account in with OLD_PASSWORD and returns the token cookie. */
    private Cookie signIn(String email) throws Exception {
        Cookie flow = loginStart(email, OLD_PASSWORD);
        return loginFinish(email, lastFlow.get().code(), flow).andExpect(status().isOk()).andReturn().getResponse().getCookie(TOKEN);
    }

    private Cookie loginStart(String email, String password) throws Exception {
        return mockMvc.perform(post("/api/auth/email/login_start").contextPath("/api")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"email": "%s", "password": "%s"}
                                """.formatted(email, password)))
                .andExpect(status().isAccepted())
                .andReturn().getResponse().getCookie(LOGIN_FLOW);
    }

    private ResultActions loginFinish(String email, String code, Cookie flow) throws Exception {
        return mockMvc.perform(post("/api/auth/email/login_finish").contextPath("/api")
                .contentType(MediaType.APPLICATION_JSON)
                .cookie(flow)
                .content("""
                        {"email": "%s", "code": "%s"}
                        """.formatted(email, code)));
    }

    private ResultActions me(Cookie token) throws Exception {
        return mockMvc.perform(get("/api/auth/me").contextPath("/api").cookie(token));
    }
}
