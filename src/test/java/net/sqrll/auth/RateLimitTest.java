package net.sqrll.auth;

import jakarta.servlet.http.Cookie;
import net.sqrll.auth.signin.AuthCodeStore;
import net.sqrll.auth.signin.AuthCodeStore.Flow;
import net.sqrll.auth.user.AppUser;
import net.sqrll.auth.user.UserRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Import;
import org.springframework.data.redis.core.RedisCallback;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.http.MediaType;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;
import org.springframework.test.web.servlet.request.RequestPostProcessor;

import java.time.Duration;
import java.util.List;
import java.util.Set;

import static net.sqrll.auth.signin.AuthCodeStore.Purpose.REGISTER;
import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.cookie;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

// Every limit and every window has a different value, so a counter that reads another counter's setting fails a test.
// The settings differ from the other test classes, so Spring starts a separate application with its own Redis here;
// emptying that Redis before each test cannot disturb them.
@SpringBootTest(properties = {
        "app.rate-limit.register.limit=" + RateLimitTest.REGISTER_LIMIT,
        "app.rate-limit.register_verify.limit=" + RateLimitTest.REGISTER_VERIFY_LIMIT,
        "app.rate-limit.login.limit=" + RateLimitTest.LOGIN_LIMIT,
        "app.rate-limit.login_verify.limit=" + RateLimitTest.LOGIN_VERIFY_LIMIT,
        "app.rate-limit.reset.limit=" + RateLimitTest.RESET_LIMIT,
        "app.rate-limit.reset_verify.limit=" + RateLimitTest.RESET_VERIFY_LIMIT,
        "app.rate-limit.global.limit=" + RateLimitTest.GLOBAL_LIMIT,
        "app.rate-limit.register.window=" + RateLimitTest.REGISTER_WINDOW + "s",
        "app.rate-limit.register_verify.window=" + RateLimitTest.REGISTER_VERIFY_WINDOW + "s",
        "app.rate-limit.login.window=" + RateLimitTest.LOGIN_WINDOW + "s",
        "app.rate-limit.login_verify.window=" + RateLimitTest.LOGIN_VERIFY_WINDOW + "s",
        "app.rate-limit.reset.window=" + RateLimitTest.RESET_WINDOW + "s",
        "app.rate-limit.reset_verify.window=" + RateLimitTest.RESET_VERIFY_WINDOW + "s",
        "app.rate-limit.global.window=" + RateLimitTest.GLOBAL_WINDOW + "s",
        "app.rate-limit.mail.limit=" + RateLimitTest.MAIL_LIMIT,
        "app.rate-limit.mail.window=" + RateLimitTest.MAIL_WINDOW + "s",
        "app.rate-limit.mail_sent.limit=" + RateLimitTest.MAIL_SENT_LIMIT,
        "app.rate-limit.mail_sent.window=" + RateLimitTest.MAIL_SENT_WINDOW + "s",
})
@AutoConfigureMockMvc
@Import(TestcontainersConfiguration.class)
class RateLimitTest {
    static final int REGISTER_LIMIT = 2;
    static final int REGISTER_VERIFY_LIMIT = 3;
    static final int LOGIN_LIMIT = 4;
    static final int LOGIN_VERIFY_LIMIT = 5;
    static final int RESET_LIMIT = 6;
    static final int RESET_VERIFY_LIMIT = 7;
    // Above the number of requests any endpoint test sends, so only the global tests reach it
    static final int GLOBAL_LIMIT = 20;
    // Above the starts any other test sends from one address
    static final int MAIL_LIMIT = 9;
    // Above the mails any other test sends
    static final int MAIL_SENT_LIMIT = 8;

    // In seconds, a minute apart, and all shorter than the 10 minutes a mailed code is kept in the same Redis
    static final int REGISTER_WINDOW = 60;
    static final int REGISTER_VERIFY_WINDOW = 120;
    static final int LOGIN_WINDOW = 180;
    static final int LOGIN_VERIFY_WINDOW = 240;
    static final int GLOBAL_WINDOW = 300;
    static final int RESET_WINDOW = 360;
    static final int RESET_VERIFY_WINDOW = 420;
    static final int MAIL_WINDOW = 480;
    static final int MAIL_SENT_WINDOW = 540;

    private static final String CLIENT = "203.0.113.10";
    private static final String OTHER_CLIENT = "203.0.113.20";
    private static final String EMAIL = "limited@example.com";
    private static final String OTHER_EMAIL = "other@example.com";

    enum Endpoint {
        REGISTER_START("register_start", REGISTER_LIMIT, REGISTER_WINDOW, 202, """
                {"email": "%s"}
                """),
        // 400: the request reaches the service, which rejects the code
        REGISTER_FINISH("register_finish", REGISTER_VERIFY_LIMIT, REGISTER_VERIFY_WINDOW, 400, """
                {"email": "%s", "code": "000000",
                 "password": "correct-horse-battery", "password_repeat": "correct-horse-battery"}
                """),
        LOGIN_START("login_start", LOGIN_LIMIT, LOGIN_WINDOW, 202, """
                {"email": "%s", "password": "correct-horse-battery"}
                """),
        LOGIN_FINISH("login_finish", LOGIN_VERIFY_LIMIT, LOGIN_VERIFY_WINDOW, 400, """
                {"email": "%s", "code": "000000"}
                """),
        RESET_START("reset_start", RESET_LIMIT, RESET_WINDOW, 202, """
                {"email": "%s"}
                """),
        RESET_FINISH("reset_finish", RESET_VERIFY_LIMIT, RESET_VERIFY_WINDOW, 400, """
                {"email": "%s", "code": "000000",
                 "password": "correct-horse-battery", "password_repeat": "correct-horse-battery"}
                """);

        final String path;
        final int limit;
        final int window;
        final int servedStatus;
        final String body;

        Endpoint(String path, int limit, int window, int servedStatus, String body) {
            this.path = path;
            this.limit = limit;
            this.window = window;
            this.servedStatus = servedStatus;
            this.body = body;
        }

        String body(String email) {
            return body.formatted(email);
        }
    }

    @Autowired
    MockMvc mockMvc;
    @Autowired
    StringRedisTemplate redis;
    @Autowired
    UserRepository users;
    @Autowired
    AuthCodeStore codes;
    @Autowired
    PasswordEncoder encoder;
    @MockitoBean
    JavaMailSender mailSender;

    @BeforeEach
    void emptyRedis() {
        redis.execute((RedisCallback<Void>) connection -> {
            connection.serverCommands().flushDb();
            return null;
        });
    }

    @ParameterizedTest
    @EnumSource(Endpoint.class)
    void requestsWithinTheLimitAreServedAndTheNextOneIsRejected(Endpoint endpoint) throws Exception {
        for (int request = 1; request <= endpoint.limit; request++) {
            call(endpoint, CLIENT).andExpect(status().is(endpoint.servedStatus));
        }

        call(endpoint, CLIENT).andExpect(status().isTooManyRequests());
    }

    // A limit only for emails without an account would show which emails have one
    @ParameterizedTest
    @EnumSource(value = Endpoint.class, names = {"REGISTER_START", "LOGIN_START", "RESET_START"})
    void limitIsTheSameForAnEmailWithAnAccount(Endpoint endpoint) throws Exception {
        String email = "has-account-" + endpoint.path + "@example.com";
        // The password of every request: login_start mails a code only for the right one
        users.save(new AppUser(email, encoder.encode("correct-horse-battery")));

        for (int request = 1; request <= endpoint.limit; request++) {
            call(endpoint, CLIENT, email).andExpect(status().is(endpoint.servedStatus));
        }

        call(endpoint, CLIENT, email).andExpect(status().isTooManyRequests());
        verify(mailSender, times(endpoint.limit)).send(any(SimpleMailMessage.class));
    }

    @ParameterizedTest
    @EnumSource(Endpoint.class)
    void rejectedRequestSaysHowLongToWait(Endpoint endpoint) throws Exception {
        reachLimit(endpoint);

        call(endpoint, CLIENT).andExpect(header().string("Retry-After", String.valueOf(endpoint.window)));
    }

    @Test
    void rejectedRegisterStartSendsNoMail() throws Exception {
        reachLimit(Endpoint.REGISTER_START);

        verify(mailSender, times(REGISTER_LIMIT)).send(any(SimpleMailMessage.class));
    }

    @ParameterizedTest
    @EnumSource(value = Endpoint.class, names = {"REGISTER_START", "LOGIN_START", "RESET_START"})
    void rejectedStartMakesNoFlow(Endpoint endpoint) throws Exception {
        reachLimit(endpoint);
        int flowKeys = redis.keys("flow:*").size();
        assertThat(flowKeys).isPositive();

        call(endpoint, CLIENT)
                .andExpect(status().isTooManyRequests())
                .andExpect(cookie().doesNotExist(RegistrationTest.REGISTER_FLOW))
                .andExpect(cookie().doesNotExist(RegistrationTest.LOGIN_FLOW))
                .andExpect(cookie().doesNotExist(PasswordResetTest.RESET_FLOW));

        assertThat(redis.keys("flow:*")).hasSize(flowKeys);
    }

    @Test
    void rejectedRegisterFinishDoesNotCheckTheCode() throws Exception {
        Flow flow = codes.startFlow(REGISTER, EMAIL);
        reachLimit(Endpoint.REGISTER_FINISH);

        mockMvc.perform(post("/api/auth/email/register_finish").contextPath("/api")
                        .with(from(CLIENT))
                        .cookie(new Cookie(RegistrationTest.REGISTER_FLOW, flow.id()))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(Endpoint.REGISTER_FINISH.body(EMAIL).replace("000000", flow.code())))
                .andExpect(status().isTooManyRequests());

        assertThat(users.existsByEmail(EMAIL)).isFalse();
        assertThat(codes.verifyCode(REGISTER, flow.id(), EMAIL, flow.code())).as("the code is still unused").isTrue();
    }

    @ParameterizedTest
    @EnumSource(Endpoint.class)
    void reachedLimitLeavesTheOtherEndpointsOpen(Endpoint reached) throws Exception {
        reachLimit(reached);

        for (Endpoint other : Endpoint.values()) {
            if (other != reached) {
                call(other, CLIENT).andExpect(status().is(other.servedStatus));
            }
        }
    }

    @ParameterizedTest
    @EnumSource(Endpoint.class)
    void reachedLimitLeavesOtherClientsOpen(Endpoint endpoint) throws Exception {
        reachLimit(endpoint);

        call(endpoint, OTHER_CLIENT, EMAIL).andExpect(status().is(endpoint.servedStatus));
    }

    @ParameterizedTest
    @EnumSource(Endpoint.class)
    void reachedLimitLeavesOtherEmailsOpen(Endpoint endpoint) throws Exception {
        reachLimit(endpoint);

        call(endpoint, CLIENT, OTHER_EMAIL).andExpect(status().is(endpoint.servedStatus));
    }

    @ParameterizedTest
    @EnumSource(Endpoint.class)
    void emailInOtherLetterCaseCountsAsTheSameEmail(Endpoint endpoint) throws Exception {
        reachLimit(endpoint);

        call(endpoint, CLIENT, "Limited@EXAMPLE.com").andExpect(status().isTooManyRequests());
    }

    // A new email for each request must not get around it
    @Test
    void mailLimitCountsTheStartsOfOneClientForEveryEmail() throws Exception {
        List<Endpoint> starts = List.of(Endpoint.REGISTER_START, Endpoint.LOGIN_START, Endpoint.RESET_START);
        for (int request = 1; request <= MAIL_LIMIT; request++) {
            call(starts.get(request % starts.size()), CLIENT, "mail-" + request + "@example.com")
                    .andExpect(status().isAccepted());
        }

        call(Endpoint.REGISTER_START, CLIENT, "mail-last@example.com")
                .andExpect(status().isTooManyRequests())
                .andExpect(header().string("Retry-After", String.valueOf(MAIL_WINDOW)));
        call(Endpoint.REGISTER_START, OTHER_CLIENT, "mail-last@example.com").andExpect(status().isAccepted());
    }

    // The answer stays the same: only the mail is left out
    @Test
    void mailsOverTheLimitOfTheServiceAreNotSent() throws Exception {
        for (int request = 1; request <= MAIL_SENT_LIMIT + 1; request++) {
            call(Endpoint.REGISTER_START, "203.0.113." + (100 + request), "sent-" + request + "@example.com")
                    .andExpect(status().isAccepted());
        }

        verify(mailSender, times(MAIL_SENT_LIMIT)).send(any(SimpleMailMessage.class));
    }

    @Test
    void globalLimitRejectsFurtherRequestsToEveryEndpoint() throws Exception {
        for (int request = 1; request <= GLOBAL_LIMIT; request++) {
            // The body shows the request reached the endpoint, not only that it was not rejected
            health(CLIENT).andExpect(status().isOk()).andExpect(content().string(containsString("UP")));
        }

        health(CLIENT).andExpect(status().isTooManyRequests())
                .andExpect(header().string("Retry-After", String.valueOf(GLOBAL_WINDOW)));
        for (Endpoint endpoint : Endpoint.values()) {
            call(endpoint, CLIENT).andExpect(status().isTooManyRequests());
        }
    }

    @Test
    void globalLimitOfOneAddressLeavesOtherAddressesOpen() throws Exception {
        for (int request = 1; request <= GLOBAL_LIMIT; request++) {
            health(CLIENT);
        }
        health(CLIENT).andExpect(status().isTooManyRequests());

        health(OTHER_CLIENT).andExpect(status().isOk()).andExpect(content().string(containsString("UP")));
        call(Endpoint.REGISTER_START, OTHER_CLIENT).andExpect(status().isAccepted());
    }

    // An IPv6 client can use any address of its /64 network
    @Test
    void addressesOfOneIpv6NetworkCountAsOneClient() throws Exception {
        for (int request = 1; request <= GLOBAL_LIMIT; request++) {
            health("2001:db8:0:1::" + request);
        }

        health("2001:db8:0:1:ffff::1").andExpect(status().isTooManyRequests());
        health("2001:db8:0:2::1").andExpect(status().isOk());
    }

    @Test
    void translatedIpv4ClientsCountSeparately() throws Exception {
        for (int request = 1; request <= GLOBAL_LIMIT; request++) {
            health("64:ff9b::203.0.113.1");
        }

        health("64:ff9b::203.0.113.1").andExpect(status().isTooManyRequests());
        health("64:ff9b::203.0.113.2").andExpect(status().isOk());
    }

    @Test
    void addressThatCannotBeReadIsRejected() throws Exception {
        health("203.0.113.10:4711").andExpect(status().isBadRequest());
    }

    // The filter must count before Spring Security answers, or requests without a token would be free
    @Test
    void requestsRejectedBySpringSecurityAreCounted() throws Exception {
        for (int request = 1; request <= GLOBAL_LIMIT; request++) {
            protectedPath().andExpect(status().isUnauthorized());
        }

        protectedPath().andExpect(status().isTooManyRequests());
    }

    @ParameterizedTest
    @EnumSource(Endpoint.class)
    void addressesOfOneIpv6NetworkShareTheEndpointLimit(Endpoint endpoint) throws Exception {
        for (int request = 1; request <= endpoint.limit; request++) {
            call(endpoint, "2001:db8:0:1::" + request, EMAIL);
        }

        call(endpoint, "2001:db8:0:1:ffff::1", EMAIL).andExpect(status().isTooManyRequests());
        call(endpoint, "2001:db8:0:2::1", EMAIL).andExpect(status().is(endpoint.servedStatus));
    }

    // A client that keeps trying must get back in
    @Test
    void laterRequestsDoNotExtendTheWindow() throws Exception {
        call(Endpoint.LOGIN_FINISH, CLIENT);
        Set<String> counters = redis.keys("*");
        for (String key : counters) {
            redis.expire(key, Duration.ofSeconds(30));
        }

        call(Endpoint.LOGIN_FINISH, CLIENT);

        assertThat(counters).isNotEmpty()
                .allSatisfy(key -> assertThat(redis.getExpire(key)).as(key).isBetween(1L, 30L));
    }

    // The service can fail between counting and setting the expiry
    @Test
    void counterLeftWithoutAnExpiryGetsOneWithTheNextRequest() throws Exception {
        call(Endpoint.LOGIN_FINISH, CLIENT);
        Set<String> counters = redis.keys("*");
        for (String key : counters) {
            redis.persist(key);
        }

        call(Endpoint.LOGIN_FINISH, CLIENT);

        assertThat(counters).isNotEmpty()
                .allSatisfy(key -> assertThat(redis.getExpire(key)).as(key).isPositive());
    }

    @Test
    void counterKeysDoNotHoldTheEmail() throws Exception {
        call(Endpoint.LOGIN_FINISH, CLIENT);

        assertThat(redis.keys("*")).isNotEmpty().noneMatch(key -> key.contains(EMAIL));
    }

    // A counter without an expiry would block its client forever
    @Test
    void everyCounterExpiresAfterItsOwnWindow() throws Exception {
        for (Endpoint endpoint : Endpoint.values()) {
            call(endpoint, CLIENT);
        }

        List<Long> expiries = redis.keys("*").stream().map(redis::getExpire).toList();
        assertThat(expiries).as("seconds until each Redis key expires").allMatch(seconds -> seconds > 0);
        for (int window : List.of(REGISTER_WINDOW, REGISTER_VERIFY_WINDOW, LOGIN_WINDOW, LOGIN_VERIFY_WINDOW, RESET_WINDOW,
                RESET_VERIFY_WINDOW, GLOBAL_WINDOW, MAIL_WINDOW, MAIL_SENT_WINDOW)) {
            assertThat(expiries).as("a counter that expires after %s seconds", window)
                    .anyMatch(seconds -> seconds > window - 30 && seconds <= window);
        }
    }

    private void reachLimit(Endpoint endpoint) throws Exception {
        for (int request = 1; request <= endpoint.limit; request++) {
            call(endpoint, CLIENT);
        }
        call(endpoint, CLIENT).andExpect(status().isTooManyRequests());
    }

    private ResultActions call(Endpoint endpoint, String address) throws Exception {
        return call(endpoint, address, EMAIL);
    }

    private ResultActions call(Endpoint endpoint, String address, String email) throws Exception {
        return mockMvc.perform(post("/api/auth/email/" + endpoint.path).contextPath("/api")
                .with(from(address))
                .contentType(MediaType.APPLICATION_JSON)
                .content(endpoint.body(email)));
    }

    private ResultActions protectedPath() throws Exception {
        return mockMvc.perform(get("/api/account").contextPath("/api")
                .with(from(CLIENT)));
    }

    private ResultActions health(String address) throws Exception {
        return mockMvc.perform(get("/api/actuator/health").contextPath("/api").with(from(address)));
    }

    private static RequestPostProcessor from(String address) {
        return request -> {
            request.setRemoteAddr(address);
            return request;
        };
    }
}
