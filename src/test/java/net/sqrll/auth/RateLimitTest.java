package net.sqrll.auth;

import net.sqrll.auth.signin.AuthCodeStore;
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
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;
import org.springframework.test.web.servlet.request.RequestPostProcessor;

import java.time.Duration;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

// Every limit and every window has a different value, so a counter that reads another counter's setting fails a test.
// The settings differ from the other test classes, so Spring starts a separate application with its own Redis here;
// emptying that Redis before each test cannot disturb them.
@SpringBootTest(properties = {
        "app.rate-limit.register.limit=" + RateLimitTest.REGISTER_LIMIT,
        "app.rate-limit.register_verify.limit=" + RateLimitTest.REGISTER_VERIFY_LIMIT,
        "app.rate-limit.login.limit=" + RateLimitTest.LOGIN_LIMIT,
        "app.rate-limit.login_verify.limit=" + RateLimitTest.LOGIN_VERIFY_LIMIT,
        "app.rate-limit.global.limit=" + RateLimitTest.GLOBAL_LIMIT,
        "app.rate-limit.register.window=" + RateLimitTest.REGISTER_WINDOW + "s",
        "app.rate-limit.register_verify.window=" + RateLimitTest.REGISTER_VERIFY_WINDOW + "s",
        "app.rate-limit.login.window=" + RateLimitTest.LOGIN_WINDOW + "s",
        "app.rate-limit.login_verify.window=" + RateLimitTest.LOGIN_VERIFY_WINDOW + "s",
        "app.rate-limit.global.window=" + RateLimitTest.GLOBAL_WINDOW + "s",
})
@AutoConfigureMockMvc
@Import(TestcontainersConfiguration.class)
class RateLimitTest {
    static final int REGISTER_LIMIT = 2;
    static final int REGISTER_VERIFY_LIMIT = 3;
    static final int LOGIN_LIMIT = 4;
    static final int LOGIN_VERIFY_LIMIT = 5;
    // Above the number of requests any endpoint test sends, so only the global tests reach it
    static final int GLOBAL_LIMIT = 20;

    // In seconds, a minute apart, and all shorter than the 10 minutes a mailed code is kept in the same Redis
    static final int REGISTER_WINDOW = 60;
    static final int REGISTER_VERIFY_WINDOW = 120;
    static final int LOGIN_WINDOW = 180;
    static final int LOGIN_VERIFY_WINDOW = 240;
    static final int GLOBAL_WINDOW = 300;

    private static final String CLIENT = "203.0.113.10";
    private static final String OTHER_CLIENT = "203.0.113.20";

    enum Endpoint {
        REGISTER_START("register_start", REGISTER_LIMIT, 202, """
                {"email": "limited@example.com"}
                """),
        // 400: the request reaches the service, which rejects the code
        REGISTER_FINISH("register_finish", REGISTER_VERIFY_LIMIT, 400, """
                {"email": "limited@example.com", "code": "000000",
                 "password": "correct-horse-battery", "password_repeat": "correct-horse-battery"}
                """),
        LOGIN_START("login_start", LOGIN_LIMIT, 202, """
                {"email": "limited@example.com", "password": "correct-horse-battery"}
                """),
        // 200 while login_finish checks nothing; change it together with the endpoint
        LOGIN_FINISH("login_finish", LOGIN_VERIFY_LIMIT, 200, """
                {"email": "limited@example.com", "code": "000000"}
                """);

        final String path;
        final int limit;
        final int servedStatus;
        final String body;

        Endpoint(String path, int limit, int servedStatus, String body) {
            this.path = path;
            this.limit = limit;
            this.servedStatus = servedStatus;
            this.body = body;
        }
    }

    @Autowired
    MockMvc mockMvc;
    @Autowired
    StringRedisTemplate redis;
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

    @ParameterizedTest
    @EnumSource(Endpoint.class)
    void reachedLimitLeavesTheOtherEndpointsOpen(Endpoint reached) throws Exception {
        for (int request = 1; request <= reached.limit; request++) {
            call(reached, CLIENT);
        }
        call(reached, CLIENT).andExpect(status().isTooManyRequests());

        for (Endpoint other : Endpoint.values()) {
            if (other != reached) {
                call(other, CLIENT).andExpect(status().is(other.servedStatus));
            }
        }
    }

    @Test
    void globalLimitRejectsFurtherRequestsToEveryEndpoint() throws Exception {
        for (int request = 1; request <= GLOBAL_LIMIT; request++) {
            // The body shows the request reached the endpoint, not only that it was not rejected
            health(CLIENT).andExpect(status().isOk()).andExpect(content().string(containsString("UP")));
        }

        health(CLIENT).andExpect(status().isTooManyRequests());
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

    // A counter without an expiry would block its client forever
    @Test
    void everyCounterExpiresAfterItsOwnWindow() throws Exception {
        for (Endpoint endpoint : Endpoint.values()) {
            call(endpoint, CLIENT);
        }

        List<Long> expiries = redis.keys("*").stream().map(redis::getExpire).toList();
        assertThat(expiries).as("seconds until each Redis key expires").allMatch(seconds -> seconds > 0);
        for (int window : List.of(REGISTER_WINDOW, REGISTER_VERIFY_WINDOW, LOGIN_WINDOW, LOGIN_VERIFY_WINDOW, GLOBAL_WINDOW)) {
            assertThat(expiries).as("a counter that expires after %s seconds", window)
                    .anyMatch(seconds -> seconds > window - 30 && seconds <= window);
        }
    }

    private ResultActions call(Endpoint endpoint, String address) throws Exception {
        return mockMvc.perform(post("/api/auth/email/" + endpoint.path).contextPath("/api")
                .with(from(address))
                .contentType(MediaType.APPLICATION_JSON)
                .content(endpoint.body));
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
