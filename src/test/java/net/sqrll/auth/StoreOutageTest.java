package net.sqrll.auth;

import net.sqrll.auth.RateLimitTest.Endpoint;
import net.sqrll.auth.security.RateLimiter;
import net.sqrll.auth.signin.TokenStore;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.SpringBootTest.WebEnvironment;
import org.springframework.context.annotation.Import;
import org.springframework.dao.DataAccessException;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.postgresql.PostgreSQLContainer;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.verifyNoInteractions;

// A real server: only it turns an error in a filter into a 500 answer
class StoreOutageTest {
    private static final String ADDRESS = "203.0.113.30";
    private static final String EMAIL = "outage@example.com";

    private static final HttpClient HTTP = HttpClient.newHttpClient();
    private static final Duration TIMEOUT = Duration.ofSeconds(10);

    // @DirtiesContext: no other test may get the application whose container was stopped
    @Nested
    @SpringBootTest(webEnvironment = WebEnvironment.RANDOM_PORT, properties = "spring.data.redis.timeout=1s")
    @Import(TestcontainersConfiguration.class)
    @DirtiesContext
    class WithoutRedis {
        @Value("${local.server.port}")
        int port;
        @Autowired
        @Qualifier("redisContainer")
        GenericContainer<?> redisContainer;
        @Autowired
        RateLimiter rateLimiter;
        @Autowired
        TokenStore tokens;
        @MockitoBean
        JavaMailSender mailSender;

        @BeforeEach
        void stopRedis() throws Exception {
            if (redisContainer.isRunning()) {
                assertThat(health(port)).as("health while Redis runs").isEqualTo(200);
                redisContainer.stop();
            }
        }

        // A request that cannot be counted must fail, not pass uncounted
        @Test
        void noRequestIsServed() throws Exception {
            for (Endpoint endpoint : Endpoint.values()) {
                assertThat(post(port, endpoint, EMAIL)).as(endpoint.path).isEqualTo(500);
            }
            assertThat(health(port)).isEqualTo(500);
            verifyNoInteractions(mailSender);
        }

        // Called directly: over HTTP the limit on every request fails first and hides these
        @Test
        void everyEndpointLimitFails() {
            assertThatThrownBy(() -> rateLimiter.countAndCheckRegisterIsLimitReached(ADDRESS, EMAIL))
                    .isInstanceOf(DataAccessException.class);
            assertThatThrownBy(() -> rateLimiter.countAndCheckRegisterVerifyIsLimitReached(ADDRESS, EMAIL))
                    .isInstanceOf(DataAccessException.class);
            assertThatThrownBy(() -> rateLimiter.countAndCheckLoginIsLimitReached(ADDRESS, EMAIL))
                    .isInstanceOf(DataAccessException.class);
            assertThatThrownBy(() -> rateLimiter.countAndCheckLoginVerifyIsLimitReached(ADDRESS, EMAIL))
                    .isInstanceOf(DataAccessException.class);
            assertThatThrownBy(() -> rateLimiter.countAndCheckUserIsLimitReached(UUID.randomUUID()))
                    .isInstanceOf(DataAccessException.class);
        }

        // Or a request with a token would go on signed out, as if the token were unknown
        @Test
        void tokenLookupFails() {
            assertThatThrownBy(() -> tokens.find("A".repeat(128))).isInstanceOf(DataAccessException.class);
        }
    }

    @Nested
    @SpringBootTest(webEnvironment = WebEnvironment.RANDOM_PORT, properties = {
            "app.rate-limit.login.limit=" + WithoutTheDatabase.LOGIN_LIMIT,
            // The pool otherwise waits 30 seconds for a connection
            "spring.datasource.hikari.connection-timeout=2000",
            "spring.datasource.hikari.validation-timeout=250",
    })
    @Import(TestcontainersConfiguration.class)
    @DirtiesContext
    class WithoutTheDatabase {
        static final int LOGIN_LIMIT = 2;

        @Value("${local.server.port}")
        int port;
        @Autowired
        PostgreSQLContainer postgresContainer;
        @MockitoBean
        JavaMailSender mailSender;

        @BeforeEach
        void stopTheDatabase() {
            postgresContainer.stop();
        }

        @Test
        void requestsFailAndSendNoMail() throws Exception {
            assertThat(post(port, Endpoint.REGISTER_START, EMAIL)).isEqualTo(500);
            assertThat(post(port, Endpoint.LOGIN_START, EMAIL)).isEqualTo(500);
            verifyNoInteractions(mailSender);
        }

        // The limits need only Redis
        @Test
        void failedRequestsAreStillCounted() throws Exception {
            for (int request = 1; request <= LOGIN_LIMIT; request++) {
                assertThat(post(port, Endpoint.LOGIN_START, "counted@example.com")).isEqualTo(500);
            }
            assertThat(post(port, Endpoint.LOGIN_START, "counted@example.com")).isEqualTo(429);
        }
    }

    private static int post(int port, Endpoint endpoint, String email) throws Exception {
        var request = HttpRequest.newBuilder(URI.create("http://localhost:" + port + "/api/auth/email/" + endpoint.path))
                .timeout(TIMEOUT)
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(endpoint.body(email)))
                .build();
        return HTTP.send(request, HttpResponse.BodyHandlers.discarding()).statusCode();
    }

    private static int health(int port) throws Exception {
        var request = HttpRequest.newBuilder(URI.create("http://localhost:" + port + "/api/actuator/health"))
                .timeout(TIMEOUT)
                .build();
        return HTTP.send(request, HttpResponse.BodyHandlers.discarding()).statusCode();
    }
}
