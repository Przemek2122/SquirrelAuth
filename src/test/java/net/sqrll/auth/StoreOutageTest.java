package net.sqrll.auth;

import net.sqrll.auth.RateLimitTest.Endpoint;
import net.sqrll.auth.security.RateLimiter;
import net.sqrll.auth.signin.TokenStore;
import net.sqrll.auth.user.AppUser;
import net.sqrll.auth.user.NameChanges;
import net.sqrll.auth.user.UserRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.SpringBootTest.WebEnvironment;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.testcontainers.service.connection.ServiceConnection;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.dao.DataAccessException;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.postgresql.PostgreSQLContainer;

import java.io.IOException;
import java.net.ServerSocket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.List;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.awaitility.Awaitility.await;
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
        @Autowired
        NameChanges nameChanges;
        @Autowired
        UserRepository users;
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
            assertThatThrownBy(() -> rateLimiter.countAndCheckResetIsLimitReached(ADDRESS, EMAIL))
                    .isInstanceOf(DataAccessException.class);
            assertThatThrownBy(() -> rateLimiter.countAndCheckResetVerifyIsLimitReached(ADDRESS, EMAIL))
                    .isInstanceOf(DataAccessException.class);
            assertThatThrownBy(() -> rateLimiter.countAndCheckOidcIsLimitReached(ADDRESS, "google"))
                    .isInstanceOf(DataAccessException.class);
            assertThatThrownBy(() -> rateLimiter.countAndCheckOidcVerifyIsLimitReached(ADDRESS, "google"))
                    .isInstanceOf(DataAccessException.class);
            assertThatThrownBy(() -> rateLimiter.countAndCheckUserIsLimitReached(UUID.randomUUID()))
                    .isInstanceOf(DataAccessException.class);
            assertThatThrownBy(() -> rateLimiter.countAndCheckLogoutIsLimitReached(ADDRESS, UUID.randomUUID()))
                    .isInstanceOf(DataAccessException.class);
        }

        // The wait cannot be started: the change must fail, not go through without one
        @Test
        void nameChangeFails() {
            AppUser user = users.save(new AppUser("outage-name@example.com", "not-a-hash"));

            assertThatThrownBy(() -> nameChanges.change(user.getId(), "Changed Without Redis"))
                    .isInstanceOf(DataAccessException.class);
            assertThat(users.findById(user.getId()).orElseThrow().getName()).isEqualTo(user.getName());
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
        @Autowired
        TokenStore tokens;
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

        // The account of a token cannot be read: the request must fail, not go on signed in or signed out
        @Test
        void requestWithAWorkingTokenFails() throws Exception {
            String token = tokens.create(UUID.randomUUID(), 0).value();
            var request = HttpRequest.newBuilder(URI.create("http://localhost:" + port + "/api/auth/me"))
                    .timeout(TIMEOUT)
                    .header("Authorization", "Bearer " + token)
                    .build();

            assertThat(HTTP.send(request, HttpResponse.BodyHandlers.discarding()).statusCode()).isEqualTo(500);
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

    @Nested
    @SpringBootTest(webEnvironment = WebEnvironment.RANDOM_PORT, properties = {
            "app.rate-limit.login.limit=" + AfterAnOutage.LOGIN_LIMIT,
            // The waiting asks many times from one address
            "app.rate-limit.global.limit=100000",
            "spring.data.redis.timeout=1s",
            "spring.datasource.hikari.connection-timeout=2000",
            "spring.datasource.hikari.validation-timeout=250",
    })
    @Import(AfterAnOutage.RestartableContainers.class)
    @DirtiesContext
    class AfterAnOutage {
        static final int LOGIN_LIMIT = 2;
        // The Redis client waits up to 30 seconds before it tries to connect again
        static final Duration RETURN_TIME = Duration.ofSeconds(60);

        // A fixed port: a container started again otherwise gets a new one, which the application does not know
        @TestConfiguration(proxyBeanMethods = false)
        static class RestartableContainers extends TestcontainersConfiguration {
            @Bean
            @ServiceConnection
            @Override
            PostgreSQLContainer postgresContainer() {
                PostgreSQLContainer container = super.postgresContainer();
                container.setPortBindings(List.of(freePort() + ":5432"));
                return container;
            }

            @Bean
            @ServiceConnection(name = "redis")
            @Override
            GenericContainer<?> redisContainer() {
                GenericContainer<?> container = super.redisContainer();
                container.setPortBindings(List.of(freePort() + ":6379"));
                return container;
            }

            private static int freePort() {
                try (ServerSocket socket = new ServerSocket(0)) {
                    return socket.getLocalPort();
                } catch (IOException e) {
                    throw new IllegalStateException(e);
                }
            }
        }

        @Value("${local.server.port}")
        int port;
        @Autowired
        @Qualifier("redisContainer")
        GenericContainer<?> redis;
        @Autowired
        PostgreSQLContainer database;
        @Autowired
        TokenStore tokens;
        @Autowired
        UserRepository users;
        @MockitoBean
        JavaMailSender mailSender;

        @BeforeEach
        void bothRun() {
            start(redis);
            start(database);
            await().atMost(RETURN_TIME).untilAsserted(() -> assertThat(health(port)).isEqualTo(200));
        }

        @Test
        void redisComesBack() throws Exception {
            stop(redis);
            assertThat(post(port, Endpoint.LOGIN_START, "redis-back@example.com")).isEqualTo(500);

            start(redis);

            assertServedAndCounted("redis-back@example.com");
            // 401: the token is found again and its account looked up, and there is none
            assertThat(me()).isEqualTo(401);
        }

        @Test
        void databaseComesBack() throws Exception {
            stop(database);
            assertThat(post(port, Endpoint.LOGIN_START, "database-back@example.com")).isEqualTo(500);
            assertThat(me()).isEqualTo(500);

            start(database);

            // 401: the account of the token is looked up again, and there is none
            await().atMost(RETURN_TIME).untilAsserted(() -> assertThat(me()).isEqualTo(401));
            assertThat(post(port, Endpoint.REGISTER_START, "database-back@example.com")).isEqualTo(202);
        }

        @Test
        void redisBackWithoutTheDatabaseCountsButServesNothing() throws Exception {
            stop(redis);
            stop(database);

            start(redis);

            String email = "only-redis@example.com";
            await().atMost(RETURN_TIME).untilAsserted(() -> assertThat(health(port)).isEqualTo(503));
            for (int request = 1; request <= LOGIN_LIMIT; request++) {
                assertThat(post(port, Endpoint.LOGIN_START, email)).isEqualTo(500);
            }
            assertThat(post(port, Endpoint.LOGIN_START, email)).isEqualTo(429);
            assertThat(me()).isEqualTo(500);
            verifyNoInteractions(mailSender);
        }

        @Test
        void databaseBackWithoutRedisServesNothing() throws Exception {
            stop(redis);
            stop(database);

            start(database);

            // Asked through the application: its database connections work again, so only Redis is missing
            await().atMost(RETURN_TIME).ignoreExceptions().until(() -> users.count() >= 0);
            for (Endpoint endpoint : Endpoint.values()) {
                assertThat(post(port, endpoint, "only-database@example.com")).as(endpoint.path).isEqualTo(500);
            }
            assertThat(health(port)).isEqualTo(500);
            verifyNoInteractions(mailSender);
        }

        @Test
        void bothComeBack() throws Exception {
            stop(redis);
            stop(database);
            assertThat(post(port, Endpoint.LOGIN_START, "both-back@example.com")).isEqualTo(500);

            start(database);
            start(redis);

            assertServedAndCounted("both-back@example.com");
        }

        // Counted again too: a limit that passed every request would also answer 202
        private void assertServedAndCounted(String email) throws Exception {
            await().atMost(RETURN_TIME).untilAsserted(() -> assertThat(health(port)).isEqualTo(200));
            // Another email: the request sent during the outage may still be counted once Redis is back
            String fresh = "after-" + email;
            for (int request = 1; request <= LOGIN_LIMIT; request++) {
                assertThat(post(port, Endpoint.LOGIN_START, fresh)).isEqualTo(202);
            }
            assertThat(post(port, Endpoint.LOGIN_START, fresh)).isEqualTo(429);
        }

        private int me() throws Exception {
            var request = HttpRequest.newBuilder(URI.create("http://localhost:" + port + "/api/auth/me"))
                    .timeout(TIMEOUT)
                    .header("Authorization", "Bearer " + tokens.create(UUID.randomUUID(), 0).value())
                    .build();
            return HTTP.send(request, HttpResponse.BodyHandlers.discarding()).statusCode();
        }

        // Not container.stop(): that removes the container, and its data with it
        private static void stop(GenericContainer<?> container) {
            if (container.isRunning()) {
                container.getDockerClient().stopContainerCmd(container.getContainerId()).exec();
            }
        }

        private static void start(GenericContainer<?> container) {
            if (!container.isRunning()) {
                container.getDockerClient().startContainerCmd(container.getContainerId()).exec();
            }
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
