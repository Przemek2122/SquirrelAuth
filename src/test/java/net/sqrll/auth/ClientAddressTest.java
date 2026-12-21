package net.sqrll.auth;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.SpringBootTest.WebEnvironment;
import org.springframework.context.annotation.Import;
import org.springframework.data.redis.core.RedisCallback;
import org.springframework.data.redis.core.StringRedisTemplate;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;

import static org.assertj.core.api.Assertions.assertThat;

// A real server: it, not the application, reads X-Forwarded-For
class ClientAddressTest {
    static final int GLOBAL_LIMIT = 3;

    private static final HttpClient HTTP = HttpClient.newHttpClient();

    // The tests connect from this machine, which the default settings trust as a proxy
    @Nested
    @SpringBootTest(webEnvironment = WebEnvironment.RANDOM_PORT,
            properties = "app.rate-limit.global.limit=" + GLOBAL_LIMIT)
    @Import(TestcontainersConfiguration.class)
    class ThroughATrustedProxy {
        @Value("${local.server.port}")
        int port;
        @Autowired
        StringRedisTemplate redis;

        @BeforeEach
        void emptyRedis() {
            flush(redis);
        }

        @Test
        void addressNamedByTheProxyIsTheOneCounted() throws Exception {
            for (int request = 1; request <= GLOBAL_LIMIT; request++) {
                assertThat(health(port, "203.0.113.50")).isEqualTo(200);
            }

            assertThat(health(port, "203.0.113.50")).isEqualTo(429);
            assertThat(health(port, "203.0.113.60")).isEqualTo(200);
        }

        // A proxy adds the address it saw at the end of the header
        @Test
        void addressWrittenByTheClientIsNotCounted() throws Exception {
            for (int request = 1; request <= GLOBAL_LIMIT; request++) {
                assertThat(health(port, "198.51.100." + request + ", 203.0.113.70")).isEqualTo(200);
            }

            assertThat(health(port, "198.51.100.99, 203.0.113.70")).isEqualTo(429);
        }

        @Test
        void requestWithoutTheHeaderCountsForTheConnectingAddress() throws Exception {
            for (int request = 1; request <= GLOBAL_LIMIT; request++) {
                assertThat(health(port, null)).isEqualTo(200);
            }

            assertThat(health(port, null)).isEqualTo(429);
            assertThat(health(port, "203.0.113.80")).isEqualTo(200);
        }
    }

    @Nested
    @SpringBootTest(webEnvironment = WebEnvironment.RANDOM_PORT, properties = {
            "app.rate-limit.global.limit=" + GLOBAL_LIMIT,
            // Not this machine's address, so the tests are no longer a trusted proxy
            "server.tomcat.remoteip.internal-proxies=192[.]0[.]2[.]1",
    })
    @Import(TestcontainersConfiguration.class)
    class FromAnAddressThatIsNotATrustedProxy {
        @Value("${local.server.port}")
        int port;

        @Test
        void headerIsIgnored() throws Exception {
            for (int request = 1; request <= GLOBAL_LIMIT; request++) {
                assertThat(health(port, "203.0.113." + request)).isEqualTo(200);
            }

            assertThat(health(port, "203.0.113.99")).isEqualTo(429);
        }
    }

    private static void flush(StringRedisTemplate redis) {
        redis.execute((RedisCallback<Void>) connection -> {
            connection.serverCommands().flushDb();
            return null;
        });
    }

    private static int health(int port, String forwardedFor) throws Exception {
        var request = HttpRequest.newBuilder(URI.create("http://localhost:" + port + "/api/actuator/health"))
                .timeout(Duration.ofSeconds(10));
        if (forwardedFor != null) {
            request.header("X-Forwarded-For", forwardedFor);
        }
        return HTTP.send(request.build(), HttpResponse.BodyHandlers.discarding()).statusCode();
    }
}
