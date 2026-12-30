package net.sqrll.auth;

import net.sqrll.auth.services.ServiceProperties;
import org.junit.jupiter.api.Test;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.env.MutablePropertySources;
import org.springframework.core.env.StandardEnvironment;
import org.springframework.core.io.support.ResourcePropertySource;

import java.io.IOException;
import java.io.UncheckedIOException;

import static org.assertj.core.api.Assertions.assertThat;

class ServicePropertiesTest {
    private static final String ACCESS_DEFAULT =
            "access-token-default must be from access-token-shortest to access-token-longest";
    private static final String REFRESH_DEFAULT =
            "refresh-token-default must be 0 or from refresh-token-shortest to refresh-token-longest";
    private static final String REFRESH_RANGE = "refresh-token-shortest must not be longer than refresh-token-longest";

    // Only the shipped application.properties: no environment variable or secrets folder of the machine running
    // the tests
    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withInitializer(context -> {
                MutablePropertySources sources = context.getEnvironment().getPropertySources();
                sources.remove(StandardEnvironment.SYSTEM_ENVIRONMENT_PROPERTY_SOURCE_NAME);
                sources.remove(StandardEnvironment.SYSTEM_PROPERTIES_PROPERTY_SOURCE_NAME);
                sources.addLast(shippedSettings());
            })
            .withUserConfiguration(Settings.class);

    @Configuration
    @EnableConfigurationProperties(ServiceProperties.class)
    static class Settings { }

    @Test
    void settingsWithinTheirRangesStart() {
        runner.run(context -> assertThat(context).hasNotFailed());
        runner.withPropertyValues("app.services.refresh-token-default=0")
                .run(context -> assertThat(context).hasNotFailed());
        runner.withPropertyValues("app.services.access-token-default=24h", "app.services.refresh-token-default=90d")
                .run(context -> assertThat(context).hasNotFailed());
    }

    @Test
    void accessDefaultOutsideItsRangeStopsTheStart() {
        assertStopped(ACCESS_DEFAULT, "app.services.access-token-default=4m");
        assertStopped(ACCESS_DEFAULT, "app.services.access-token-default=25h");
    }

    @Test
    void refreshDefaultOutsideItsRangeStopsTheStart() {
        assertStopped(REFRESH_DEFAULT, "app.services.refresh-token-default=59m");
        assertStopped(REFRESH_DEFAULT, "app.services.refresh-token-default=91d");
    }

    // With the default 0 no other check notices it
    @Test
    void reversedRefreshRangeStopsTheStart() {
        assertStopped(REFRESH_RANGE, "app.services.refresh-token-shortest=90d", "app.services.refresh-token-longest=1h",
                "app.services.refresh-token-default=0");
    }

    private static ResourcePropertySource shippedSettings() {
        try {
            return new ResourcePropertySource("file:src/main/resources/application.properties");
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    private void assertStopped(String message, String... settings) {
        runner.withPropertyValues(settings)
                .run(context -> assertThat(context).getFailure().rootCause().hasMessageContaining(message));
    }
}
