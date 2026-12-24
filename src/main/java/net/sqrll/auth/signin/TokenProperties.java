package net.sqrll.auth.signin;

import jakarta.validation.constraints.AssertTrue;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotNull;
import org.hibernate.validator.constraints.time.DurationMin;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

import java.time.Duration;

/**
 * Settings of the tokens of signed-in users.
 *
 * @param length           characters of a token: 22 name its session, the rest (at least 21, 126 random bits) are its
 *                         own; a cookie holds about 4000
 * @param lifetime         how long a token works; one with less than half of it left is replaced
 * @param sessionLifetime  how long after signing in tokens can still be replaced
 * @param replacedLifetime how long a replaced token still works, for requests sent before the new one arrived
 */
@Validated
@ConfigurationProperties("app.token")
public record TokenProperties(
        @Min(43) @Max(512) int length,
        @NotNull @DurationMin(minutes = 1) Duration lifetime,
        @NotNull @DurationMin(minutes = 1) Duration sessionLifetime,
        @NotNull @DurationMin(seconds = 1) Duration replacedLifetime
)
{
    // The time a replaced token still works is also how much longer a new one must work to be worth replacing for
    @AssertTrue(message = "replaced-lifetime must be less than half of lifetime, or no token is ever replaced")
    public boolean isReplacedLifetimeShortEnough() {
        return lifetime == null || replacedLifetime == null || replacedLifetime.multipliedBy(2).compareTo(lifetime) < 0;
    }
}
