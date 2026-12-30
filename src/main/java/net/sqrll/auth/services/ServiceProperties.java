package net.sqrll.auth.services;

import jakarta.validation.constraints.AssertTrue;
import jakarta.validation.constraints.NotNull;
import org.hibernate.validator.constraints.time.DurationMin;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

import java.time.Duration;

/**
 * Token lifetimes the owner may give a service, and the ones a service gets when the form leaves them out.
 *
 * @param refreshTokenDefault zero: no refresh token
 */
@Validated
@ConfigurationProperties("app.services")
public record ServiceProperties(
        @NotNull @DurationMin(seconds = 1) Duration accessTokenShortest,
        @NotNull @DurationMin(seconds = 1) Duration accessTokenLongest,
        @NotNull Duration accessTokenDefault,
        @NotNull @DurationMin(seconds = 1) Duration refreshTokenShortest,
        @NotNull @DurationMin(seconds = 1) Duration refreshTokenLongest,
        @NotNull Duration refreshTokenDefault
)
{
    @AssertTrue(message = "access-token-default must be from access-token-shortest to access-token-longest")
    public boolean isAccessTokenDefaultAllowed() {
        return accessTokenDefault == null || allowedAccess(accessTokenDefault);
    }

    @AssertTrue(message = "refresh-token-default must be 0 or from refresh-token-shortest to refresh-token-longest")
    public boolean isRefreshTokenDefaultAllowed() {
        return refreshTokenDefault == null || allowedRefresh(refreshTokenDefault);
    }

    // A default of 0 passes the check above whatever the range is
    @AssertTrue(message = "refresh-token-shortest must not be longer than refresh-token-longest")
    public boolean isRefreshTokenRangeOrdered() {
        return refreshTokenShortest == null || refreshTokenLongest == null
                || refreshTokenShortest.compareTo(refreshTokenLongest) <= 0;
    }

    boolean allowedAccess(Duration lifetime) {
        return within(lifetime, accessTokenShortest, accessTokenLongest);
    }

    boolean allowedRefresh(Duration lifetime) {
        return lifetime.isZero() || within(lifetime, refreshTokenShortest, refreshTokenLongest);
    }

    private static boolean within(Duration lifetime, Duration shortest, Duration longest) {
        return shortest != null && longest != null && lifetime.compareTo(shortest) >= 0 && lifetime.compareTo(longest) <= 0;
    }
}
