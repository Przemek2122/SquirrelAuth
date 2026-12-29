package net.sqrll.auth.security;

import jakarta.validation.Valid;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Positive;
import org.hibernate.validator.constraints.time.DurationMin;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

import java.time.Duration;

@Validated
@ConfigurationProperties("app.rate-limit")
public record RateLimitProperties(
        @Valid @NotNull Limit global,
        @Valid @NotNull Limit register,
        @Valid @NotNull Limit register_verify,
        @Valid @NotNull Limit login,
        @Valid @NotNull Limit login_verify,
        @Valid @NotNull Limit reset,
        @Valid @NotNull Limit reset_verify,
        @Valid @NotNull Limit user,
        @Valid @NotNull Limit logout,
        @Valid @NotNull Limit oidc,
        @Valid @NotNull Limit oidc_verify,
        @Valid @NotNull Limit mail,
        @Valid @NotNull Limit mail_sent
)
{
    public record Limit(@Positive int limit, @NotNull @DurationMin(seconds = 1) Duration window) {}
}
