package net.sqrll.auth.ratelimit;

import org.springframework.boot.context.properties.ConfigurationProperties;

import java.time.Duration;

/** Limits from application.properties ({@code app.rate-limit.*}): at most {@code max} requests per {@code window}. */
@ConfigurationProperties("app.rate-limit")
public record RateLimits(Limit registerPerEmail, Limit registerPerIp, Limit setPasswordPerIp, Limit loginPerIp) {

    public record Limit(int max, Duration window) {
    }
}
