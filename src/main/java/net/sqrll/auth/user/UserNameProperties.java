package net.sqrll.auth.user;

import jakarta.validation.constraints.NotNull;
import org.hibernate.validator.constraints.time.DurationMin;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

import java.time.Duration;

/**
 * Settings of the names users are shown by.
 *
 * @param changeWait how long after changing the name a user must wait to change it again
 */
@Validated
@ConfigurationProperties("app.user-name")
public record UserNameProperties(@NotNull @DurationMin(minutes = 1) Duration changeWait) { }
