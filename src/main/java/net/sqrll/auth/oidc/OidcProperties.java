package net.sqrll.auth.oidc;

import jakarta.validation.Valid;
import jakarta.validation.constraints.AssertTrue;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import org.hibernate.validator.constraints.time.DurationMin;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;
import org.springframework.util.StringUtils;
import org.springframework.validation.annotation.Validated;

import java.time.Duration;
import java.util.List;
import java.util.Map;

/** Sign-in through other identity providers (OpenID Connect), such as Google and Microsoft. */
@Validated
@ConfigurationProperties("app.oidc")
public record OidcProperties(
        @NotBlank String apiUrl,
        @NotBlank String successUrl,
        @NotBlank String failureUrl,
        @NotBlank String connectFailureUrl,
        @NotNull @DurationMin(seconds = 1) Duration timeout,
        // The name is part of the callback address and is stored with every user of the provider (32 characters)
        @DefaultValue @NotNull Map<@Pattern(regexp = "[a-z0-9-]{1,32}") String, @Valid Provider> providers
)
{
    /**
     * One provider. It is on when it has a client id.
     * The email of a sign-in counts as the user's own only when the claim named by verifiedEmailClaim is true and
     * the address is in one of ownEmailDomains or the claim named by hostedDomainClaim is present:
     * some providers also confirm addresses they do not host, and such an address may have changed its owner since.
     */
    public record Provider(
            @NotBlank String displayName,
            String clientId,
            String clientSecret,
            @NotBlank String issuer,
            @NotBlank String authorizationUri,
            @NotBlank String tokenUri,
            @NotBlank String jwkSetUri,
            @NotBlank String verifiedEmailClaim,
            @DefaultValue @NotNull List<String> ownEmailDomains,
            String hostedDomainClaim
    )
    {
        public Provider {
            // From a file an editor may have ended with a blank line: the provider would refuse such a secret
            clientSecret = clientSecret == null ? null : clientSecret.strip();
        }

        public boolean isOn() {
            return StringUtils.hasText(clientId);
        }

        // Without either, every address the claim confirms would count, also one whose owner has changed
        @AssertTrue(message = "a provider needs own email domains or a hosted domain claim")
        public boolean isEmailRuleSet() {
            return !ownEmailDomains.isEmpty() || StringUtils.hasText(hostedDomainClaim);
        }

        @AssertTrue(message = "a provider with a client id needs a client secret (the file /run/secrets/squirrelauth/<provider>_client_secret)")
        public boolean isSecretSetWhenOn() {
            return !isOn() || StringUtils.hasText(clientSecret);
        }
    }
}
