package net.sqrll.auth;

import jakarta.validation.Validation;
import jakarta.validation.Validator;
import net.sqrll.auth.oidc.OidcProperties;
import net.sqrll.auth.oidc.OidcProperties.Provider;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

class OidcPropertiesTest {
    private final Validator validator = Validation.buildDefaultValidatorFactory().getValidator();

    @Test
    void providerNameMustFitTheAddressAndTheDatabase() {
        assertThat(validator.validate(settings("google", provider("id", "secret")))).isEmpty();

        // The column of the name holds 32 characters
        assertThat(validator.validate(settings("a".repeat(33), provider("id", "secret")))).isNotEmpty();
        assertThat(validator.validate(settings("a".repeat(32), provider("id", "secret")))).isEmpty();
        assertThat(validator.validate(settings("Google", provider("id", "secret")))).isNotEmpty();
        assertThat(validator.validate(settings("goo/gle", provider("id", "secret")))).isNotEmpty();
    }

    @Test
    void providerThatIsOnNeedsASecret() {
        assertThat(validator.validate(settings("google", provider("", "")))).isEmpty();
        assertThat(validator.validate(settings("google", provider("id", "")))).isNotEmpty();
    }

    // Or every address the provider confirms would count
    @Test
    void providerNeedsARuleForWhichEmailsCount() {
        assertThat(validator.validate(settings("microsoft", provider("id", "secret", List.of())))).isNotEmpty();
    }

    private static OidcProperties settings(String name, Provider provider) {
        return new OidcProperties("https://example.com/api", "https://example.com/account.html",
                "https://example.com/?oidc=failed", "https://example.com/account.html?oidc=failed",
                Duration.ofSeconds(5), Map.of(name, provider));
    }

    private static Provider provider(String clientId, String clientSecret) {
        return provider(clientId, clientSecret, List.of("example.com"));
    }

    private static Provider provider(String clientId, String clientSecret, List<String> domains) {
        return new Provider("Example", clientId, clientSecret, "https://provider.example", "https://provider.example/authorize",
                "https://provider.example/token", "https://provider.example/keys", "email_verified", domains, null);
    }
}
