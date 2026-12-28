package net.sqrll.auth.oidc;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpStatusCode;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.http.converter.FormHttpMessageConverter;
import org.springframework.security.oauth2.client.endpoint.OAuth2AccessTokenResponseClient;
import org.springframework.security.oauth2.client.endpoint.OAuth2AuthorizationCodeGrantRequest;
import org.springframework.security.oauth2.client.endpoint.RestClientAuthorizationCodeTokenResponseClient;
import org.springframework.security.oauth2.client.http.OAuth2ErrorResponseErrorHandler;
import org.springframework.security.oauth2.client.oidc.authentication.OidcIdTokenDecoderFactory;
import org.springframework.security.oauth2.client.oidc.authentication.OidcIdTokenValidator;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.registration.ClientRegistration.ClientSettings;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.client.registration.InMemoryClientRegistrationRepository;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.security.oauth2.core.http.converter.OAuth2AccessTokenResponseHttpMessageConverter;
import org.springframework.security.oauth2.core.oidc.IdTokenClaimNames;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtDecoderFactory;
import org.springframework.security.oauth2.jwt.JwtTimestampValidator;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestTemplate;

import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.stream.Collectors;

@Configuration
public class OidcConfig {
    /** The path of the request that starts a sign-in, followed by the name of the provider. */
    public static final String START_PATH = "/auth/oidc";
    /** The path the provider sends the browser back to; * is the name of the provider. */
    public static final String CALLBACK_PATH = "/auth/oidc/*/callback";

    /** The providers that are on, and their names; empty when none is. */
    public record Providers(Optional<ClientRegistrationRepository> registrations, Set<String> names) { }

    @Bean
    Providers oidcProviders(OidcProperties properties) {
        List<ClientRegistration> registrations = properties.providers().entrySet().stream()
                .filter(provider -> provider.getValue().isOn())
                .map(provider -> registration(properties.apiUrl(), provider.getKey(), provider.getValue()))
                .toList();
        return new Providers(
                registrations.isEmpty() ? Optional.empty() : Optional.of(new InMemoryClientRegistrationRepository(registrations)),
                registrations.stream().map(ClientRegistration::getRegistrationId).collect(Collectors.toUnmodifiableSet()));
    }

    private static ClientRegistration registration(String apiUrl, String name, OidcProperties.Provider provider) {
        return ClientRegistration.withRegistrationId(name)
                .clientId(provider.clientId())
                .clientSecret(provider.clientSecret())
                .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_POST)
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                // From a setting, not from the request: the Host header of a request is whatever its sender wrote
                .redirectUri(apiUrl + START_PATH + "/{registrationId}/callback")
                // No profile: only the email is used
                .scope("openid", "email")
                .authorizationUri(provider.authorizationUri())
                .tokenUri(provider.tokenUri())
                .jwkSetUri(provider.jwkSetUri())
                .issuerUri(provider.issuer())
                .userNameAttributeName(IdTokenClaimNames.SUB)
                // PKCE: a stolen code is useless without the verifier kept in Redis
                .clientSettings(ClientSettings.builder().requireProofKey(true).build())
                .build();
    }

    // Never wait forever on a provider: a stalled connection would otherwise tie up request threads
    private static SimpleClientHttpRequestFactory requestsWithTimeout(OidcProperties properties) {
        var requests = new SimpleClientHttpRequestFactory();
        requests.setConnectTimeout(properties.timeout());
        requests.setReadTimeout(properties.timeout());
        return requests;
    }

    /** Exchanges the code of the provider for the ID token. */
    @Bean
    OAuth2AccessTokenResponseClient<OAuth2AuthorizationCodeGrantRequest> oidcTokenClient(OidcProperties properties) {
        var client = new RestClientAuthorizationCodeTokenResponseClient();
        var errors = new OAuth2ErrorResponseErrorHandler();
        // As the default client of Spring Security, with a timeout
        client.setRestClient(RestClient.builder()
                .requestFactory(requestsWithTimeout(properties))
                .configureMessageConverters(converters -> {
                    converters.addCustomConverter(new FormHttpMessageConverter());
                    converters.addCustomConverter(new OAuth2AccessTokenResponseHttpMessageConverter());
                })
                .defaultStatusHandler(HttpStatusCode::isError, (request, response) ->
                        errors.handleError(request.getURI(), request.getMethod(), response))
                .build());
        return client;
    }

    /** Checks an ID token: signature by the keys of the provider, issuer, audience, time and nonce. */
    // The decoder of Spring Security takes its HTTP client only as a RestTemplate
    @SuppressWarnings("removal")
    @Bean
    JwtDecoderFactory<ClientRegistration> oidcIdTokenDecoders(OidcProperties properties) {
        var keyRequests = new RestTemplate(requestsWithTimeout(properties));
        // One decoder per provider, so its keys are fetched once and not for every sign-in
        Map<String, JwtDecoder> decoders = new ConcurrentHashMap<>();
        return registration -> decoders.computeIfAbsent(registration.getRegistrationId(), name -> {
            NimbusJwtDecoder decoder = NimbusJwtDecoder.withJwkSetUri(registration.getProviderDetails().getJwkSetUri())
                    // Only this algorithm: a token cannot pick a weaker one
                    .jwsAlgorithm(SignatureAlgorithm.RS256)
                    .restOperations(keyRequests)
                    .build();
            decoder.setJwtValidator(new DelegatingOAuth2TokenValidator<>(
                    new JwtTimestampValidator(), new OidcIdTokenValidator(registration)));
            decoder.setClaimSetConverter(OidcIdTokenDecoderFactory.createDefaultClaimTypeConverter());
            return decoder;
        });
    }
}
