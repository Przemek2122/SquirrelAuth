package net.sqrll.auth.security;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import net.sqrll.auth.activity.SecurityEvents;
import net.sqrll.auth.admin.Owner;
import net.sqrll.auth.oidc.OidcConfig;
import net.sqrll.auth.oidc.OidcFlowStore;
import net.sqrll.auth.oidc.OidcLoginHandlers;
import net.sqrll.auth.oidc.OidcProperties;
import net.sqrll.auth.oidc.OidcRateLimitFilter;
import net.sqrll.auth.signin.TokenProperties;
import net.sqrll.auth.signin.TokenStore;
import net.sqrll.auth.user.UserRepository;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.authentication.dao.DaoAuthenticationProvider;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.crypto.argon2.Argon2PasswordEncoder;
import org.springframework.security.crypto.password.DelegatingPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClient;
import org.springframework.security.oauth2.client.endpoint.OAuth2AccessTokenResponseClient;
import org.springframework.security.oauth2.client.endpoint.OAuth2AuthorizationCodeGrantRequest;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.client.web.DefaultOAuth2AuthorizationRequestResolver;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizationRequestRedirectFilter;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizationRequestResolver;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizedClientRepository;
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.session.NullAuthenticatedSessionStrategy;
import org.springframework.security.web.csrf.CookieCsrfTokenRepository;
import org.springframework.security.web.csrf.CsrfFilter;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.CorsConfigurationSource;
import org.springframework.web.cors.UrlBasedCorsConfigurationSource;

import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Set;

@Configuration
public class SecurityConfig {
    public static final String CSRF_COOKIE = "__Host-XSRF-TOKEN";
    private static final Set<String> SAFE_METHODS = Set.of("GET", "HEAD", "TRACE", "OPTIONS");

    @Bean
    SecurityFilterChain securityFilterChain(HttpSecurity http, TokenStore tokens, RateLimiter rateLimiter,
                                            RateLimitProperties limits, TokenProperties tokenSettings,
                                            UserRepository users, OidcConfig.Providers oidcProviders,
                                            OidcProperties oidcSettings, OidcFlowStore oidcFlows,
                                            OidcLoginHandlers oidcHandlers, SecurityEvents events, Owner owner,
                                            OAuth2AccessTokenResponseClient<OAuth2AuthorizationCodeGrantRequest> oidcTokenClient)
            throws Exception {
        CookieCsrfTokenRepository csrfTokens = CookieCsrfTokenRepository.withHttpOnlyFalse();
        // __Host- makes the browser refuse this cookie when another subdomain tries to set it
        csrfTokens.setCookieName(CSRF_COOKIE);
        // The pages are outside the context path (/api) and must read the cookie
        csrfTokens.setCookiePath("/");
        // Kept as long as a browser can stay signed in, or its first request after a restart would be refused
        csrfTokens.setCookieCustomizer(cookie -> cookie.secure(true).sameSite("Strict").maxAge(tokenSettings.sessionLifetime()));

        if (oidcProviders.registrations().isPresent()) {
            signInThroughProviders(http, oidcProviders.registrations().get(), oidcProviders.names(),
                    oidcSettings.connectFailureUrl(), oidcFlows,
                    oidcHandlers, oidcTokenClient, rateLimiter, limits);
        }

        return http
                .authorizeHttpRequests(auth -> auth
                        // Paths below are inside server.servlet.context-path (/api)
                        .requestMatchers("/auth/email/**", OidcConfig.START_PATH + "/**", "/actuator/health", "/error").permitAll()
                        // Without app.owner-email nobody has the role, and every admin request is refused
                        .requestMatchers("/auth/admin/**").hasAuthority(Owner.ROLE)
                        .anyRequest().authenticated())
                .csrf(csrf -> csrf
                        // The token is a cookie that the pages read and send back in the X-XSRF-TOKEN header
                        .spa()
                        .csrfTokenRepository(csrfTokens)
                        // Every request is signed in anew by its token, and by default each sign-in changes the CSRF token
                        .sessionAuthenticationStrategy(new NullAuthenticatedSessionStrategy())
                        // Only a request signed in by the cookie: nothing else is sent by a browser on its own
                        .requireCsrfProtectionMatcher(request -> !SAFE_METHODS.contains(request.getMethod())
                                && TokenAuthenticationFilter.isSignedInByCookie(request)))
                // Spring's own /logout removes no token; the real one is /auth/logout
                .logout(logout -> logout.disable())
                .cors(Customizer.withDefaults())
                .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                // Before the CSRF check, which asks whether the request is signed in by the cookie
                .addFilterBefore(new TokenAuthenticationFilter(tokens, rateLimiter, limits, users, events, owner), CsrfFilter.class)
                .exceptionHandling(handling -> handling.authenticationEntryPoint((request, response, exception) -> {
                    response.setHeader(HttpHeaders.WWW_AUTHENTICATE, "Bearer");
                    response.sendError(HttpStatus.UNAUTHORIZED.value());
                }))
                .build();
    }

    /**
     * Sign-in at Google, Microsoft or another OpenID Connect provider. Spring Security sends the browser to the
     * provider and checks what comes back; the handlers then sign the user in with a token of this service.
     */
    private static void signInThroughProviders(HttpSecurity http, ClientRegistrationRepository providers,
                                               Set<String> names, String connectFailureUrl, OidcFlowStore flows,
                                               OidcLoginHandlers handlers,
                                               OAuth2AccessTokenResponseClient<OAuth2AuthorizationCodeGrantRequest> tokenClient,
                                               RateLimiter rateLimiter, RateLimitProperties limits) throws Exception {
        http
                .oauth2Login(login -> login
                        .clientRegistrationRepository(providers)
                        // The tokens of the provider are not kept: only its ID token is used, once
                        .authorizedClientRepository(new NoAuthorizedClients())
                        // Named, or Spring Security would serve a login page of its own
                        .loginPage(OidcConfig.START_PATH)
                        .authorizationEndpoint(start -> start
                                .baseUri(OidcConfig.START_PATH)
                                .authorizationRequestResolver(accountChooserOnConnect(providers))
                                .authorizationRequestRepository(flows))
                        .redirectionEndpoint(back -> back.baseUri(OidcConfig.CALLBACK_PATH))
                        .tokenEndpoint(token -> token.accessTokenResponseClient(tokenClient))
                        .successHandler(handlers::onSuccess)
                        .failureHandler(handlers::onFailure))
                .addFilterBefore(new OidcRateLimitFilter(rateLimiter, limits, names, connectFailureUrl), OAuth2AuthorizationRequestRedirectFilter.class);
    }

    /**
     * A connect makes the provider show its account chooser. Without it a page on a sibling address of the frontend
     * could open the connect link with the user's cookie, and the provider would connect its signed-in account without
     * a click.
     */
    private static OAuth2AuthorizationRequestResolver accountChooserOnConnect(ClientRegistrationRepository providers) {
        var signIn = new DefaultOAuth2AuthorizationRequestResolver(providers, OidcConfig.START_PATH);
        var connect = new DefaultOAuth2AuthorizationRequestResolver(providers, OidcConfig.START_PATH);
        connect.setAuthorizationRequestCustomizer(start -> start
                .additionalParameters(parameters -> parameters.put("prompt", "select_account")));
        return new OAuth2AuthorizationRequestResolver() {
            @Override
            public OAuth2AuthorizationRequest resolve(HttpServletRequest request) {
                return (request.getParameter(OidcFlowStore.CONNECT) == null ? signIn : connect).resolve(request);
            }

            @Override
            public OAuth2AuthorizationRequest resolve(HttpServletRequest request, String provider) {
                return (request.getParameter(OidcFlowStore.CONNECT) == null ? signIn : connect).resolve(request, provider);
            }
        };
    }

    private static final class NoAuthorizedClients implements OAuth2AuthorizedClientRepository {
        @SuppressWarnings("TypeParameterUnusedInFormals")
        @Override
        public <T extends OAuth2AuthorizedClient> T loadAuthorizedClient(String registration, Authentication principal,
                                                                         HttpServletRequest request) {
            return null;
        }

        @Override
        public void saveAuthorizedClient(OAuth2AuthorizedClient client, Authentication principal,
                                         HttpServletRequest request,
                                         HttpServletResponse response) {
        }

        @Override
        public void removeAuthorizedClient(String registration, Authentication principal,
                                           HttpServletRequest request,
                                           HttpServletResponse response) {
        }
    }

    /**
     * Which other websites (frontends) may call the API from a browser: only the origins listed in
     * app.cors.allowed-origins (comma separated, e.g. https://app.example.com); none when it is empty.
     */
    @Bean
    CorsConfigurationSource corsConfigurationSource(@Value("${app.cors.allowed-origins:}") List<String> allowedOrigins) {
        CorsConfiguration cors = new CorsConfiguration();
        cors.setAllowedOrigins(allowedOrigins.stream().map(String::trim).filter(origin -> !origin.isEmpty()).toList());
        cors.setAllowedMethods(List.of("GET", "POST"));
        cors.setAllowedHeaders(List.of("Content-Type", "Authorization"));
        cors.setMaxAge(Duration.ofHours(1));
        UrlBasedCorsConfigurationSource source = new UrlBasedCorsConfigurationSource();
        source.registerCorsConfiguration("/**", cors);
        return source;
    }

    @Bean
    AuthenticationProvider authenticationProvider(UserDetailsService users, PasswordEncoder passwordEncoder) {
        DaoAuthenticationProvider provider = new DaoAuthenticationProvider(users);
        provider.setPasswordEncoder(passwordEncoder);
        return provider;
    }

    /**
     * New hashes use Argon2id with OWASP's recommended settings (19 MiB memory, 2 iterations, 1 thread).
     * Stored hashes carry an {argon2} prefix, so another algorithm can be added later without breaking them.
     */
    @Bean
    PasswordEncoder passwordEncoder() {
        return new DelegatingPasswordEncoder("argon2", Map.of(
                "argon2", new Argon2PasswordEncoder(16, 32, 1, 19 * 1024, 2)));
    }
}
