package net.sqrll.auth.security;

import net.sqrll.auth.signin.TokenProperties;
import net.sqrll.auth.signin.TokenStore;
import net.sqrll.auth.user.PasswordPolicy;
import net.sqrll.auth.user.UserRepository;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.dao.DaoAuthenticationProvider;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.crypto.argon2.Argon2PasswordEncoder;
import org.springframework.security.crypto.password.DelegatingPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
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
                                            UserRepository users) throws Exception {
        CookieCsrfTokenRepository csrfTokens = CookieCsrfTokenRepository.withHttpOnlyFalse();
        // __Host- makes the browser refuse this cookie when another subdomain tries to set it
        csrfTokens.setCookieName(CSRF_COOKIE);
        // The pages are outside the context path (/api) and must read the cookie
        csrfTokens.setCookiePath("/");
        // Kept as long as a browser can stay signed in, or its first request after a restart would be refused
        csrfTokens.setCookieCustomizer(cookie -> cookie.secure(true).sameSite("Strict").maxAge(tokenSettings.sessionLifetime()));

        return http
                .authorizeHttpRequests(auth -> auth
                        // Paths below are inside server.servlet.context-path (/api)
                        .requestMatchers("/auth/email/**", "/actuator/health", "/error").permitAll()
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
                .addFilterBefore(new TokenAuthenticationFilter(tokens, rateLimiter, limits, users), CsrfFilter.class)
                .exceptionHandling(handling -> handling.authenticationEntryPoint((request, response, exception) -> {
                    response.setHeader(HttpHeaders.WWW_AUTHENTICATE, "Bearer");
                    response.sendError(HttpStatus.UNAUTHORIZED.value());
                }))
                .build();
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

    /**
     * The password check of login_start. A password that sign-up would never accept can't match any account, so it is
     * rejected before the user is looked up or anything is hashed, with the same answer as a wrong password. That
     * depends only on the password sent, never on the email, so it reveals nothing about which accounts exist.
     */
    @Bean
    AuthenticationProvider authenticationProvider(UserDetailsService users, PasswordEncoder passwordEncoder) {
        DaoAuthenticationProvider provider = new DaoAuthenticationProvider(users) {
            @Override
            public Authentication authenticate(Authentication authentication) {
                if (!(authentication.getCredentials() instanceof String password) || !PasswordPolicy.isAllowed(password)) {
                    throw new BadCredentialsException(messages.getMessage(
                            "AbstractUserDetailsAuthenticationProvider.badCredentials", "Bad credentials"));
                }
                return super.authenticate(authentication);
            }
        };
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
