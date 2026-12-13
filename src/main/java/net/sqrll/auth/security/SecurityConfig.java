package net.sqrll.auth.security;

import net.sqrll.auth.ratelimit.LoginRateLimitFilter;
import net.sqrll.auth.ratelimit.RateLimiter;
import net.sqrll.auth.ratelimit.RateLimits;
import net.sqrll.auth.user.PasswordPolicy;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.dao.DaoAuthenticationProvider;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.crypto.argon2.Argon2PasswordEncoder;
import org.springframework.security.crypto.password.DelegatingPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.www.BasicAuthenticationFilter;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.CorsConfigurationSource;
import org.springframework.web.cors.UrlBasedCorsConfigurationSource;

import java.time.Duration;
import java.util.List;
import java.util.Map;

@Configuration
public class SecurityConfig {

    @Bean
    SecurityFilterChain securityFilterChain(HttpSecurity http, RateLimiter rateLimiter, RateLimits limits) throws Exception {
        return http
                .authorizeHttpRequests(auth -> auth
                        // Paths below are inside server.servlet.context-path (/api)
                        .requestMatchers("/auth/register", "/auth/set-password", "/actuator/health", "/error").permitAll()
                        .anyRequest().authenticated())
                // TODO: decide on sessions vs tokens; CSRF off only because this is a pure JSON API for now
                .csrf(csrf -> csrf.disable())
                .cors(Customizer.withDefaults())
                .httpBasic(Customizer.withDefaults())
                .addFilterBefore(new LoginRateLimitFilter(rateLimiter, limits.loginPerIp()), BasicAuthenticationFilter.class)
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
        cors.setAllowedHeaders(List.of("Content-Type", "Authorization", "X-Requested-With"));
        cors.setMaxAge(Duration.ofHours(1));
        UrlBasedCorsConfigurationSource source = new UrlBasedCorsConfigurationSource();
        source.registerCorsConfiguration("/**", cors);
        return source;
    }

    /**
     * Login. A password that sign-up would never accept can't match any account, so it is rejected before the user is
     * looked up or anything is hashed, with the same answer as a wrong password. That depends only on the password
     * sent, never on the email, so it reveals nothing about which accounts exist.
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
