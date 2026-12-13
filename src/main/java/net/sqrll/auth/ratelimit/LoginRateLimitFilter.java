package net.sqrll.auth.ratelimit;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;

/**
 * Limits failed logins per client. A client over the limit gets 429 before any password is checked, so floods of
 * wrong credentials can't make the service run unlimited password hashes, while successful requests (HTTP Basic sends
 * credentials on every call) are never counted. Counted per client only, never per account, so it reveals nothing
 * about which accounts exist. Added to the security filter chain in SecurityConfig, deliberately not a @Component (that would
 * also register it a second time as a plain servlet filter).
 */
public class LoginRateLimitFilter extends OncePerRequestFilter {

    private final RateLimiter rateLimiter;
    private final RateLimits.Limit limit;

    public LoginRateLimitFilter(RateLimiter rateLimiter, RateLimits.Limit limit) {
        this.rateLimiter = rateLimiter;
        this.limit = limit;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        if (request.getHeader(HttpHeaders.AUTHORIZATION) == null) {
            chain.doFilter(request, response);
            return;
        }
        String client = RateLimiter.clientSubject(request.getRemoteAddr());
        if (rateLimiter.isBlocked("login-failed", client, limit)) {
            response.setStatus(HttpStatus.TOO_MANY_REQUESTS.value());
            return;
        }
        chain.doFilter(request, response);
        // Counted after the password check, so a burst of parallel requests can overshoot the limit by up to the
        // number of request threads before the block starts; after that, blocked clients cost no hashing at all.
        if (response.getStatus() == HttpStatus.UNAUTHORIZED.value()) {
            rateLimiter.tryAcquire("login-failed", client, limit);
        }
    }
}
