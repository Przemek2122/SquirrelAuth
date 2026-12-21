package net.sqrll.auth.security;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;
import org.springframework.web.server.ResponseStatusException;

import java.io.IOException;

@Component
@Order(Ordered.HIGHEST_PRECEDENCE)
public class GlobalRateLimitFilter extends OncePerRequestFilter {
    RateLimiter rateLimiter;
    private final RateLimitProperties limits;

    GlobalRateLimitFilter(RateLimiter rateLimiter, RateLimitProperties limits) {
        this.rateLimiter = rateLimiter;
        this.limits = limits;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain filterChain) throws ServletException, IOException {
        boolean limitReached;
        try {
            limitReached = rateLimiter.countAndCheckGlobalIsLimitReached(request.getRemoteAddr());
        } catch (ResponseStatusException e) {
            // Nothing after this filter turns the exception into its status
            response.sendError(e.getStatusCode().value());

            return;
        }

        if (limitReached) {
            response.setHeader(HttpHeaders.RETRY_AFTER, String.valueOf(limits.global().window().toSeconds()));
            response.sendError(HttpStatus.TOO_MANY_REQUESTS.value());

            return;
        }

        filterChain.doFilter(request, response);
    }
}
