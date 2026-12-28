package net.sqrll.auth.oidc;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import net.sqrll.auth.security.RateLimitProperties;
import net.sqrll.auth.security.RateLimiter;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import org.springframework.security.web.util.matcher.RequestMatcher;
import org.springframework.web.filter.OncePerRequestFilter;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.web.util.WebUtils;

import java.io.IOException;
import java.util.Set;
import java.util.UUID;

/**
 * Counts the starts and the answers of a sign-in through a provider, each per client address and provider.
 * A finish makes this service call the provider, so it must not be free to repeat.
 */
public class OidcRateLimitFilter extends OncePerRequestFilter {
    // The matcher Spring Security itself uses, so a path it accepts (such as one with %61 for a) is counted too
    private static final RequestMatcher PATH =
            PathPatternRequestMatcher.withDefaults().matcher(OidcConfig.START_PATH + "/{provider}/**");
    private static final RequestMatcher START =
            PathPatternRequestMatcher.withDefaults().matcher(OidcConfig.START_PATH + "/{provider}");

    private final RateLimiter rateLimiter;
    private final RateLimitProperties limits;
    private final Set<String> providers;

    private final String connectFailureUrl;

    public OidcRateLimitFilter(RateLimiter rateLimiter, RateLimitProperties limits, Set<String> providers,
                               String connectFailureUrl) {
        this.connectFailureUrl = connectFailureUrl;
        this.rateLimiter = rateLimiter;
        this.limits = limits;
        this.providers = providers;
    }

    private static boolean isSignedIn() {
        Authentication user = SecurityContextHolder.getContext().getAuthentication();
        return user != null && user.getPrincipal() instanceof UUID;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        RequestMatcher.MatchResult match = PATH.matcher(request);
        if (!match.isMatch()) {
            chain.doFilter(request, response);
            return;
        }
        String provider = match.getVariables().get("provider");
        if (!HttpMethod.GET.matches(request.getMethod())) {
            response.sendError(HttpStatus.METHOD_NOT_ALLOWED.value());
            return;
        }
        // Before counting: any other name would get a counter of its own for nothing
        if (!providers.contains(provider)) {
            response.sendError(HttpStatus.NOT_FOUND.value());
            return;
        }
        boolean start = START.matches(request);
        // Only a signed-in user can connect; the rest of the sign-in would not know whose account it is for
        if (start && request.getParameter(OidcFlowStore.CONNECT) != null && !isSignedIn()) {
            response.sendRedirect(connectFailureUrl);
            return;
        }
        boolean limitReached;
        try {
            limitReached = start ? rateLimiter.countAndCheckOidcIsLimitReached(request.getRemoteAddr(), provider)
                    // Hidden requests of another site come without the cookie: they must not use up a visitor's answers
                    : WebUtils.getCookie(request, OidcFlowStore.FLOW_COOKIE) != null
                    && rateLimiter.countAndCheckOidcVerifyIsLimitReached(request.getRemoteAddr(), provider);
        } catch (ResponseStatusException e) {
            // Nothing after this filter turns the exception into its status
            response.sendError(e.getStatusCode().value());
            return;
        }
        if (limitReached) {
            response.setHeader(HttpHeaders.RETRY_AFTER, String.valueOf((start ? limits.oidc() : limits.oidc_verify()).window().toSeconds()));
            response.sendError(HttpStatus.TOO_MANY_REQUESTS.value());
            return;
        }
        chain.doFilter(request, response);
    }
}
