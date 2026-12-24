package net.sqrll.auth.security;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import net.sqrll.auth.signin.TokenStore;
import net.sqrll.auth.signin.TokenStore.Session;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.filter.OncePerRequestFilter;
import org.springframework.web.util.WebUtils;

import java.io.IOException;
import java.util.Optional;

/**
 * Signs a request in by its token: from the Authorization header, else from the cookie. The principal is the user's id.
 * A request without a working token goes on signed out.
 */
public class TokenAuthenticationFilter extends OncePerRequestFilter {
    private static final String BEARER = "Bearer ";

    private static final String SIGNED_IN_BY_COOKIE = TokenAuthenticationFilter.class.getName() + ".cookie";

    private final TokenStore tokens;
    private final RateLimiter rateLimiter;
    private final RateLimitProperties limits;

    TokenAuthenticationFilter(TokenStore tokens, RateLimiter rateLimiter, RateLimitProperties limits) {
        this.tokens = tokens;
        this.rateLimiter = rateLimiter;
        this.limits = limits;
    }

    /** Whether the token filter signed this request in by the token cookie, not by the header. */
    public static boolean isSignedInByCookie(HttpServletRequest request) {
        return request.getAttribute(SIGNED_IN_BY_COOKIE) != null;
    }

    /** The token of the Authorization header, or null. */
    public static String bearerToken(HttpServletRequest request) {
        String header = request.getHeader(HttpHeaders.AUTHORIZATION);
        return header != null && header.regionMatches(true, 0, BEARER, 0, BEARER.length())
                ? header.substring(BEARER.length()) : null;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain filterChain) throws ServletException, IOException {
        String bearer = bearerToken(request);
        String token = bearer != null ? bearer : cookieToken(request);
        Optional<Session> session = tokens.find(token);
        if (session.isEmpty()) {
            filterChain.doFilter(request, response);

            return;
        }

        if (rateLimiter.countAndCheckUserIsLimitReached(session.get().userId())) {
            response.setHeader(HttpHeaders.RETRY_AFTER, String.valueOf(limits.user().window().toSeconds()));
            response.sendError(HttpStatus.TOO_MANY_REQUESTS.value());

            return;
        }

        // Only a cookie can be replaced here; a client with the header asks for its new token itself
        if (bearer == null && session.get().ending()) {
            tokens.replace(token).ifPresent(replacement -> TokenCookie.set(response, replacement));
        }

        if (bearer == null) {
            request.setAttribute(SIGNED_IN_BY_COOKIE, true);
        }

        SecurityContext context = SecurityContextHolder.createEmptyContext();
        context.setAuthentication(UsernamePasswordAuthenticationToken.authenticated(
                session.get().userId(), null, AuthorityUtils.createAuthorityList("ROLE_USER")));
        SecurityContextHolder.setContext(context);

        filterChain.doFilter(request, response);
    }

    private static String cookieToken(HttpServletRequest request) {
        var cookie = WebUtils.getCookie(request, TokenCookie.NAME);
        return cookie != null ? cookie.getValue() : null;
    }
}
