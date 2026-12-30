package net.sqrll.auth.security;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import net.sqrll.auth.activity.Client;
import net.sqrll.auth.activity.SecurityEvents;
import net.sqrll.auth.admin.Owner;
import net.sqrll.auth.signin.TokenStore;
import net.sqrll.auth.signin.TokenStore.Session;
import net.sqrll.auth.user.AppUser;
import net.sqrll.auth.user.UserRepository;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.filter.OncePerRequestFilter;
import org.springframework.web.util.WebUtils;

import java.util.UUID;
import java.util.Set;
import java.io.IOException;
import java.util.Optional;
import java.util.function.Consumer;

/**
 * Signs a request in by its token: from the Authorization header, else from the cookie. The principal is the user's id.
 * A request without a working token goes on signed out.
 */
public class TokenAuthenticationFilter extends OncePerRequestFilter {
    private static final String BEARER = "Bearer ";
    private static final Set<String> LOGOUT_PATHS = Set.of("/auth/logout", "/auth/logout_all");

    private static final String SIGNED_IN_BY_COOKIE = TokenAuthenticationFilter.class.getName() + ".cookie";

    private final TokenStore tokens;
    private final RateLimiter rateLimiter;
    private final RateLimitProperties limits;
    private final UserRepository users;
    private final SecurityEvents events;
    private final Owner owner;

    TokenAuthenticationFilter(TokenStore tokens, RateLimiter rateLimiter, RateLimitProperties limits, UserRepository users,
                              SecurityEvents events, Owner owner) {
        this.users = users;
        this.owner = owner;
        this.events = events;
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

    /** The token the request is signed in by: the one of the header, else the one of the cookie, or null. */
    public static String token(HttpServletRequest request) {
        String bearer = bearerToken(request);
        return bearer != null ? bearer : cookieToken(request);
    }

    private static String cookieToken(HttpServletRequest request) {
        var cookie = WebUtils.getCookie(request, TokenCookie.NAME);
        return cookie != null ? cookie.getValue() : null;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain filterChain) throws ServletException, IOException {
        String bearer = bearerToken(request);
        String token = bearer != null ? bearer : cookieToken(request);
        // The account is read for every request, so a disabled account and "log out everywhere" work at once
        Consumer<UUID> whenCopied = userId -> events.copiedToken(userId, Client.of(request));
        Optional<Session> session = tokens.find(token, whenCopied);
        Optional<AppUser> user = session.flatMap(found -> users.findById(found.userId())
                .filter(account -> account.acceptsSessionOf(found.generation())));
        if (user.isEmpty()) {
            filterChain.doFilter(request, response);

            return;
        }

        UUID userId = user.get().getId();
        // A logout is counted where it ends a session: someone with a copied token must not be able to stop it
        boolean logout = LOGOUT_PATHS.contains(request.getRequestURI().substring(request.getContextPath().length()));
        if (!logout && rateLimiter.countAndCheckUserIsLimitReached(userId)) {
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
                userId, null, owner.is(user.get())
                        ? AuthorityUtils.createAuthorityList("ROLE_USER", Owner.ROLE)
                        : AuthorityUtils.createAuthorityList("ROLE_USER")));
        SecurityContextHolder.setContext(context);

        filterChain.doFilter(request, response);
    }
}
