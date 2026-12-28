package net.sqrll.auth.oidc;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import net.sqrll.auth.security.RateLimiter;
import net.sqrll.auth.security.TokenAuthenticationFilter;
import net.sqrll.auth.signin.AuthCodeStore;
import net.sqrll.auth.signin.TokenStore;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseCookie;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.client.web.AuthorizationRequestRepository;
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest;
import org.springframework.security.oauth2.core.endpoint.OAuth2ParameterNames;
import org.springframework.stereotype.Component;
import org.springframework.web.util.WebUtils;

import java.net.URLDecoder;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;

/**
 * Keeps a started sign-in (state, nonce, PKCE verifier) in Redis until the provider sends the browser back.
 * Spring Security would keep it in a server session, which only one instance has.
 */
@Component
public class OidcFlowStore implements AuthorizationRequestRepository<OAuth2AuthorizationRequest> {
    // __Host- makes the browser refuse this cookie when another subdomain tries to set it
    public static final String FLOW_COOKIE = "__Host-oidc_flow";
    /** The query parameter of a start that connects the provider account to the signed-in user. */
    public static final String CONNECT = "connect";
    /** The request attribute with the Connecting of such a start, set when its answer is taken. */
    public static final String CONNECT_USER = "oidc_connect_user";

    /** The session that asked to connect: it must still be good when the answer comes. */
    public record Connecting(UUID userId, int sessionGeneration, String sessionName) { }

    private static final String PARAMETER = "p.";
    private static final String ATTRIBUTE = "a.";

    private final StringRedisTemplate redis;
    private final SecureRandom random = new SecureRandom();

    private final TokenStore tokens;

    public OidcFlowStore(StringRedisTemplate redis, TokenStore tokens) {
        this.tokens = tokens;
        this.redis = redis;
    }

    @Override
    public void saveAuthorizationRequest(OAuth2AuthorizationRequest started, HttpServletRequest request,
                                         HttpServletResponse response) {
        if (started == null) {
            removeAuthorizationRequest(request, response);
            return;
        }
        String connecting = connectingUser(request);
        if (connecting == null && request.getParameter(CONNECT) != null) {
            // The session ended a moment ago. No flow is kept: as a plain sign-in it could open another account
            return;
        }
        byte[] bytes = new byte[32];
        random.nextBytes(bytes);
        String flow = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
        redis.opsForValue().set(key(flow), line(started, connecting), AuthCodeStore.FLOW_LIFETIME);
        setCookie(response, flow, AuthCodeStore.FLOW_LIFETIME);
    }

    @Override
    public OAuth2AuthorizationRequest loadAuthorizationRequest(HttpServletRequest request) {
        String flow = flowOf(request);
        return flow == null ? null : parse(redis.opsForValue().get(key(flow)));
    }

    /** Removed by one Redis command, so a flow finishes at most once. */
    @Override
    public OAuth2AuthorizationRequest removeAuthorizationRequest(HttpServletRequest request, HttpServletResponse response) {
        String flow = flowOf(request);
        if (flow == null) {
            return null;
        }
        // An answer that is not this flow's own must not use it up: another site could cancel a sign-in that way
        OAuth2AuthorizationRequest kept = parse(redis.opsForValue().get(key(flow)));
        if (kept == null || !isAnswerOf(kept, request)) {
            return null;
        }
        setCookie(response, "", Duration.ZERO);
        OAuth2AuthorizationRequest started = parse(redis.opsForValue().getAndDelete(key(flow)));
        if (started != null && started.getAttribute(CONNECT_USER) != null) {
            String[] session = started.<String>getAttribute(CONNECT_USER).split(" ", 3);
            request.setAttribute(CONNECT_USER, new Connecting(UUID.fromString(session[0]), Integer.parseInt(session[1]), session[2]));
        }
        return started;
    }

    // The answer comes back without the token cookie (SameSite=Strict), so the session that asked is kept here
    private String connectingUser(HttpServletRequest request) {
        Authentication user = SecurityContextHolder.getContext().getAuthentication();
        if (request.getParameter(CONNECT) == null || user == null || !(user.getPrincipal() instanceof UUID id)) {
            return null;
        }
        String token = TokenAuthenticationFilter.token(request);
        return tokens.find(token).filter(session -> session.userId().equals(id))
                .flatMap(session -> tokens.sessionName(token).map(name -> id + " " + session.generation() + " " + name))
                .orElse(null);
    }

    // The flow's own answer has its state and comes in at the address of its provider
    private static boolean isAnswerOf(OAuth2AuthorizationRequest started, HttpServletRequest request) {
        String provider = started.getAttribute(OAuth2ParameterNames.REGISTRATION_ID);
        String state = request.getParameter(OAuth2ParameterNames.STATE);
        return state != null
                && MessageDigest.isEqual(state.getBytes(StandardCharsets.UTF_8), started.getState().getBytes(StandardCharsets.UTF_8))
                && request.getRequestURI().equals(
                        request.getContextPath() + OidcConfig.START_PATH + "/" + provider + "/callback");
    }

    private static String flowOf(HttpServletRequest request) {
        var cookie = WebUtils.getCookie(request, FLOW_COOKIE);
        return cookie == null || cookie.getValue().isEmpty() ? null : cookie.getValue();
    }

    // The hash, so what is in Redis is not what a browser sends
    private static String key(String flow) {
        return "oidcFlow:" + RateLimiter.sha256Hex(flow);
    }

    private static void setCookie(HttpServletResponse response, String flow, Duration lifetime) {
        ResponseCookie cookie = ResponseCookie.from(FLOW_COOKIE, flow)
                .httpOnly(true)
                .secure(true)
                // Not Strict: the browser comes back from the site of the provider, and must send this cookie then
                .sameSite("Lax")
                .path("/")
                .maxAge(lifetime)
                .build();
        response.addHeader(HttpHeaders.SET_COOKIE, cookie.toString());
    }

    // As one line of name=value pairs: plain text, so reading it back runs no code of a stored object
    private static String line(OAuth2AuthorizationRequest started, String connectingUser) {
        Map<String, String> fields = new LinkedHashMap<>();
        fields.put("authorizationUri", started.getAuthorizationUri());
        fields.put("clientId", started.getClientId());
        fields.put("redirectUri", started.getRedirectUri());
        fields.put("scopes", String.join(" ", started.getScopes()));
        fields.put("state", started.getState());
        fields.put("requestUri", started.getAuthorizationRequestUri());
        started.getAdditionalParameters().forEach((name, value) -> fields.put(PARAMETER + name, String.valueOf(value)));
        started.getAttributes().forEach((name, value) -> fields.put(ATTRIBUTE + name, String.valueOf(value)));
        if (connectingUser != null) {
            fields.put(ATTRIBUTE + CONNECT_USER, connectingUser);
        }
        return fields.entrySet().stream()
                .map(field -> encode(field.getKey()) + "=" + encode(field.getValue()))
                .collect(Collectors.joining("&"));
    }

    private static OAuth2AuthorizationRequest parse(String line) {
        if (line == null) {
            return null;
        }
        Map<String, String> fields = new LinkedHashMap<>();
        for (String field : line.split("&", -1)) {
            String[] pair = field.split("=", 2);
            fields.put(decode(pair[0]), decode(pair[1]));
        }
        return OAuth2AuthorizationRequest.authorizationCode()
                .authorizationUri(fields.get("authorizationUri"))
                .clientId(fields.get("clientId"))
                .redirectUri(fields.get("redirectUri"))
                .scopes(Set.of(fields.get("scopes").split(" ")))
                .state(fields.get("state"))
                .additionalParameters(startingWith(PARAMETER, fields))
                .attributes(startingWith(ATTRIBUTE, fields))
                .authorizationRequestUri(fields.get("requestUri"))
                .build();
    }

    private static Map<String, Object> startingWith(String prefix, Map<String, String> fields) {
        Map<String, Object> found = new LinkedHashMap<>();
        fields.forEach((name, value) -> {
            if (name.startsWith(prefix)) {
                found.put(name.substring(prefix.length()), value);
            }
        });
        return found;
    }

    private static String encode(String text) {
        return URLEncoder.encode(text, StandardCharsets.UTF_8);
    }

    private static String decode(String text) {
        return URLDecoder.decode(text, StandardCharsets.UTF_8);
    }
}
