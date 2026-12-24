package net.sqrll.auth.security;

import jakarta.servlet.http.HttpServletResponse;
import net.sqrll.auth.signin.TokenStore.Token;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseCookie;

import java.time.Duration;

/** The cookie a browser keeps its token in. Scripts of a page cannot read it. */
public final class TokenCookie {
    // __Host- makes the browser refuse this cookie when another subdomain tries to set it
    public static final String NAME = "__Host-token";

    private TokenCookie() {
    }

    public static void set(HttpServletResponse response, Token token) {
        ResponseCookie cookie = ResponseCookie.from(NAME, token.value())
                .httpOnly(true)
                .secure(true)
                .sameSite("Strict")
                .path("/")
                .maxAge(token.lifetime())
                .build();
        response.addHeader(HttpHeaders.SET_COOKIE, cookie.toString());
    }

    public static void remove(HttpServletResponse response) {
        set(response, new Token("", Duration.ZERO));
    }
}
