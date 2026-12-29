package net.sqrll.auth.activity;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.HttpHeaders;

/**
 * Who caused an event: the client address, and the User-Agent header, in which a browser or program names itself and
 * its system, e.g. "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/140.0 Safari/537.36" for Chrome on Linux.
 * The client writes it, so it can be anything: it is only shown to the owner, never trusted and never logged.
 */
public record Client(String address, String userAgent) {
    // The column's size; longer headers are cut
    private static final int LONGEST_USER_AGENT = 255;

    public Client {
        if (userAgent != null && userAgent.isBlank()) {
            userAgent = null;
        } else if (userAgent != null && userAgent.length() > LONGEST_USER_AGENT) {
            userAgent = userAgent.substring(0, LONGEST_USER_AGENT);
        }
    }

    public static Client of(HttpServletRequest request) {
        return new Client(request.getRemoteAddr(), request.getHeader(HttpHeaders.USER_AGENT));
    }
}
