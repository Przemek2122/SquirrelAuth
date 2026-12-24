package net.sqrll.auth.security;

import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.web.server.ResponseStatusException;

import java.time.Duration;

public class LimitReachedException extends ResponseStatusException {
    private final HttpHeaders headers = new HttpHeaders();

    // The whole window: the exact time left would cost one more Redis call
    public LimitReachedException(Duration window) {
        super(HttpStatus.TOO_MANY_REQUESTS, "Limit reached.");
        headers.set(HttpHeaders.RETRY_AFTER, String.valueOf(window.toSeconds()));
    }

    @Override
    public HttpHeaders getHeaders() {
        return HttpHeaders.readOnlyHttpHeaders(headers);
    }
}
