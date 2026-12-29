package net.sqrll.auth.api;

import net.sqrll.auth.activity.SecurityEvents;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

import java.time.Instant;
import java.util.List;
import java.util.Locale;
import java.util.UUID;

/** What happened to the account of the signed-in user lately, so the owner notices what they did not do. */
@RestController
@RequestMapping("/auth/activity")
public class ActivityController {
    private static final int DEFAULT_LIMIT = 20;
    private static final int LARGEST_LIMIT = 50;

    private final SecurityEvents events;

    public ActivityController(SecurityEvents events) {
        this.events = events;
    }

    @GetMapping
    public ActivityResponse activity(@AuthenticationPrincipal UUID userId,
                                     @RequestParam(defaultValue = "" + DEFAULT_LIMIT) int limit,
                                     @RequestParam(required = false) String before) {
        if (limit < 1 || limit > LARGEST_LIMIT) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "limit must be 1 to " + LARGEST_LIMIT + ".");
        }
        SecurityEvents.Page page = events.page(userId, limit, before);
        return new ActivityResponse(page.events().stream()
                .map(event -> new Event(event.getEvent().name().toLowerCase(Locale.ROOT), event.getProvider(),
                        event.getClient(), event.getUserAgent(), event.getCreatedAt()))
                .toList(), page.next());
    }

    public record Event(String event, String provider, String client, String user_agent, Instant time) { }
    public record ActivityResponse(List<Event> events, String next) { }
}
