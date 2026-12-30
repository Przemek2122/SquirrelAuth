package net.sqrll.auth.activity;

import net.sqrll.auth.activity.SecurityEvent.Kind;
import net.sqrll.auth.signin.MailQueue;
import net.sqrll.auth.signin.MailTexts;
import net.sqrll.auth.signin.MailTexts.Mail;
import net.sqrll.auth.user.AppUser;
import net.sqrll.auth.user.UserRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.task.TaskRejectedException;
import org.springframework.data.domain.Limit;
import org.springframework.http.HttpStatus;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.Base64;
import java.util.List;
import java.util.Locale;
import java.util.UUID;
import java.util.concurrent.Executor;

/**
 * The few events that matter after a break-in: kept for the owner of the account (Recent activity) and written to the
 * security log, which the server can keep in a file of its own.
 */
@Service
public class SecurityEvents {
    private static final Logger security = LoggerFactory.getLogger("security");
    private static final Logger log = LoggerFactory.getLogger(SecurityEvents.class);

    private final SecurityEventRepository events;
    private final UserRepository users;
    private final MailQueue mails;
    private final MailTexts mailTexts;
    private final Executor background;
    private final Duration retention;

    public SecurityEvents(SecurityEventRepository events, UserRepository users, MailQueue mails, MailTexts mailTexts,
                          @Qualifier("background") Executor background,
                          @Value("${app.security-events.retention}") Duration retention) {
        this.events = events;
        this.users = users;
        this.mails = mails;
        this.mailTexts = mailTexts;
        this.background = background;
        this.retention = retention;
    }

    /** Never fails the request, also with the database down: what it records has already happened. */
    public void record(UUID userId, Kind event, String provider, Client client) {
        // Sign-ins are many and say nothing alone: only the owner sees them
        if (event != Kind.SIGNED_IN) {
            security.info("event={} user={} provider={} client={}", event.name().toLowerCase(Locale.ROOT), userId,
                    oneLine(provider), oneLine(client.address()));
        }
        try {
            events.save(new SecurityEvent(userId, event, provider, client));
        } catch (RuntimeException e) {
            log.warn("A security event could not be saved: {}", e.getClass().getSimpleName());
        }
    }

    /** A replaced token was used after its extra time: the session is ended already, and the owner gets a mail. */
    public void copiedToken(UUID userId, Client client) {
        record(userId, Kind.COPIED_TOKEN, null, client);
        try {
            users.findById(userId).map(AppUser::getEmail)
                    .ifPresent(email -> mails.send(mailTexts.message(Mail.SESSION_COPIED, email)));
        } catch (RuntimeException e) {
            log.warn("The mail about a copied token could not be sent: {}", e.getClass().getSimpleName());
        }
    }

    /**
     * Codes of the email reached the number of tries after which they get longer. Logged only: it is about an email,
     * which may have no account. The account is looked up after the answer, so the answer's time does not show it.
     */
    public void manyCodeTries(String email, String clientAddress) {
        try {
            background.execute(() -> security.warn("event=many_code_tries user={} client={}", userOf(email),
                    oneLine(clientAddress)));
        } catch (TaskRejectedException e) {
            security.warn("event=many_code_tries user=unknown client={}", oneLine(clientAddress));
        }
    }

    /**
     * The value with every line break and other control character as _. Values that came with a request are checked
     * before they get here, but a value with a line break would add a forged line to the log.
     */
    static String oneLine(String value) {
        return value == null ? null : value.replaceAll("[\\r\\n\\p{Cc}\\u2028\\u2029]", "_");
    }

    /** Events, newest first; next is the cursor of the page after it, or null when there is none. */
    public record Page(List<SecurityEvent> events, String next) { }

    /** A page of the user's events: the newest, or those older than the cursor of an earlier page. */
    public Page page(UUID userId, int size, String before) {
        // One more than asked, so it shows whether there is a next page
        Limit limit = Limit.of(size + 1);
        List<SecurityEvent> found;
        if (before == null) {
            found = events.newest(userId, limit);
        } else {
            Cursor cursor = Cursor.parse(before);
            found = events.olderThan(userId, cursor.time(), cursor.id(), limit);
        }
        if (found.size() <= size) {
            return new Page(found, null);
        }
        List<SecurityEvent> shown = found.subList(0, size);
        SecurityEvent last = shown.getLast();
        return new Page(shown, new Cursor(last.getCreatedAt(), last.getId()).text());
    }

    // The time and id of the last event of a page. Not secret: it finds only events of the signed-in user
    private record Cursor(Instant time, UUID id) {
        String text() {
            return Base64.getUrlEncoder().withoutPadding().encodeToString((time + " " + id).getBytes(StandardCharsets.UTF_8));
        }

        static Cursor parse(String text) {
            try {
                String[] parts = new String(Base64.getUrlDecoder().decode(text), StandardCharsets.UTF_8).split(" ", -1);
                if (parts.length != 2) {
                    throw new IllegalArgumentException();
                }
                Instant time = Instant.parse(parts[0]);
                // Events are kept 90 days: a time far outside that is no cursor, and the database could not even hold some
                if (time.isBefore(Instant.EPOCH) || time.isAfter(Instant.now().plus(Duration.ofDays(1)))) {
                    throw new IllegalArgumentException();
                }
                return new Cursor(time, UUID.fromString(parts[1]));
            } catch (IllegalArgumentException | DateTimeParseException e) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "before is not a cursor of this endpoint.");
            }
        }
    }

    // Once a day; each instance does it, which removes nothing twice
    @Scheduled(cron = "0 0 4 * * *")
    public void removeOld() {
        int removed = events.deleteCreatedBefore(Instant.now().minus(retention));
        log.info("Security events older than {} days removed: {}", retention.toDays(), removed);
    }

    private String userOf(String email) {
        try {
            return users.findByEmail(email).map(user -> user.getId().toString()).orElse("no-account");
        } catch (RuntimeException e) {
            return "unknown";
        }
    }
}
