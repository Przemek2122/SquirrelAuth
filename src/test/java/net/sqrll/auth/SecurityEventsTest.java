package net.sqrll.auth;

import com.jayway.jsonpath.JsonPath;
import jakarta.servlet.http.Cookie;
import net.sqrll.auth.activity.Client;
import net.sqrll.auth.activity.SecurityEvent.Kind;
import net.sqrll.auth.activity.SecurityEvents;
import net.sqrll.auth.signin.TokenStore;
import net.sqrll.auth.user.AppUser;
import net.sqrll.auth.user.UserRepository;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Import;
import org.springframework.core.task.TaskRejectedException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

// Each test uses its own email, because the tests share one database
@SpringBootTest
@AutoConfigureMockMvc
@Import(TestcontainersConfiguration.class)
@ExtendWith(OutputCaptureExtension.class)
class SecurityEventsTest {
    private static final String TOKEN = "__Host-token";
    private static final String CHROME = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/140.0 Safari/537.36";

    @Autowired
    MockMvc mockMvc;
    @Autowired
    SecurityEvents events;
    @Autowired
    UserRepository users;
    @Autowired
    TokenStore tokens;
    @Autowired
    JdbcTemplate database;
    @MockitoBean
    JavaMailSender mailSender;

    @Test
    void activityShowsOnlyTheEventsOfTheSignedInUserNewestFirst() throws Exception {
        AppUser user = account("activity@example.com");
        AppUser other = account("activity-other@example.com");
        events.record(user.getId(), Kind.PASSWORD_CHANGED, null, new Client("203.0.113.1", null));
        events.record(other.getId(), Kind.LOGOUT_ALL, null, new Client("203.0.113.2", null));
        events.record(user.getId(), Kind.PROVIDER_CONNECTED, "google", new Client("2001:db8::1", CHROME));
        // Apart in time, whatever the clock's resolution
        database.update("UPDATE security_events SET created_at = created_at - interval '1 minute' "
                + "WHERE user_id = ? AND event = 'PASSWORD_CHANGED'", user.getId());

        mockMvc.perform(get("/api/auth/activity").contextPath("/api").cookie(tokenOf(user)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.events.length()").value(2))
                .andExpect(jsonPath("$.events[0].event").value("provider_connected"))
                .andExpect(jsonPath("$.events[0].provider").value("google"))
                .andExpect(jsonPath("$.events[0].client").value("2001:db8::1"))
                .andExpect(jsonPath("$.events[0].user_agent").value(CHROME))
                .andExpect(jsonPath("$.events[0].time").isString())
                .andExpect(jsonPath("$.events[1].event").value("password_changed"))
                .andExpect(jsonPath("$.events[1].provider").isEmpty())
                .andExpect(jsonPath("$.events[1].client").value("203.0.113.1"))
                .andExpect(jsonPath("$.events[1].user_agent").isEmpty());
    }

    // Two events of the same moment too: a page must not end between them twice, or skip one
    @Test
    void pagesHoldEveryEventOnceNewestFirst() throws Exception {
        AppUser user = account("paged@example.com");
        for (int event = 1; event <= 5; event++) {
            events.record(user.getId(), Kind.SIGNED_IN, null, new Client("203.0.113." + event, null));
        }
        database.update("UPDATE security_events SET created_at = TIMESTAMPTZ '2000-01-01 12:00:00+00' + "
                + "(CASE client WHEN '203.0.113.4' THEN 3 ELSE CAST(substr(client, 11) AS INTEGER) END) * interval '1 minute' "
                + "WHERE user_id = ?", user.getId());

        List<String> clients = new ArrayList<>();
        String next = null;
        do {
            String answer = page(user, "limit=2" + (next == null ? "" : "&before=" + next));
            List<String> page = JsonPath.read(answer, "$.events[*].client");
            assertThat(page).hasSizeLessThanOrEqualTo(2);
            clients.addAll(page);
            next = JsonPath.read(answer, "$.next");
        } while (next != null);

        assertThat(clients).hasSize(5).doesNotHaveDuplicates();
        assertThat(clients.getFirst()).isEqualTo("203.0.113.5");
        assertThat(clients.subList(1, 3)).containsExactlyInAnyOrder("203.0.113.3", "203.0.113.4");
        assertThat(clients.subList(3, 5)).containsExactly("203.0.113.2", "203.0.113.1");
    }

    @Test
    void wrongLimitOrCursorIsRejected() throws Exception {
        Cookie token = tokenOf(account("wrong-page@example.com"));
        for (String query : List.of("limit=0", "limit=51", "limit=two", "before=not-a-cursor", "before=bm90IGEgY3Vyc29y",
                "before=" + cursor("+300000-01-01T00:00:00Z 0b9f3c1e-6d0a-4c58-9a51-2f6f0f1f7a10"),
                "before=" + cursor("yesterday 0b9f3c1e-6d0a-4c58-9a51-2f6f0f1f7a10"),
                "before=" + cursor("2000-01-01T12:00:00Z not-a-uuid"))) {
            mockMvc.perform(get("/api/auth/activity?" + query).contextPath("/api").cookie(token))
                    .andExpect(status().isBadRequest());
        }
    }

    // A cursor says only where to go on: it shows nobody else's events
    @Test
    void cursorOfAnotherUserShowsOnlyOwnEvents() throws Exception {
        AppUser owner = account("cursor-owner@example.com");
        AppUser other = account("cursor-other@example.com");
        events.record(owner.getId(), Kind.LOGOUT_ALL, null, new Client("203.0.113.1", null));
        events.record(owner.getId(), Kind.LOGOUT_ALL, null, new Client("203.0.113.2", null));
        events.record(other.getId(), Kind.LOGOUT_ALL, null, new Client("203.0.113.3", null));
        database.update("UPDATE security_events SET created_at = created_at - interval '1 hour' WHERE user_id = ?", other.getId());
        String next = JsonPath.read(page(owner, "limit=1"), "$.next");

        List<String> clients = JsonPath.read(page(other, "before=" + next), "$.events[*].client");

        assertThat(clients).containsExactly("203.0.113.3");
    }

    @Test
    void activityNeedsAToken() throws Exception {
        mockMvc.perform(get("/api/auth/activity").contextPath("/api")).andExpect(status().isUnauthorized());
    }

    @Test
    void eventsOlderThanTheRetentionAreRemoved() {
        AppUser user = account("old-events@example.com");
        events.record(user.getId(), Kind.PASSWORD_CHANGED, null, new Client("203.0.113.1", null));
        events.record(user.getId(), Kind.LOGOUT_ALL, null, new Client("203.0.113.1", null));
        database.update("UPDATE security_events SET created_at = now() - interval '91 days' "
                + "WHERE user_id = ? AND event = 'PASSWORD_CHANGED'", user.getId());
        database.update("UPDATE security_events SET created_at = now() - interval '89 days' "
                + "WHERE user_id = ? AND event = 'LOGOUT_ALL'", user.getId());

        events.removeOld();

        assertThat(database.queryForList("SELECT event FROM security_events WHERE user_id = ?", String.class, user.getId()))
                .containsExactly("LOGOUT_ALL");
    }

    @Test
    void manyCodeTriesNameTheUserOfTheEmail(CapturedOutput log) {
        AppUser user = account("many-tries@example.com");

        events.manyCodeTries("many-tries@example.com", "203.0.113.9");
        events.manyCodeTries("many-tries-nobody@example.com", "203.0.113.10");

        assertThat(log.getOut())
                .contains("event=many_code_tries user=" + user.getId() + " client=203.0.113.9")
                .contains("event=many_code_tries user=no-account client=203.0.113.10")
                .doesNotContain("many-tries@example.com", "many-tries-nobody@example.com");
    }

    // A value with a line break would otherwise add a forged line, such as another user's event
    @Test
    void valuesWithLineBreaksStayOnOneLineOfTheLog(CapturedOutput log) {
        AppUser user = account("one-line@example.com");

        events.record(user.getId(), Kind.PROVIDER_DISCONNECTED, "google\nevent=password_changed user=forged",
                new Client("203.0.113.11\r\nevent=logout_all", null));
        events.manyCodeTries("one-line@example.com", "203.0.113.12\u2028event=forged");

        assertThat(log.getOut())
                .contains("event=provider_disconnected user=" + user.getId()
                        + " provider=google_event=password_changed user=forged client=203.0.113.11__event=logout_all")
                .contains("client=203.0.113.12_event=forged")
                .doesNotContain("\nevent=password_changed", "\nevent=logout_all", "\u2028");
    }

    // Written at once, without the account, when the background queue refuses the lookup
    @Test
    void lineWrittenWhenTheQueueIsFullStaysOnOneLineToo(CapturedOutput log) {
        SecurityEvents refused = new SecurityEvents(null, null, null, null, task -> {
            throw new TaskRejectedException("full");
        }, Duration.ofDays(90));

        refused.manyCodeTries("queue-full@example.com", "203.0.113.13\nevent=forged");

        assertThat(log.getOut()).contains("event=many_code_tries user=unknown client=203.0.113.13_event=forged")
                .doesNotContain("\nevent=forged");
    }

    private AppUser account(String email) {
        return users.save(new AppUser(email, "not-a-hash"));
    }

    private static String cursor(String text) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(text.getBytes(StandardCharsets.UTF_8));
    }

    private String page(AppUser user, String query) throws Exception {
        return mockMvc.perform(get("/api/auth/activity?" + query).contextPath("/api").cookie(tokenOf(user)))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
    }

    private Cookie tokenOf(AppUser user) {
        return new Cookie(TOKEN, tokens.create(user.getId(), user.getSessionGeneration()).value());
    }
}
