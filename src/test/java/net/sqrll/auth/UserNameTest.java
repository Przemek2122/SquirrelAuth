package net.sqrll.auth;

import jakarta.servlet.http.Cookie;
import net.sqrll.auth.signin.TokenStore;
import net.sqrll.auth.user.AppUser;
import net.sqrll.auth.user.UserNameProperties;
import net.sqrll.auth.user.UserRepository;
import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Import;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;
import tools.jackson.databind.json.JsonMapper;

import javax.sql.DataSource;
import java.time.Duration;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.regex.Pattern;

import static org.assertj.core.api.Assertions.assertThat;
import static org.awaitility.Awaitility.await;
import static org.mockito.Mockito.clearInvocations;
import static org.mockito.Mockito.verify;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

// Each test uses its own emails, because the tests share one database
@SpringBootTest
@AutoConfigureMockMvc
@Import(TestcontainersConfiguration.class)
class UserNameTest {
    static final String RANDOM_NAME = "[A-Z][a-z]+ [A-Z][a-z]+ [1-9][0-9]{3}";
    // 2-9 and a-z without i, l, o and u, in three groups of four
    static final String PUBLIC_ID = "[2-9a-hjkmnp-tv-z]{4}-[2-9a-hjkmnp-tv-z]{4}-[2-9a-hjkmnp-tv-z]{4}";
    private static final String PASSWORD = "correct-horse-battery";
    private static final String TOKEN = "__Host-token";
    private static final String CSRF_COOKIE = "__Host-XSRF-TOKEN";
    private static final String CSRF_HEADER = "X-XSRF-TOKEN";
    private static final String NAME = "/api/auth/me/name";
    private static final long WAIT = Duration.ofHours(2).toSeconds();

    @Autowired
    MockMvc mockMvc;
    @Autowired
    UserRepository users;
    @Autowired
    TokenStore tokens;
    @Autowired
    StringRedisTemplate redis;
    @Autowired
    JdbcTemplate database;
    @Autowired
    DataSource dataSource;
    @Autowired
    JsonMapper json;
    @MockitoBean
    JavaMailSender mailSender;

    private final Map<String, Cookie> csrfCookies = new HashMap<>();

    @BeforeEach
    void resetLimits() {
        redis.delete(redis.keys("*"));
    }

    @Test
    void newAccountsGetDifferentPublicIdsOfTheShownForm() throws Exception {
        AppUser first = register("public-id-1@names.example", null);
        AppUser second = register("public-id-2@names.example", null);

        assertThat(first.getPublicId()).matches(PUBLIC_ID).isNotEqualTo(second.getPublicId());
        assertThat(second.getPublicId()).matches(PUBLIC_ID);
        assertThat(database.queryForObject("SELECT public_id FROM users WHERE id = ?", String.class, first.getId()))
                .isEqualTo(first.getPublicId().replace("-", ""));
    }

    // Migrated in a schema of its own up to the table before names, so this test's account is one that existed then
    @Test
    void migrationGivesExistingAccountsAPublicIdAndARandomName() {
        String schema = "before_names";
        try {
            Flyway.configure().dataSource(dataSource).schemas(schema).target("6").load().migrate();
            UUID id = UUID.randomUUID();
            database.update("INSERT INTO " + schema + ".users (id, email, password_hash) VALUES (?, ?, ?)",
                    id, "existed@names.example", "not-a-hash");

            Flyway.configure().dataSource(dataSource).schemas(schema).load().migrate();

            Map<String, Object> row = database.queryForMap(
                    "SELECT public_id, name FROM " + schema + ".users WHERE id = ?", id);
            assertThat((String) row.get("public_id")).matches("[2-9a-hjkmnp-tv-z]{12}");
            assertThat((String) row.get("name")).matches(RANDOM_NAME);
        } finally {
            database.execute("DROP SCHEMA IF EXISTS " + schema + " CASCADE");
        }
    }

    @Test
    void registeringWithoutANameGivesARandomOne() throws Exception {
        assertThat(register("random-name@names.example", null).getName()).matches(RANDOM_NAME);
    }

    @Test
    void chosenNameIsStoredWithItsSpacesCleanedUpAndInNfc() throws Exception {
        // "e" and a combining acute accent: NFC makes it the one character é
        assertThat(register("chosen-name@names.example", "  Zoe\u0301 \u00A0  van \u3000 Dijk  ").getName())
                .isEqualTo("Zo\u00e9 van Dijk");
    }

    @Test
    void namesOfAnyScriptDigitsAndTheFourSignsAreAccepted() throws Exception {
        AppUser user = account("accepted-names@names.example");
        Cookie token = tokenOf(user);
        // The last: 50 letters outside the first 65536, each two UTF-16 units; characters are counted, not units
        for (String name : List.of("\u0141ucja \u017b\u00f3\u0142\u0107", "\u0408\u043e\u0432\u0430\u043d",
                "\u674e\u5c0f\u9f99", "\u0645\u062d\u0645\u062f", "\u0939\u093f\u0928\u094d\u0926\u0940 \u0928\u093e\u092e",
                "O'Brien-Smith Jr.", "user_42", "\u0664\u0662", "a", "x".repeat(50), "\uD835\uDC00".repeat(50))) {
            redis.delete("name_change:" + user.getId());
            change(token, name).andExpect(status().isNoContent());
            assertThat(users.findById(user.getId()).orElseThrow().getName()).as(name).isEqualTo(name);
        }
    }

    @Test
    void namesThatBreakTheRulesAreRefused() throws Exception {
        AppUser user = account("refused-names@names.example");
        Cookie token = tokenOf(user);
        for (String name : List.of("x".repeat(51), "   ", "\u3000\u2003", "Squirrel \uD83D\uDC3F", "Bad\u0000Name",
                "Bell\u0007", "Line\u2028Break", "Line\nBreak", "Tab\tName", "Ends with a tab\t", "\nStarts with a line break", "Zero\u200BWidth", "Joined\u200DName", "Right\u202EtoLeft",
                "Isolate\u2066Name", "Soft\u00ADHyphen", "Tq\u0301\u0301\u0301\u0301g", "\u0301Mark first", "a+b",
                "<script>", "name@example.com", "\u3164", "Hangul\u115FFiller", "Half\uFFA0Width", "Ad\uFE0Fa",
                "Ad\u034Fa", "Ad\uDB40\uDD00a", "Mongol\u180Bian", "Khitan\uD81B\uDFE4")) {
            // More names than the user limit allows in a minute
            redis.delete("user:" + user.getId());
            change(token, name).andExpect(status().isBadRequest());
        }
        assertThat(users.findById(user.getId()).orElseThrow().getName()).isEqualTo(user.getName());
    }

    // Checked with the other fields, before the email is looked up
    @Test
    void wrongNameAtRegistrationGetsTheSameAnswerWhetherTheEmailHasAnAccount() throws Exception {
        register("has-account@names.example", null);

        String forNewEmail = finish("no-account@names.example", "000000", "Squirrel \uD83D\uDC3F")
                .andExpect(status().isBadRequest()).andReturn().getResponse().getContentAsString();
        finish("has-account@names.example", "000000", "Squirrel \uD83D\uDC3F")
                .andExpect(status().isBadRequest())
                .andExpect(content().string(forNewEmail));
        // Not the answer to the wrong code: the name was refused before the code and the email were looked at
        String forTheCode = finish("has-account@names.example", "000000", "Squirrel")
                .andExpect(status().isBadRequest()).andReturn().getResponse().getContentAsString();
        assertThat(forNewEmail).isNotEqualTo(forTheCode);
    }

    @Test
    void meShowsThePublicIdAndNameAndNeverTheIdOfTheAccount() throws Exception {
        AppUser user = register("me-fields@names.example", "Ada Lovelace");

        String answer = me(tokenOf(user))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.public_id").value(user.getPublicId()))
                .andExpect(jsonPath("$.name").value("Ada Lovelace"))
                .andExpect(jsonPath("$.email").value("me-fields@names.example"))
                .andExpect(jsonPath("$.role").value("user"))
                .andExpect(jsonPath("$.length()").value(4))
                .andReturn().getResponse().getContentAsString();
        assertThat(answer).doesNotContain(user.getId().toString());
    }

    @Test
    void changedNameIsShownByMe() throws Exception {
        AppUser user = account("changed@names.example");
        Cookie token = tokenOf(user);

        change(token, "  Grace   Hopper ").andExpect(status().isNoContent());

        me(token).andExpect(jsonPath("$.name").value("Grace Hopper"));
    }

    @Test
    void firstChangeAfterRegisteringIsImmediateWhetherTheNameWasChosenOrRandom() throws Exception {
        for (String chosen : new String[] {"Chosen Name", null}) {
            Cookie token = tokenOf(register((chosen == null ? "random" : "chosen") + "-first@names.example", chosen));

            change(token, "First Change").andExpect(status().isNoContent());
        }
    }

    @Test
    void secondChangeWaitsTwoHoursAndWorksAgainAfterTheWait() throws Exception {
        AppUser user = account("waits@names.example");
        Cookie token = tokenOf(user);
        change(token, "First Change").andExpect(status().isNoContent());

        change(token, "Second Change")
                .andExpect(status().isTooManyRequests())
                .andExpect(header().string(HttpHeaders.RETRY_AFTER, String.valueOf(WAIT)))
                .andExpect(jsonPath("$.detail").value("Limit reached."));
        assertThat(users.findById(user.getId()).orElseThrow().getName()).isEqualTo("First Change");

        String wait = "name_change:" + user.getId();
        assertThat(redis.getExpire(wait)).isBetween(WAIT - 10, WAIT);
        // The wait made short, so it ends as it would after two hours
        redis.expire(wait, Duration.ofMillis(100));
        await().atMost(Duration.ofSeconds(5)).until(() -> !redis.hasKey(wait));
        change(token, "Second Change").andExpect(status().isNoContent());
    }

    // The same name again is a change like any other
    @Test
    void sameNameAgainStartsTheWaitToo() throws Exception {
        Cookie token = tokenOf(account("same-name@names.example"));
        change(token, "Same Name").andExpect(status().isNoContent());
        redis.delete(redis.keys("name_change:*"));

        change(token, "Same Name").andExpect(status().isNoContent());
        change(token, "Other Name").andExpect(status().isTooManyRequests());
    }

    @Test
    void refusedNameDoesNotStartTheWait() throws Exception {
        Cookie token = tokenOf(account("refused-first@names.example"));

        change(token, "Squirrel \uD83D\uDC3F").andExpect(status().isBadRequest());
        change(token, "Squirrel").andExpect(status().isNoContent());
    }

    @Test
    void nameCannotBeRemoved() throws Exception {
        AppUser user = account("removed@names.example");
        Cookie token = tokenOf(user);

        change(token, "").andExpect(status().isBadRequest());
        Map<String, Object> noName = new HashMap<>();
        noName.put("name", null);
        send(token, noName).andExpect(status().isBadRequest());
        send(token, Map.of()).andExpect(status().isBadRequest());
        assertThat(users.findById(user.getId()).orElseThrow().getName()).isEqualTo(user.getName());
    }

    @Test
    void waitIsPerUser() throws Exception {
        change(tokenOf(account("first-user@names.example")), "First User").andExpect(status().isNoContent());

        change(tokenOf(account("second-user@names.example")), "Second User").andExpect(status().isNoContent());
    }

    @Test
    void changeNeedsATokenAndTheCsrfHeaderWithTheCookie() throws Exception {
        mockMvc.perform(post(NAME).contextPath("/api").contentType(MediaType.APPLICATION_JSON)
                        .content(json.writeValueAsString(Map.of("name", "No Token"))))
                .andExpect(status().isUnauthorized());

        AppUser user = account("csrf@names.example");
        mockMvc.perform(post(NAME).contextPath("/api").contentType(MediaType.APPLICATION_JSON)
                        .cookie(tokenOf(user))
                        .content(json.writeValueAsString(Map.of("name", "No Header"))))
                .andExpect(status().isForbidden());
        mockMvc.perform(post(NAME).contextPath("/api").contentType(MediaType.APPLICATION_JSON)
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + tokenOf(user).getValue())
                        .content(json.writeValueAsString(Map.of("name", "By Header"))))
                .andExpect(status().isNoContent());
        assertThat(users.findById(user.getId()).orElseThrow().getName()).isEqualTo("By Header");
    }

    @Test
    void userLimitApplies() throws Exception {
        AppUser user = account("user-limit@names.example");
        Cookie token = tokenOf(user);
        // Taken before: over the limit, the GET /me that gives it is refused too
        csrfCookies.put(token.getValue(), csrfOf(token));
        redis.opsForValue().set("user:" + user.getId(), "25", Duration.ofMinutes(1));

        change(token, "Over The Limit")
                .andExpect(status().isTooManyRequests())
                .andExpect(header().string(HttpHeaders.RETRY_AFTER, "60"));
        assertThat(users.findById(user.getId()).orElseThrow().getName()).isEqualTo(user.getName());
    }

    @Test
    void waitSettingBelowAMinuteStopsTheStart() {
        ApplicationContextRunner runner = new ApplicationContextRunner().withUserConfiguration(Settings.class);

        runner.withPropertyValues("app.user-name.change-wait=1m").run(context -> assertThat(context).hasNotFailed());
        runner.withPropertyValues("app.user-name.change-wait=59s")
                .run(context -> assertThat(context).getFailure().rootCause().hasMessageContaining("changeWait"));
    }

    // Not @Configuration: a nested one would replace the application of the tests above
    @EnableConfigurationProperties(UserNameProperties.class)
    static class Settings { }

    private AppUser register(String email, String name) throws Exception {
        clearInvocations(mailSender);
        Cookie flow = mockMvc.perform(post("/api/auth/email/register_start").contextPath("/api")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(json.writeValueAsString(Map.of("email", email))))
                .andExpect(status().isAccepted())
                .andReturn().getResponse().getCookie(RegistrationTest.REGISTER_FLOW);
        var mail = ArgumentCaptor.forClass(SimpleMailMessage.class);
        verify(mailSender).send(mail.capture());
        var code = Pattern.compile("Your code: '([A-Z0-9]{6,9})'").matcher(mail.getValue().getText());
        assertThat(code.find()).isTrue();

        finish(email, code.group(1), name, flow).andExpect(status().isCreated());
        return users.findByEmail(email).orElseThrow();
    }

    private ResultActions finish(String email, String code, String name) throws Exception {
        return finish(email, code, name, new Cookie(RegistrationTest.REGISTER_FLOW, "0".repeat(32)));
    }

    private ResultActions finish(String email, String code, String name, Cookie flow) throws Exception {
        Map<String, Object> body = new HashMap<>(Map.of("email", email, "code", code,
                "password", PASSWORD, "password_repeat", PASSWORD));
        if (name != null) {
            body.put("name", name);
        }
        return mockMvc.perform(post("/api/auth/email/register_finish").contextPath("/api")
                .contentType(MediaType.APPLICATION_JSON)
                .cookie(flow)
                .content(json.writeValueAsString(body)));
    }

    private ResultActions change(Cookie token, String name) throws Exception {
        return send(token, Map.of("name", name));
    }

    private ResultActions send(Cookie token, Map<String, ?> body) throws Exception {
        // Once per token: each GET /me counts to the user limit, and the loops change many names
        Cookie csrf = csrfCookies.computeIfAbsent(token.getValue(), value -> csrfOf(token));
        return mockMvc.perform(post(NAME).contextPath("/api").contentType(MediaType.APPLICATION_JSON)
                .cookie(token, csrf)
                .header(CSRF_HEADER, csrf.getValue())
                .content(json.writeValueAsString(body)));
    }

    private ResultActions me(Cookie token) throws Exception {
        return mockMvc.perform(get("/api/auth/me").contextPath("/api").cookie(token));
    }

    private AppUser account(String email) {
        return users.findByEmail(email).orElseGet(() -> users.save(new AppUser(email, "not-a-hash")));
    }

    private Cookie tokenOf(AppUser user) {
        return new Cookie(TOKEN, tokens.create(user.getId(), user.getSessionGeneration()).value());
    }

    private Cookie csrfOf(Cookie token) {
        try {
            return mockMvc.perform(get("/api/auth/me").contextPath("/api").cookie(token)).andReturn().getResponse()
                    .getCookie(CSRF_COOKIE);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }
}
