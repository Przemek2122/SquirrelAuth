package net.sqrll.auth;

import com.jayway.jsonpath.JsonPath;
import jakarta.servlet.http.Cookie;
import net.sqrll.auth.signin.TokenStore;
import net.sqrll.auth.user.AppUser;
import net.sqrll.auth.user.UserRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Import;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import tools.jackson.databind.json.JsonMapper;

import java.net.URI;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.InstanceOfAssertFactories.LIST;
import static org.hamcrest.Matchers.matchesPattern;
import static org.mockito.Mockito.verify;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

// Each test uses its own service names and emails, because the tests share one database
@SpringBootTest(properties = "app.owner-email=" + AdminTest.OWNER_SETTING)
@AutoConfigureMockMvc
@Import(TestcontainersConfiguration.class)
class AdminTest {
    // In capitals and with spaces: the setting is compared as emails are stored
    static final String OWNER_SETTING = " The.Owner@Admin.Example ";
    private static final String OWNER = "the.owner@admin.example";
    private static final String TOKEN = "__Host-token";
    private static final String CSRF_COOKIE = "__Host-XSRF-TOKEN";
    private static final String CSRF_HEADER = "X-XSRF-TOKEN";
    private static final String SERVICES = "/api/auth/admin/services";

    @Autowired
    MockMvc mockMvc;
    @Autowired
    UserRepository users;
    @Autowired
    TokenStore tokens;
    @Autowired
    JdbcTemplate database;
    @Autowired
    PasswordEncoder encoder;
    @Autowired
    StringRedisTemplate redis;
    @Autowired
    JsonMapper json;
    @MockitoBean
    JavaMailSender mailSender;

    // The user limit counts per user, and the owner sends many requests here
    @BeforeEach
    void resetLimits() {
        redis.delete(redis.keys("*"));
    }

    @Test
    void ownerOfTheSettingHasTheOwnerRoleAndOthersTheUserRole() throws Exception {
        me(owner()).andExpect(jsonPath("$.role").value("owner"));
        me(account("not-the-owner@admin.example")).andExpect(jsonPath("$.role").value("user"));
    }

    // The role comes from the email, whichever way the account was made: here by registering after the setting
    @Test
    void accountMadeAfterTheSettingIsTheOwner() throws Exception {
        database.update("DELETE FROM users WHERE email = ?", OWNER);
        Cookie flow = mockMvc.perform(post("/api/auth/email/register_start").contextPath("/api")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(json.writeValueAsString(Map.of("email", OWNER))))
                .andExpect(status().isAccepted())
                .andReturn().getResponse().getCookie("__Host-register_flow");
        var mail = ArgumentCaptor.forClass(SimpleMailMessage.class);
        verify(mailSender).send(mail.capture());
        var code = Pattern.compile("Your code: '([A-Z0-9]{6,9})'").matcher(mail.getValue().getText());
        assertThat(code.find()).isTrue();
        mockMvc.perform(post("/api/auth/email/register_finish").contextPath("/api").contentType(MediaType.APPLICATION_JSON)
                        .cookie(flow)
                        .content(json.writeValueAsString(Map.of("email", OWNER, "code", code.group(1),
                                "password", "correct-horse-battery", "password_repeat", "correct-horse-battery"))))
                .andExpect(status().isCreated());

        AppUser registered = users.findByEmail(OWNER).orElseThrow();
        me(registered).andExpect(jsonPath("$.role").value("owner"));
        mockMvc.perform(get(SERVICES).contextPath("/api").cookie(tokenOf(registered))).andExpect(status().isOk());
    }

    @Test
    void userWhoIsNotTheOwnerIsRefusedEveryAdminRequest() throws Exception {
        String clientId = clientIdOf(add(Map.of("name", "Refused to others", "redirect_uris", List.of("https://refused.example/cb"))));
        Cookie token = tokenOf(account("plain-user@admin.example"));
        Cookie csrf = csrfOf(token);

        for (MockHttpServletRequestBuilder request : adminRequests(clientId)) {
            mockMvc.perform(request.cookie(token, csrf).header(CSRF_HEADER, csrf.getValue())).andExpect(status().isForbidden());
        }
        assertThat(namesOfServices()).contains("Refused to others").doesNotContain("Not added");
    }

    // Spring Security and the controllers read a path apart: no other way of writing it may reach an admin endpoint.
    // Each answer is exact, so a request that slipped past the role check cannot hide behind another refusal
    @Test
    void adminPathWrittenAnotherWayIsStillRefused() throws Exception {
        String clientId = clientIdOf(add(Map.of("name", "Kept from others", "redirect_uris", List.of("https://kept-from.example/cb"))));
        String bearer = "Bearer " + tokenOf(account("path-user@admin.example")).getValue();
        // The owner's control test adds such services for real
        List<String> before = namesOfServices();

        for (Map.Entry<String, Integer> expected : pathVariants(clientId).entrySet()) {
            int answer = mockMvc.perform(variant(expected.getKey(), bearer)).andReturn().getResponse().getStatus();
            assertThat(answer).as(expected.getKey()).isEqualTo(expected.getValue());
        }
        assertThat(namesOfServices()).containsExactlyInAnyOrderElementsOf(before);
    }

    // The control of the test above: the owner gets through, so the 403 there comes from the role check
    @Test
    void ownerReachesTheAdminPathsTheOthersAreRefusedAt() throws Exception {
        String bearer = "Bearer " + tokenOf(owner()).getValue();

        for (Map.Entry<String, Integer> expected : pathVariants("owner-control-id").entrySet()) {
            if (expected.getValue() == 403) {
                int answer = mockMvc.perform(variant(expected.getKey(), bearer)).andReturn().getResponse().getStatus();
                assertThat(answer).as(expected.getKey()).isNotIn(401, 403);
            }
        }
    }

    // "METHOD path" -> the answer a signed-in user who is not the owner gets
    private static Map<String, Integer> pathVariants(String clientId) {
        Map<String, Integer> variants = new LinkedHashMap<>();
        for (String path : List.of("/api/auth/admin/services/", "/api/auth/%61dmin/services", "/api/auth/admin/%73ervices")) {
            variants.put("GET " + path, 403);
            variants.put("POST " + path, 403);
        }
        // Refused by Spring Security's firewall before anything reads the path
        for (String path : List.of("/api/auth//admin/services", "/api/auth/./admin/services", "/api/auth/x/../admin/services",
                "/api/auth/admin/services;x=1", "/api/auth/admin%2Fservices")) {
            variants.put("GET " + path, 400);
            variants.put("POST " + path, 400);
        }
        // Paths compare case by case in both: no endpoint has this one
        variants.put("GET /api/auth/Admin/services", 404);
        variants.put("POST /api/auth/Admin/services/" + clientId + "/delete", 404);
        variants.put("POST /api/auth/admin/services/" + clientId + "/delete/", 403);
        variants.put("POST /api/auth/admin/services/" + clientId + "/%64elete", 403);
        variants.put("PUT " + SERVICES, 403);
        variants.put("DELETE " + SERVICES + "/" + clientId, 403);
        return variants;
    }

    private MockHttpServletRequestBuilder variant(String methodAndPath, String bearer) throws Exception {
        String[] parts = methodAndPath.split(" ", 2);
        String body = json.writeValueAsString(Map.of("name", "Added another way", "redirect_uris", List.of("https://another-way.example/cb")));
        MockHttpServletRequestBuilder request = switch (parts[0]) {
            case "GET" -> get(URI.create(parts[1]));
            case "POST" -> post(URI.create(parts[1])).contentType(MediaType.APPLICATION_JSON).content(body);
            case "PUT" -> put(URI.create(parts[1])).contentType(MediaType.APPLICATION_JSON).content(body);
            default -> delete(URI.create(parts[1]));
        };
        return request.contextPath("/api").header(HttpHeaders.AUTHORIZATION, bearer);
    }

    // Only the exact address of the setting, compared as emails are stored, is the owner
    @Test
    void addressesLikeTheOwnersAreUsers() throws Exception {
        for (String email : List.of("the.owner+admin@admin.example", "the.owner@admin.example.evil", "xthe.owner@admin.example",
                "the.owner@admin.exampl", "theowner@admin.example", "the.owner@sub.admin.example")) {
            AppUser user = account(email);
            me(user).andExpect(jsonPath("$.role").value("user"));
            mockMvc.perform(get(SERVICES).contextPath("/api").cookie(tokenOf(user))).andExpect(status().isForbidden());
        }
    }

    // The role goes with a working session only: the account is checked at every request
    @Test
    void ownerWhoseSessionEndedOrWasDisabledIsUnauthorized() throws Exception {
        String afterLogoutAll = tokenOf(owner()).getValue();
        mockMvc.perform(post("/api/auth/logout_all").contextPath("/api").header(HttpHeaders.AUTHORIZATION, "Bearer " + afterLogoutAll))
                .andExpect(status().isNoContent());
        String afterReset = tokenOf(owner()).getValue();
        AppUser owner = owner();
        owner.resetPassword(encoder.encode("another-horse-battery"));
        users.save(owner);
        String whileDisabled = tokenOf(owner()).getValue();
        database.update("UPDATE users SET enabled = FALSE WHERE email = ?", OWNER);

        try {
            for (String token : List.of(afterLogoutAll, afterReset, whileDisabled)) {
                for (MockHttpServletRequestBuilder request : adminRequests("any-client-id")) {
                    mockMvc.perform(request.header(HttpHeaders.AUTHORIZATION, "Bearer " + token)).andExpect(status().isUnauthorized());
                }
            }
        } finally {
            database.update("UPDATE users SET enabled = TRUE WHERE email = ?", OWNER);
        }
    }

    @Test
    void adminRequestWithoutATokenIsUnauthorized() throws Exception {
        for (MockHttpServletRequestBuilder request : adminRequests("any-client-id")) {
            mockMvc.perform(request).andExpect(status().isUnauthorized());
        }
    }

    // There is nothing to change: no table holds a role
    @Test
    void noRoleIsStoredInTheDatabase() {
        assertThat(database.queryForList("SELECT table_name || '.' || column_name FROM information_schema.columns "
                + "WHERE table_schema = 'public' AND (column_name LIKE '%role%' OR column_name LIKE '%admin%' "
                + "OR column_name LIKE '%owner%')", String.class)).isEmpty();
    }

    @Test
    void cookieSignInNeedsTheCsrfHeaderAndTheAuthorizationHeaderDoesNot() throws Exception {
        Cookie token = tokenOf(owner());
        Cookie csrf = csrfOf(token);
        String body = json.writeValueAsString(Map.of("name", "Csrf checked", "redirect_uris", List.of("https://csrf.example/cb")));

        mockMvc.perform(post(SERVICES).contextPath("/api").contentType(MediaType.APPLICATION_JSON).content(body).cookie(token, csrf))
                .andExpect(status().isForbidden());
        assertThat(namesOfServices()).doesNotContain("Csrf checked");
        String clientId = clientIdOf(mockMvc.perform(post(SERVICES).contextPath("/api").contentType(MediaType.APPLICATION_JSON)
                        .content(body).cookie(token, csrf).header(CSRF_HEADER, csrf.getValue()))
                .andExpect(status().isCreated()));
        mockMvc.perform(post(SERVICES + "/" + clientId + "/delete").contextPath("/api").cookie(token, csrf))
                .andExpect(status().isForbidden());

        mockMvc.perform(post(SERVICES + "/" + clientId + "/delete").contextPath("/api")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + token.getValue()))
                .andExpect(status().isNoContent());
        mockMvc.perform(post(SERVICES).contextPath("/api").contentType(MediaType.APPLICATION_JSON).content(body)
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + token.getValue()))
                .andExpect(status().isCreated());
    }

    @Test
    void addAnswersTheClientIdAndASecretOfWhichOnlyAHashIsStored() throws Exception {
        String answer = add(Map.of("name", "  Hashed secret  ", "redirect_uris", List.of("https://hashed.example/cb")))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.service.client_id").value(matchesPattern("[A-Za-z0-9_-]{22}")))
                .andExpect(jsonPath("$.service.name").value("Hashed secret"))
                .andExpect(jsonPath("$.client_secret").value(matchesPattern("[A-Za-z0-9_-]{43}")))
                .andReturn().getResponse().getContentAsString();
        String clientId = JsonPath.read(answer, "$.service.client_id");
        String secret = JsonPath.read(answer, "$.client_secret");

        String stored = database.queryForObject("SELECT secret_hash FROM services WHERE client_id = ?", String.class, clientId);
        assertThat(stored).startsWith("{argon2}").doesNotContain(secret);
        assertThat(encoder.matches(secret, stored)).isTrue();
        assertThat(database.queryForObject("SELECT count(*) FROM services s WHERE s::text LIKE ?", Integer.class,
                "%" + secret + "%")).isZero();
    }

    @Test
    void twoServicesGetDifferentIdsAndSecrets() throws Exception {
        String first = add(Map.of("name", "Random one", "redirect_uris", List.of("https://random.example/cb")))
                .andReturn().getResponse().getContentAsString();
        String second = add(Map.of("name", "Random two", "redirect_uris", List.of("https://random.example/cb")))
                .andReturn().getResponse().getContentAsString();

        assertThat((String) JsonPath.read(first, "$.service.client_id")).isNotEqualTo(JsonPath.read(second, "$.service.client_id"));
        assertThat((String) JsonPath.read(first, "$.client_secret")).isNotEqualTo(JsonPath.read(second, "$.client_secret"));
    }

    @Test
    void listShowsEveryFieldButNeverTheSecret() throws Exception {
        String answer = add(Map.of("name", "Listed", "access_token_lifetime", 3600,
                "refresh_token_lifetime", 0, "activity", "every_sign_in", "share_name", true,
                "redirect_uris", List.of("https://listed.example/b", "https://listed.example/a", "https://listed.example/b")))
                .andReturn().getResponse().getContentAsString();
        String clientId = JsonPath.read(answer, "$.service.client_id");
        String secret = JsonPath.read(answer, "$.client_secret");

        String list = mockMvc.perform(get(SERVICES).contextPath("/api").cookie(tokenOf(owner())))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();

        assertThat(list).doesNotContain(secret).doesNotContainIgnoringCase("secret").doesNotContain("argon2");
        List<Map<String, Object>> listed = JsonPath.read(list, "$.services[?(@.client_id == '" + clientId + "')]");
        assertThat(listed).singleElement().satisfies(service -> {
            assertThat(service).containsEntry("name", "Listed")
                    .containsEntry("access_token_lifetime", 3600).containsEntry("refresh_token_lifetime", 0)
                    .containsEntry("activity", "every_sign_in").containsEntry("share_name", true)
                    .containsKey("created_at")
                    .doesNotContainKey("email");
            assertThat(service.get("redirect_uris")).asInstanceOf(LIST)
                    .containsExactly("https://listed.example/a", "https://listed.example/b");
        });
    }

    @Test
    void httpsAddressesAndHttpOnThisComputerAreAccepted() throws Exception {
        for (String address : List.of("https://example.com/cb", "https://example.com:8443/login/callback?from=auth",
                "http://localhost:8080/cb", "http://127.0.0.1/cb", "http://[::1]:3000/cb")) {
            add(Map.of("name", "Accepted address", "redirect_uris", List.of(address))).andExpect(status().isCreated());
        }
        add(Map.of("name", "Ten addresses", "redirect_uris", addresses(10))).andExpect(status().isCreated());
        add(Map.of("name", "Long address", "redirect_uris", List.of("https://example.com/" + "a".repeat(492))))
                .andExpect(status().isCreated());
    }

    @Test
    void otherAddressesAreRefused() throws Exception {
        for (Object addresses : List.of(
                List.of("http://example.com/cb"), List.of("https://example.com/cb#part"), List.of("not an address"),
                List.of("/relative/cb"), List.of("example.com/cb"), List.of("https://user@example.com/cb"),
                List.of("ftp://example.com/cb"), List.of("HTTPS://example.com/cb"), List.of("https:///cb"),
                List.of("https://*.example.com/cb"), List.of("https://my_app.example/cb"), List.of("http://my_app/cb"), List.of("http:///cb"), List.of("mailto:someone@example.com"), List.of("http://localhost.example.com/cb"),
                List.of("https://example.com/ok", "http://example.com/bad"), List.of(""), List.of(),
                addresses(11), List.of("https://example.com/" + "a".repeat(493)))) {
            add(Map.of("name", "Refused address", "redirect_uris", addresses)).andExpect(status().isBadRequest());
        }
        Map<String, Object> noAddresses = new HashMap<>(Map.of("name", "Refused address"));
        add(noAddresses).andExpect(status().isBadRequest());
        noAddresses.put("redirect_uris", null);
        add(noAddresses).andExpect(status().isBadRequest());

        assertThat(namesOfServices()).doesNotContain("Refused address");
    }

    @Test
    void missingSettingsTakeTheDefaults() throws Exception {
        add(Map.of("name", "Defaults", "redirect_uris", List.of("https://defaults.example/cb")))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.service.access_token_lifetime").value(300))
                .andExpect(jsonPath("$.service.refresh_token_lifetime").value(2592000))
                .andExpect(jsonPath("$.service.activity").value("first_sign_in"))
                .andExpect(jsonPath("$.service.share_name").value(false))
                .andExpect(jsonPath("$.service.redirect_uris[0]").value("https://defaults.example/cb"));
    }

    @Test
    void lifetimesAtTheirLimitsAreAcceptedAndOutsideRefused() throws Exception {
        for (long seconds : List.of(300L, 86400L)) {
            add(lifetimes("Lifetimes", seconds, null)).andExpect(status().isCreated())
                    .andExpect(jsonPath("$.service.access_token_lifetime").value(seconds));
        }
        for (long seconds : List.of(0L, 3600L, 7776000L)) {
            add(lifetimes("Lifetimes", null, seconds)).andExpect(status().isCreated())
                    .andExpect(jsonPath("$.service.refresh_token_lifetime").value(seconds));
        }
        for (long seconds : List.of(299L, 86401L, 0L, -300L, 4294967596L)) {
            add(lifetimes("Refused lifetime", seconds, null)).andExpect(status().isBadRequest());
        }
        for (long seconds : List.of(1L, 3599L, 7776001L, -3600L, 4294970896L)) {
            add(lifetimes("Refused lifetime", null, seconds)).andExpect(status().isBadRequest());
        }
        // Not cut to a whole number
        for (String lifetime : List.of("access_token_lifetime", "refresh_token_lifetime")) {
            add(Map.of("name", "Refused lifetime", lifetime, 3600.5, "redirect_uris", List.of("https://lifetimes.example/cb")))
                    .andExpect(status().isBadRequest());
        }
        assertThat(namesOfServices()).doesNotContain("Refused lifetime");
    }

    @Test
    void unknownActivitySettingIsRefused() throws Exception {
        for (String activity : List.of("sometimes", "NEVER", "")) {
            add(Map.of("name", "Refused activity", "activity", activity, "redirect_uris", List.of("https://activity.example/cb")))
                    .andExpect(status().isBadRequest());
        }
        for (String activity : List.of("never", "first_sign_in", "every_sign_in")) {
            add(Map.of("name", "Activity " + activity, "activity", activity, "redirect_uris", List.of("https://activity.example/cb")))
                    .andExpect(status().isCreated())
                    .andExpect(jsonPath("$.service.activity").value(activity));
        }
        assertThat(namesOfServices()).doesNotContain("Refused activity");
    }

    @Test
    void nameIsNeededAndAtMost100Characters() throws Exception {
        List<String> addresses = List.of("https://named.example/cb");
        add(Map.of("redirect_uris", addresses)).andExpect(status().isBadRequest());
        add(Map.of("name", "   ", "redirect_uris", addresses)).andExpect(status().isBadRequest());
        add(Map.of("name", "n".repeat(101), "redirect_uris", addresses)).andExpect(status().isBadRequest());
        add(Map.of("name", "\u3000\u2003", "redirect_uris", addresses)).andExpect(status().isBadRequest());
        assertThat(namesOfServices()).doesNotContain("");

        add(Map.of("name", "n".repeat(100), "redirect_uris", addresses)).andExpect(status().isCreated());
    }

    @Test
    void listHoldsEachServiceWithItsOwnSettingsOldestFirst() throws Exception {
        List<String> clientIds = new ArrayList<>();
        for (int service = 1; service <= 3; service++) {
            clientIds.add(clientIdOf(add(Map.of("name", "Ordered " + service, "access_token_lifetime", 300 * service,
                    "refresh_token_lifetime", 3600 * service, "activity", List.of("never", "first_sign_in", "every_sign_in").get(service - 1),
                    "share_name", service == 2,
                    "redirect_uris", List.of("https://ordered" + service + ".example/cb")))));
        }
        // Apart in time, whatever the clock's resolution; the last one added is made the oldest
        database.update("UPDATE services SET created_at = TIMESTAMPTZ '2000-01-01 12:00:00+00' + "
                + "CAST(substr(name, 9) AS INTEGER) % 3 * interval '1 minute' WHERE name LIKE 'Ordered _'");

        String list = mockMvc.perform(get(SERVICES).contextPath("/api").cookie(tokenOf(owner())))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();

        List<String> listed = JsonPath.read(list, "$.services[*].client_id");
        assertThat(listed.stream().filter(clientIds::contains).toList())
                .containsExactly(clientIds.get(2), clientIds.get(0), clientIds.get(1));
        for (int service = 1; service <= 3; service++) {
            List<Map<String, Object>> found = JsonPath.read(list, "$.services[?(@.client_id == '" + clientIds.get(service - 1) + "')]");
            assertThat(found).singleElement().isEqualTo(Map.of("client_id", clientIds.get(service - 1),
                    "name", "Ordered " + service,
                    "redirect_uris", List.of("https://ordered" + service + ".example/cb"),
                    "access_token_lifetime", 300 * service,
                    "refresh_token_lifetime", 3600 * service,
                    "activity", List.of("never", "first_sign_in", "every_sign_in").get(service - 1),
                    "share_name", service == 2,
                    "created_at", "2000-01-01T12:0" + service % 3 + ":00Z"));
        }
    }

    @Test
    void deleteRemovesOnlyThatServiceOnce() throws Exception {
        String removed = clientIdOf(add(Map.of("name", "Removed", "redirect_uris", List.of("https://removed.example/cb"))));
        add(Map.of("name", "Kept", "redirect_uris", List.of("https://kept.example/cb")));
        Cookie token = tokenOf(owner());

        mockMvc.perform(post(SERVICES + "/" + removed + "/delete").contextPath("/api")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + token.getValue()))
                .andExpect(status().isNoContent());

        assertThat(namesOfServices()).doesNotContain("Removed").contains("Kept");
        assertThat(database.queryForObject("SELECT count(*) FROM service_redirect_uris WHERE uri = ?", Integer.class,
                "https://removed.example/cb")).isZero();
        mockMvc.perform(post(SERVICES + "/" + removed + "/delete").contextPath("/api")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + token.getValue()))
                .andExpect(status().isNotFound());
        mockMvc.perform(post(SERVICES + "/never-added/delete").contextPath("/api")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + token.getValue()))
                .andExpect(status().isNotFound());
    }

    @Nested
    @TestPropertySource(properties = "app.owner-email=")
    class WithoutAnOwner {
        @Test
        void nobodyIsTheOwnerAndEveryAdminRequestIsRefused() throws Exception {
            Cookie token = tokenOf(owner());
            Cookie csrf = csrfOf(token);

            me(owner()).andExpect(jsonPath("$.role").value("user"));
            for (MockHttpServletRequestBuilder request : adminRequests("any-client-id")) {
                mockMvc.perform(request.cookie(token, csrf).header(CSRF_HEADER, csrf.getValue())).andExpect(status().isForbidden());
            }
        }
    }

    private List<MockHttpServletRequestBuilder> adminRequests(String clientId) throws Exception {
        return List.of(
                get(SERVICES).contextPath("/api"),
                post(SERVICES).contextPath("/api").contentType(MediaType.APPLICATION_JSON)
                        .content(json.writeValueAsString(Map.of("name", "Not added", "redirect_uris", List.of("https://not-added.example/cb")))),
                post(SERVICES + "/" + clientId + "/delete").contextPath("/api"));
    }

    private ResultActions me(AppUser user) throws Exception {
        return mockMvc.perform(get("/api/auth/me").contextPath("/api").cookie(tokenOf(user))).andExpect(status().isOk());
    }

    /** Adds as the owner, signed in by the Authorization header. */
    private ResultActions add(Map<String, ?> body) throws Exception {
        return mockMvc.perform(post(SERVICES).contextPath("/api").contentType(MediaType.APPLICATION_JSON)
                .content(json.writeValueAsString(body))
                .header(HttpHeaders.AUTHORIZATION, "Bearer " + tokenOf(owner()).getValue()));
    }

    // A null lifetime is sent as null, which takes the default too
    private static Map<String, Object> lifetimes(String name, Long access, Long refresh) {
        Map<String, Object> body = new HashMap<>(Map.of("name", name, "redirect_uris", List.of("https://lifetimes.example/cb")));
        body.put("access_token_lifetime", access);
        body.put("refresh_token_lifetime", refresh);
        return body;
    }

    private static List<String> addresses(int count) {
        List<String> addresses = new ArrayList<>();
        for (int address = 1; address <= count; address++) {
            addresses.add("https://many.example/cb" + address);
        }
        return Collections.unmodifiableList(addresses);
    }

    private static String clientIdOf(ResultActions added) throws Exception {
        return JsonPath.read(added.andExpect(status().isCreated()).andReturn().getResponse().getContentAsString(),
                "$.service.client_id");
    }

    private List<String> namesOfServices() {
        return database.queryForList("SELECT name FROM services", String.class);
    }

    private AppUser owner() {
        return account(OWNER);
    }

    private AppUser account(String email) {
        return users.findByEmail(email).orElseGet(() -> users.save(new AppUser(email, "not-a-hash")));
    }

    private Cookie tokenOf(AppUser user) {
        return new Cookie(TOKEN, tokens.create(user.getId(), user.getSessionGeneration()).value());
    }

    private Cookie csrfOf(Cookie token) throws Exception {
        return mockMvc.perform(get("/api/auth/me").contextPath("/api").cookie(token)).andReturn().getResponse().getCookie(CSRF_COOKIE);
    }
}
