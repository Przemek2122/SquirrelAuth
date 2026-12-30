package net.sqrll.auth;

import com.nimbusds.jwt.JWTClaimsSet;
import jakarta.servlet.http.Cookie;
import net.sqrll.auth.oidc.OidcAccounts;
import net.sqrll.auth.security.RateLimiter;
import net.sqrll.auth.signin.TokenStore;
import net.sqrll.auth.user.AppUser;
import net.sqrll.auth.user.UserRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Import;
import org.springframework.data.redis.core.RedisCallback;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.http.HttpHeaders;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.mail.MailSendException;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.context.bean.override.mockito.MockitoSpyBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.web.util.UriComponentsBuilder;

import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Date;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.function.Consumer;

import static net.sqrll.auth.RegistrationTest.LONG_EMAIL;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.clearInvocations;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

// Each test uses its own email and subject, because the tests share one database
@SpringBootTest(properties = {
        "app.rate-limit.oidc.limit=" + OidcLoginTest.LIMIT,
        "app.rate-limit.oidc_verify.limit=" + OidcLoginTest.LIMIT,
        "app.oidc.timeout=" + OidcLoginTest.TIMEOUT + "ms",
        "app.owner-email=oidc.owner@gmail.com",
})
@AutoConfigureMockMvc
@Import(TestcontainersConfiguration.class)
@ExtendWith(OutputCaptureExtension.class)
class OidcLoginTest {
    // Above the number of requests of any other test, so only the limit test reaches it
    static final int LIMIT = 9;
    static final int TIMEOUT = 1000;

    private static final String GOOGLE = "google";
    private static final String MICROSOFT = "microsoft";
    private static final String FLOW = "__Host-oidc_flow";
    private static final String TOKEN = "__Host-token";
    private static final String CSRF_COOKIE = "__Host-XSRF-TOKEN";
    private static final String CSRF_HEADER = "X-XSRF-TOKEN";
    private static final FakeOidcProvider PROVIDER = new FakeOidcProvider();

    @DynamicPropertySource
    static void useTheFakeProvider(DynamicPropertyRegistry settings) {
        for (String provider : List.of(GOOGLE, MICROSOFT)) {
            String prefix = "app.oidc.providers." + provider + ".";
            settings.add(prefix + "client-id", () -> FakeOidcProvider.CLIENT_ID);
            settings.add(prefix + "client-secret", () -> FakeOidcProvider.CLIENT_SECRET);
            settings.add(prefix + "issuer", () -> PROVIDER.issuer(provider));
            settings.add(prefix + "authorization-uri", () -> PROVIDER.issuer(provider) + "/authorize");
            settings.add(prefix + "token-uri", () -> PROVIDER.url() + "/token");
            settings.add(prefix + "jwk-set-uri", () -> PROVIDER.url() + "/keys");
        }
    }

    @Value("${app.oidc.api-url}")
    String apiUrl;
    @Value("${app.oidc.success-url}")
    String successUrl;
    @Value("${app.oidc.failure-url}")
    String failureUrl;
    @Value("${app.oidc.connect-failure-url}")
    String connectFailureUrl;
    @Autowired
    TokenStore tokens;
    @Autowired
    MockMvc mockMvc;
    @Autowired
    UserRepository users;
    @Autowired
    PasswordEncoder encoder;
    @Autowired
    StringRedisTemplate redis;
    @Autowired
    JdbcTemplate database;
    @MockitoBean
    JavaMailSender mailSender;
    @MockitoSpyBean
    OidcAccounts accounts;

    /** A sign-in the provider was asked for: what the browser carries to the provider and back. */
    private record Started(String provider, Cookie flow, Map<String, String> sent) {
        String state() {
            return sent.get("state");
        }
    }

    @BeforeEach
    void emptyRedis() {
        redis.execute((RedisCallback<Void>) connection -> {
            connection.serverCommands().flushDb();
            return null;
        });
    }

    @Test
    void startSendsTheBrowserToTheProviderWithStateNonceAndPkce() throws Exception {
        MockHttpServletResponse answer = mockMvc.perform(get("/auth/oidc/google"))
                .andExpect(status().isFound())
                .andReturn().getResponse();

        String location = answer.getRedirectedUrl();
        assertThat(location).startsWith(PROVIDER.issuer(GOOGLE) + "/authorize?");
        Map<String, String> sent = sentTo(location);
        assertThat(sent).containsEntry("response_type", "code")
                .containsEntry("client_id", FakeOidcProvider.CLIENT_ID)
                .containsEntry("scope", "openid email")
                .containsEntry("code_challenge_method", "S256")
                .containsKeys("state", "nonce", "code_challenge");
        assertThat(sent.get("redirect_uri")).isEqualTo(apiUrl + "/auth/oidc/google/callback");
        assertThat(location).doesNotContain(FakeOidcProvider.CLIENT_SECRET);

        // Lax: the browser must send it when the provider sends the user back
        assertThat(answer.getHeaders(HttpHeaders.SET_COOKIE)).anySatisfy(cookie -> assertThat(cookie)
                .startsWith(FLOW + "=").contains("HttpOnly", "Secure", "SameSite=Lax", "Path=/", "Max-Age=600"));
        // What is kept for the cookie ends with it, and is kept under a hash of the cookie's value
        Long kept = redis.getExpire("oidcFlow:" + RateLimiter.sha256Hex(answer.getCookie(FLOW).getValue()));
        assertThat(kept).isBetween(590L, 600L);
    }

    @Test
    void firstSignInMakesAnAccountAndSignsTheUserIn() throws Exception {
        MockHttpServletResponse answer = signIn(GOOGLE, "sub-first", "First.Oidc@gmail.com", claims -> { });

        assertThat(answer.getRedirectedUrl()).isEqualTo(successUrl);
        assertThat(answer.getHeaders(HttpHeaders.SET_COOKIE))
                .anySatisfy(cookie -> assertThat(cookie)
                        .startsWith(TOKEN + "=").contains("HttpOnly", "Secure", "SameSite=Strict", "Path=/"))
                // The flow cookie is taken back
                .anySatisfy(cookie -> assertThat(cookie).startsWith(FLOW + "=;").contains("Max-Age=0"));
        mockMvc.perform(get("/auth/me").cookie(answer.getCookie(TOKEN)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.email").value("first.oidc@gmail.com"));
        assertThat(identitiesOf("first.oidc@gmail.com")).isEqualTo(1);
        // A new account has no earlier owner to tell
        verifyNoInteractions(mailSender);
    }

    // The role comes from the email, also for an account made by a first sign-in through a provider
    @Test
    void accountMadeThroughAProviderWithTheOwnerEmailIsTheOwner() throws Exception {
        MockHttpServletResponse answer = signIn(GOOGLE, "sub-owner", "Oidc.Owner@gmail.com", claims -> { });

        signedIn(answer);
        mockMvc.perform(get("/auth/me").cookie(answer.getCookie(TOKEN)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.role").value("owner"));
    }

    // The provider's name is often the full real name: it is never taken
    @Test
    void accountMadeThroughAProviderGetsARandomNameNotTheProvidersName() throws Exception {
        signedIn(signIn(GOOGLE, "sub-named", "named-at-google@gmail.com", claims -> claims
                .claim("name", "Jane Provider").claim("given_name", "Jane").claim("family_name", "Provider")
                .claim("nickname", "jane")));

        AppUser user = users.findByEmail("named-at-google@gmail.com").orElseThrow();
        assertThat(user.getName()).matches(UserNameTest.RANDOM_NAME).doesNotContainIgnoringCase("jane")
                .doesNotContainIgnoringCase("provider");
        assertThat(user.getPublicId()).matches(UserNameTest.PUBLIC_ID);
    }

    @Test
    void nextSignInFindsTheAccountBySubjectWhateverTheEmailIsNow() throws Exception {
        signedIn(signIn(GOOGLE, "sub-moved", "moved-before@gmail.com", claims -> { }));
        UUID id = users.findByEmail("moved-before@gmail.com").orElseThrow().getId();

        // Not even confirmed: the subject alone says who it is
        MockHttpServletResponse answer = signIn(GOOGLE, "sub-moved", "moved-after@example.com",
                claims -> claims.claim("email_verified", false));

        signedIn(answer);
        assertThat(userOf(answer)).isEqualTo("moved-before@gmail.com");
        assertThat(users.findByEmail("moved-after@example.com")).isEmpty();
        assertThat(users.findByEmail("moved-before@gmail.com").orElseThrow().getId()).isEqualTo(id);
    }

    @Test
    void sameSubjectAtAnotherProviderIsAnotherUser() throws Exception {
        signedIn(signIn(GOOGLE, "sub-shared", "shared-google@gmail.com", claims -> { }));

        MockHttpServletResponse answer = signIn(MICROSOFT, "sub-shared", "shared-microsoft@outlook.com",
                claims -> claims.claim("xms_edov", true));

        assertThat(userOf(answer)).isEqualTo("shared-microsoft@outlook.com");
    }

    @Test
    void confirmedEmailOfAnExistingAccountSignsInToThatAccount() throws Exception {
        AppUser existing = account("has-password@gmail.com");

        MockHttpServletResponse answer = signIn(GOOGLE, "sub-existing", "has-password@gmail.com", claims -> { });

        assertThat(userOf(answer)).isEqualTo("has-password@gmail.com");
        AppUser after = users.findByEmail("has-password@gmail.com").orElseThrow();
        assertThat(after.getId()).isEqualTo(existing.getId());
        // The password of the account still works
        assertThat(after.getPasswordHash()).isEqualTo(existing.getPasswordHash());

        // The owner is told, once: the next sign-in is no news
        ArgumentCaptor<SimpleMailMessage> mail = ArgumentCaptor.forClass(SimpleMailMessage.class);
        verify(mailSender).send(mail.capture());
        assertThat(mail.getValue().getTo()).containsExactly("has-password@gmail.com");
        assertThat(mail.getValue().getSubject()).isEqualTo("A new sign-in was connected to your account");
        assertThat(mail.getValue().getText()).startsWith("A Google account can now sign in to your account.");
        signedIn(signIn(GOOGLE, "sub-existing", "has-password@gmail.com", claims -> { }));
        verify(mailSender).send(any(SimpleMailMessage.class));
    }

    @Test
    void mailThatCannotBeSentDoesNotStopTheSignIn(CapturedOutput log) throws Exception {
        account("mail-fails@gmail.com");
        doThrow(new MailSendException("no server for mail-fails@gmail.com"))
                .when(mailSender).send(any(SimpleMailMessage.class));

        signedIn(signIn(GOOGLE, "sub-mail-fails", "mail-fails@gmail.com", claims -> { }));
        assertThat(identitiesOf("mail-fails@gmail.com")).isEqualTo(1);
        // The text of a mail error can hold the address: only its kind is logged
        assertThat(log.getOut()).contains("could not be sent: MailSendException").doesNotContain("mail-fails@gmail.com");
    }

    @Test
    void emailTheProviderDidNotConfirmDoesNotGiveAnAccount() throws Exception {
        account("victim-unconfirmed@gmail.com");

        notConnected(signIn(GOOGLE, "sub-attacker-1", "victim-unconfirmed@gmail.com",
                claims -> claims.claim("email_verified", false)), GOOGLE);
        notConnected(signIn(GOOGLE, "sub-attacker-2", "victim-unconfirmed@gmail.com",
                claims -> claims.claim("email_verified", null)), GOOGLE);
        notConnected(signIn(GOOGLE, "sub-attacker-3", "nobody-unconfirmed@gmail.com",
                claims -> claims.claim("email_verified", false)), GOOGLE);

        assertThat(identitiesOf("victim-unconfirmed@gmail.com")).isZero();
        assertThat(users.findByEmail("nobody-unconfirmed@gmail.com")).isEmpty();
    }

    @Test
    void googleAddressHostedElsewhereCountsOnlyWithAWorkspaceDomain() throws Exception {
        account("victim@elsewhere.example");

        // Google confirmed it once, but does not host it: its owner may have changed
        notConnected(signIn(GOOGLE, "sub-elsewhere", "victim@elsewhere.example", claims -> { }), GOOGLE);
        assertThat(identitiesOf("victim@elsewhere.example")).isZero();

        signedIn(signIn(GOOGLE, "sub-googlemail", "older-name@googlemail.com", claims -> { }));
        signedIn(signIn(GOOGLE, "sub-workspace", "worker@workspace.example",
                claims -> claims.claim("hd", "workspace.example")));
    }

    @Test
    void microsoftEmailCountsOnlyWithAVerifiedDomainOwnerAndAMicrosoftDomain() throws Exception {
        account("victim-microsoft@outlook.com");

        // Microsoft lets a tenant write any address into the email claim
        notConnected(signIn(MICROSOFT, "sub-tenant-1", "victim-microsoft@outlook.com", claims -> { }), MICROSOFT);
        notConnected(signIn(MICROSOFT, "sub-tenant-2", "victim-microsoft@outlook.com",
                claims -> claims.claim("xms_edov", false)), MICROSOFT);
        assertThat(identitiesOf("victim-microsoft@outlook.com")).isZero();

        signedIn(signIn(MICROSOFT, "sub-owner", "owner-microsoft@outlook.com",
                claims -> claims.claim("xms_edov", true)));
        // A personal account with an address Microsoft does not host: its owner may have changed
        account("victim@elsewhere-microsoft.example");
        notConnected(signIn(MICROSOFT, "sub-elsewhere-microsoft", "victim@elsewhere-microsoft.example",
                claims -> claims.claim("xms_edov", true)), MICROSOFT);
        assertThat(identitiesOf("victim@elsewhere-microsoft.example")).isZero();
        // Only the domain itself, in any case
        notConnected(signIn(MICROSOFT, "sub-subdomain", "someone@mail.outlook.com",
                claims -> claims.claim("xms_edov", true)), MICROSOFT);
        notConnected(signIn(MICROSOFT, "sub-lookalike", "someone@notoutlook.com",
                claims -> claims.claim("xms_edov", true)), MICROSOFT);
        signedIn(signIn(MICROSOFT, "sub-capitals", "Capitals-Microsoft@OUTLOOK.COM",
                claims -> claims.claim("xms_edov", true)));
        // Some tokens carry it as text
        signedIn(signIn(MICROSOFT, "sub-owner-text", "owner-text-microsoft@hotmail.com",
                claims -> claims.claim("xms_edov", "true")));
    }

    @Test
    void signInWithoutAnEmailIsRefused() throws Exception {
        notConnected(signIn(GOOGLE, "sub-no-email", null, claims -> { }), GOOGLE);
        notConnected(signIn(GOOGLE, "sub-odd-email", "no-at-sign", claims -> { }), GOOGLE);
        notConnected(signIn(GOOGLE, "sub-spaced-email", "has space@gmail.com", claims -> { }), GOOGLE);
        // Right in every other way, so only its length can refuse it
        notConnected(signIn(GOOGLE, "sub-long-email", LONG_EMAIL, claims -> claims.claim("hd", "workspace.example")),
                GOOGLE);
        assertThat(users.findByEmail(LONG_EMAIL)).isEmpty();
    }

    @Test
    void providerAccountThatIsNotConnectedIsToldSo() throws Exception {
        // The same answer whether its email has an account here or not
        account("not-connected@elsewhere-microsoft.example");
        notConnected(signIn(MICROSOFT, "sub-not-connected-1", "not-connected@elsewhere-microsoft.example",
                claims -> claims.claim("xms_edov", true)), MICROSOFT);
        notConnected(signIn(MICROSOFT, "sub-not-connected-2", "nobody-not-connected@elsewhere-microsoft.example",
                claims -> claims.claim("xms_edov", true)), MICROSOFT);
        assertThat(identitiesOf("not-connected@elsewhere-microsoft.example")).isZero();
    }

    @Test
    void disabledAccountIsRefused() throws Exception {
        signedIn(signIn(GOOGLE, "sub-disabled", "disabled-oidc@gmail.com", claims -> { }));
        disable("disabled-oidc@gmail.com");

        // Known by its subject
        refused(signIn(GOOGLE, "sub-disabled", "disabled-oidc@gmail.com", claims -> { }));
        // Found by its email
        refused(signIn(GOOGLE, "sub-disabled-other", "disabled-oidc@gmail.com", claims -> { }));
        assertThat(identitiesOf("disabled-oidc@gmail.com")).isEqualTo(1);
    }

    @SuppressWarnings("JavaUtilDate")
    @Test
    void idTokenThatIsNotRightIsRefused() throws Exception {
        refused(signIn(GOOGLE, "sub-nonce", "wrong-token@gmail.com", claims -> claims.claim("nonce", "another")));
        refused(signIn(GOOGLE, "sub-nonce-missing", "wrong-token@gmail.com", claims -> claims.claim("nonce", null)));
        refused(signIn(GOOGLE, "sub-audience", "wrong-token@gmail.com", claims -> claims.audience("another-client")));
        // Of the other provider: a token of one must not pass as a token of the other
        refused(signIn(GOOGLE, "sub-issuer", "wrong-token@gmail.com", claims -> claims.issuer(PROVIDER.issuer(MICROSOFT))));
        refused(signIn(GOOGLE, "sub-expired", "wrong-token@gmail.com",
                claims -> claims.expirationTime(Date.from(Instant.now().minusSeconds(300)))));
        refused(signIn(GOOGLE, null, "wrong-token@gmail.com", claims -> { }));
        // Longer than the database keeps
        refused(signIn(GOOGLE, "s".repeat(256), "wrong-token@gmail.com", claims -> { }));

        assertThat(users.findByEmail("wrong-token@gmail.com")).isEmpty();
    }

    @Test
    void idTokenSignedWithAnotherKeyIsRefused() throws Exception {
        Started started = start(GOOGLE);
        JWTClaimsSet claims = claims(started, "sub-forged", "forged@gmail.com").build();
        PROVIDER.answer("code-forged", PROVIDER.forgedIdToken(claims), started.sent().get("code_challenge"));

        refused(finish(started, "code-forged", started.state()));
        assertThat(users.findByEmail("forged@gmail.com")).isEmpty();
    }

    // Only RS256 counts: a token must not choose a way of signing that needs no private key
    @Test
    void idTokenWithAnotherAlgorithmIsRefused() throws Exception {
        Started unsigned = start(GOOGLE);
        JWTClaimsSet claims = claims(unsigned, "sub-unsigned", "other-algorithm@gmail.com").build();
        PROVIDER.answer("code-unsigned", PROVIDER.unsignedIdToken(claims), unsigned.sent().get("code_challenge"));
        refused(finish(unsigned, "code-unsigned", unsigned.state()));

        Started publicKey = start(GOOGLE);
        claims = claims(publicKey, "sub-public-key", "other-algorithm@gmail.com").build();
        PROVIDER.answer("code-public-key", PROVIDER.idTokenSignedWithThePublicKey(claims),
                publicKey.sent().get("code_challenge"));
        refused(finish(publicKey, "code-public-key", publicKey.state()));

        assertThat(users.findByEmail("other-algorithm@gmail.com")).isEmpty();
    }

    @Test
    void answerWithAnotherStateOrWithoutTheFlowCookieIsRefused() throws Exception {
        int before = PROVIDER.codeExchanges();

        Started started = start(GOOGLE);
        answerFor(started, "code-state", "sub-state", "state@gmail.com", claims -> { });
        refused(finish(started, "code-state", "another-state"));

        // The answer of one browser, sent from another: how an attacker would sign a victim in to their own account
        Started attackers = start(GOOGLE);
        answerFor(attackers, "code-other-browser", "sub-other-browser", "state@gmail.com", claims -> { });
        refused(mockMvc.perform(get("/auth/oidc/google/callback")
                        .param("code", "code-other-browser").param("state", attackers.state()))
                .andReturn().getResponse());
        refused(finish(start(GOOGLE), "code-other-browser", attackers.state()));

        // None of them reached the provider
        assertThat(PROVIDER.codeExchanges()).isEqualTo(before);
        assertThat(users.findByEmail("state@gmail.com")).isEmpty();
    }

    // Another site can send answers with a state it made up while the user is at the provider
    @Test
    void answerWithAnotherStateDoesNotCancelTheSignIn() throws Exception {
        Started started = start(GOOGLE);
        answerFor(started, "code-not-cancelled", "sub-not-cancelled", "not-cancelled@gmail.com", claims -> { });

        MockHttpServletResponse wrong = finish(started, "code-not-cancelled", "another-state");
        refused(wrong);
        assertThat(wrong.getCookie(FLOW)).isNull();

        signedIn(finish(started, "code-not-cancelled", started.state()));
    }

    @Test
    void connectionsShowWhichProvidersAreConnected() throws Exception {
        Cookie token = signIn(GOOGLE, "sub-listed", "listed@gmail.com", claims -> { }).getCookie(TOKEN);

        mockMvc.perform(get("/auth/connections").cookie(token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.connections.length()").value(2))
                .andExpect(jsonPath("$.connections[0].provider").value(GOOGLE))
                .andExpect(jsonPath("$.connections[0].connected").value(true))
                .andExpect(jsonPath("$.connections[1].provider").value(MICROSOFT))
                .andExpect(jsonPath("$.connections[1].connected").value(false));
        mockMvc.perform(get("/auth/connections")).andExpect(status().isUnauthorized());
    }

    @Test
    void disconnectedProviderAccountNoLongerSignsIn() throws Exception {
        account("disconnects@elsewhere.example");
        Cookie token = connected("disconnects@elsewhere.example", GOOGLE, "sub-disconnects");
        Cookie csrf = csrfOf(token);

        // A request that changes something needs the CSRF header, as everywhere
        mockMvc.perform(post("/auth/connections/google/disconnect").cookie(token, csrf))
                .andExpect(status().isForbidden());
        mockMvc.perform(post("/auth/connections/unknown/disconnect").cookie(token, csrf).header(CSRF_HEADER, csrf.getValue()))
                .andExpect(status().isNotFound());
        mockMvc.perform(post("/auth/connections/google/disconnect").cookie(csrf).header(CSRF_HEADER, csrf.getValue()))
                .andExpect(status().isUnauthorized());
        assertThat(identitiesOf("disconnects@elsewhere.example")).isEqualTo(1);

        for (int request = 0; request < 2; request++) {
            mockMvc.perform(post("/auth/connections/google/disconnect").cookie(token, csrf).header(CSRF_HEADER, csrf.getValue()))
                    .andExpect(status().isNoContent());
        }

        assertThat(identitiesOf("disconnects@elsewhere.example")).isZero();
        // The address is not one Google hosts, so nothing joins it to the account again
        notConnected(signIn(GOOGLE, "sub-disconnects", "disconnects@elsewhere.example", claims -> { }), GOOGLE);
        // The session of the user goes on
        mockMvc.perform(get("/auth/me").cookie(token)).andExpect(status().isOk());
    }

    // The browser that came back from the provider is the one that signed in
    @Test
    void signInThroughAProviderIsRecordedWithIt() throws Exception {
        Started started = start(GOOGLE);
        answerFor(started, "code-signed-in-event", "sub-signed-in-event", "signed-in-event@gmail.com", claims -> { });

        signedIn(mockMvc.perform(get("/auth/oidc/google/callback").cookie(started.flow())
                        .param("code", "code-signed-in-event").param("state", started.state())
                        .header(HttpHeaders.USER_AGENT, "Mozilla/5.0 (Macintosh; Intel Mac OS X 15_0) Safari/605.1"))
                .andReturn().getResponse());

        UUID id = users.findByEmail("signed-in-event@gmail.com").orElseThrow().getId();
        assertThat(database.queryForList("SELECT event || ' ' || provider || ' ' || client || ' ' || user_agent "
                + "FROM security_events WHERE user_id = ?", String.class, id))
                .containsExactly("SIGNED_IN google 127.0.0.1 Mozilla/5.0 (Macintosh; Intel Mac OS X 15_0) Safari/605.1");
    }

    // The owner can see each on the account page, and they are in the security log
    @Test
    void joinConnectAndDisconnectAreRecordedForTheOwner(CapturedOutput log) throws Exception {
        AppUser joined = account("joined-event@gmail.com");
        signedIn(signIn(GOOGLE, "sub-joined-event", "joined-event@gmail.com", claims -> { }));
        AppUser owner = account("events@elsewhere.example");
        Cookie token = connected("events@elsewhere.example", MICROSOFT, "sub-events");
        Cookie csrf = csrfOf(token);

        // The second removes nothing, so it records nothing
        for (int request = 0; request < 2; request++) {
            mockMvc.perform(post("/auth/connections/microsoft/disconnect").cookie(token, csrf).header(CSRF_HEADER, csrf.getValue()))
                    .andExpect(status().isNoContent());
        }

        assertThat(eventsOf(joined)).containsExactly("PROVIDER_JOINED google 127.0.0.1", "SIGNED_IN google 127.0.0.1");
        assertThat(eventsOf(owner)).containsExactly("PROVIDER_CONNECTED microsoft 127.0.0.1",
                "PROVIDER_DISCONNECTED microsoft 127.0.0.1");
        assertThat(log.getOut())
                .contains("event=provider_joined user=" + joined.getId() + " provider=google client=127.0.0.1")
                .contains("event=provider_connected user=" + owner.getId() + " provider=microsoft client=127.0.0.1")
                .containsOnlyOnce("event=provider_disconnected user=" + owner.getId() + " provider=microsoft client=127.0.0.1");
    }

    @Test
    void disconnectLeavesTheOtherProviderAndOtherUsers() throws Exception {
        account("keeps-one@elsewhere.example");
        connected("keeps-one@elsewhere.example", MICROSOFT, "sub-keeps-microsoft");
        Cookie token = connected("keeps-one@elsewhere.example", GOOGLE, "sub-keeps-google");
        signedIn(signIn(GOOGLE, "sub-other-user", "other-user@gmail.com", claims -> { }));
        Cookie csrf = csrfOf(token);

        mockMvc.perform(post("/auth/connections/google/disconnect").cookie(token, csrf).header(CSRF_HEADER, csrf.getValue()))
                .andExpect(status().isNoContent());

        assertThat(identitiesOf("keeps-one@elsewhere.example")).isEqualTo(1);
        assertThat(identitiesOf("other-user@gmail.com")).isEqualTo(1);
    }

    @Test
    void connectionOfAProviderThatWasSwitchedOffIsShownAndCanBeRemoved() throws Exception {
        account("switched-off@elsewhere.example");
        Cookie token = passwordSession("switched-off@elsewhere.example");
        database.update("INSERT INTO user_identities (id, user_id, provider, subject) "
                + "SELECT gen_random_uuid(), id, 'retired', 'sub-retired' FROM users WHERE email = ?", "switched-off@elsewhere.example");
        Cookie csrf = csrfOf(token);

        mockMvc.perform(get("/auth/connections").cookie(token))
                .andExpect(jsonPath("$.connections.length()").value(3))
                .andExpect(jsonPath("$.connections[2].provider").value("retired"))
                .andExpect(jsonPath("$.connections[2].connected").value(true));
        mockMvc.perform(post("/auth/connections/retired/disconnect").cookie(token, csrf).header(CSRF_HEADER, csrf.getValue()))
                .andExpect(status().isNoContent());

        assertThat(identitiesOf("switched-off@elsewhere.example")).isZero();
        mockMvc.perform(get("/auth/connections").cookie(token)).andExpect(jsonPath("$.connections.length()").value(2));
        mockMvc.perform(post("/auth/connections/retired/disconnect").cookie(token, csrf).header(CSRF_HEADER, csrf.getValue()))
                .andExpect(status().isNotFound());
    }

    // No email is needed to connect: the user is signed in here and at the provider
    @Test
    void signedInUserConnectsAProviderAccountWhateverItsEmail() throws Exception {
        account("connects@elsewhere.example");
        Cookie token = passwordSession("connects@elsewhere.example");

        Started started = start(MICROSOFT, token);
        answerFor(started, "code-connects", "sub-connects", "another-address@contoso.example", claims -> { });
        MockHttpServletResponse answer = finish(started, "code-connects", started.state());

        assertThat(answer.getRedirectedUrl()).isEqualTo(successUrl);
        // Signed in already: no session is made for whoever holds the answer
        assertThat(answer.getCookie(TOKEN)).isNull();
        assertThat(identitiesOf("connects@elsewhere.example")).isEqualTo(1);
        assertThat(users.findByEmail("another-address@contoso.example")).isEmpty();
        ArgumentCaptor<SimpleMailMessage> mail = ArgumentCaptor.forClass(SimpleMailMessage.class);
        verify(mailSender).send(mail.capture());
        assertThat(mail.getValue().getTo()).containsExactly("connects@elsewhere.example");

        // From now on that Microsoft account signs in to this account
        assertThat(userOf(signIn(MICROSOFT, "sub-connects", "another-address@contoso.example", claims -> { })))
                .isEqualTo("connects@elsewhere.example");
    }

    @Test
    void connectWithoutBeingSignedInIsRefused() throws Exception {
        MockHttpServletResponse answer = mockMvc.perform(get("/auth/oidc/google").param("connect", "true"))
                .andReturn().getResponse();

        assertThat(answer.getRedirectedUrl()).isEqualTo(connectFailureUrl);
        assertThat(answer.getCookie(FLOW)).isNull();
    }

    @Test
    void providerAccountOfAnotherUserCannotBeConnected() throws Exception {
        signedIn(signIn(GOOGLE, "sub-taken", "taken@gmail.com", claims -> { }));
        account("wants-taken@elsewhere.example");
        Cookie token = passwordSession("wants-taken@elsewhere.example");

        Started started = start(GOOGLE, token);
        answerFor(started, "code-taken", "sub-taken", "taken@gmail.com", claims -> { });
        MockHttpServletResponse answer = finish(started, "code-taken", started.state());

        // Back to the account page, with no session of the other user
        assertThat(answer.getRedirectedUrl()).isEqualTo(connectFailureUrl);
        assertThat(answer.getCookie(TOKEN)).isNull();
        assertThat(identitiesOf("wants-taken@elsewhere.example")).isZero();
        assertThat(identitiesOf("taken@gmail.com")).isEqualTo(1);
    }

    @Test
    void secondAccountOfOneProviderCannotBeConnected() throws Exception {
        account("one-each@elsewhere.example");
        Cookie token = connected("one-each@elsewhere.example", GOOGLE, "sub-one-each");

        Started started = start(GOOGLE, token);
        answerFor(started, "code-second", "sub-one-each-second", "second@gmail.com", claims -> { });
        assertThat(finish(started, "code-second", started.state()).getRedirectedUrl()).isEqualTo(connectFailureUrl);

        // The same one again is no change and no error
        started = start(GOOGLE, token);
        answerFor(started, "code-same", "sub-one-each", "second@gmail.com", claims -> { });
        assertThat(finish(started, "code-same", started.state()).getRedirectedUrl()).isEqualTo(successUrl);
        assertThat(identitiesOf("one-each@elsewhere.example")).isEqualTo(1);
        // Neither is news for the owner
        verifyNoInteractions(mailSender);
    }

    @Test
    void accountDisabledAfterTheStartIsNotConnected() throws Exception {
        account("disabled-connect@elsewhere.example");
        Cookie token = passwordSession("disabled-connect@elsewhere.example");
        Started started = start(GOOGLE, token);
        answerFor(started, "code-disabled-connect", "sub-disabled-connect", "any@gmail.com", claims -> { });
        disable("disabled-connect@elsewhere.example");

        assertThat(finish(started, "code-disabled-connect", started.state()).getRedirectedUrl()).isEqualTo(connectFailureUrl);
        assertThat(identitiesOf("disabled-connect@elsewhere.example")).isZero();
    }

    // Someone with a copied token starts a connect and finishes it after the owner logged every device out
    @Test
    void connectStartedBeforeLogoutEverywhereIsRefused() throws Exception {
        account("logged-out@elsewhere.example");
        Started started = start(GOOGLE, passwordSession("logged-out@elsewhere.example"));
        answerFor(started, "code-logged-out", "sub-logged-out", "any@gmail.com", claims -> { });
        assertThat(database.update("UPDATE users SET session_generation = session_generation + 1 WHERE email = ?",
                "logged-out@elsewhere.example")).isEqualTo(1);

        assertThat(finish(started, "code-logged-out", started.state()).getRedirectedUrl()).isEqualTo(connectFailureUrl);
        assertThat(identitiesOf("logged-out@elsewhere.example")).isZero();
    }

    // The next person at a shared browser must not finish a connect the user started before logging out
    @Test
    void connectStartedBeforeLogoutIsRefused() throws Exception {
        account("logs-out@elsewhere.example");
        Cookie token = passwordSession("logs-out@elsewhere.example");
        Started started = start(GOOGLE, token);
        answerFor(started, "code-logs-out", "sub-logs-out", "any@gmail.com", claims -> { });
        Cookie csrf = csrfOf(token);
        mockMvc.perform(post("/auth/logout").cookie(token, csrf).header(CSRF_HEADER, csrf.getValue()))
                .andExpect(status().isNoContent());

        assertThat(finish(started, "code-logs-out", started.state()).getRedirectedUrl()).isEqualTo(connectFailureUrl);
        assertThat(identitiesOf("logs-out@elsewhere.example")).isZero();
    }

    // Without "connect" a signed-in browser signs in as anyone does: nothing joins the account of its token
    @Test
    void startOfASignedInUserWithoutConnectDoesNotConnect() throws Exception {
        account("only-signed-in@elsewhere.example");
        Cookie token = passwordSession("only-signed-in@elsewhere.example");
        MockHttpServletResponse begun = mockMvc.perform(get("/auth/oidc/google").cookie(token)).andReturn().getResponse();
        Started started = new Started(GOOGLE, begun.getCookie(FLOW), sentTo(begun.getRedirectedUrl()));
        answerFor(started, "code-only-signed-in", "sub-only-signed-in", "someone-else@gmail.com", claims -> { });

        assertThat(userOf(finish(started, "code-only-signed-in", started.state()))).isEqualTo("someone-else@gmail.com");
        assertThat(identitiesOf("only-signed-in@elsewhere.example")).isZero();
    }

    // One account of each provider per user, also when the second one comes with the email of the account
    @Test
    void firstSignInDoesNotJoinAnAccountThatHasAnotherAccountOfTheProvider() throws Exception {
        account("has-one@gmail.com");
        connected("has-one@gmail.com", GOOGLE, "sub-has-one");

        refused(signIn(GOOGLE, "sub-has-one-second", "has-one@gmail.com", claims -> { }));

        assertThat(identitiesOf("has-one@gmail.com")).isEqualTo(1);
        verifyNoInteractions(mailSender);
    }

    // The provider refused, or the user cancelled there: back to the account page as well
    @Test
    void failedConnectGoesBackToTheAccountPage() throws Exception {
        account("cancels@elsewhere.example");
        Started started = start(GOOGLE, passwordSession("cancels@elsewhere.example"));

        MockHttpServletResponse answer = mockMvc.perform(get("/auth/oidc/google/callback").cookie(started.flow())
                        .param("error", "access_denied").param("state", started.state()))
                .andReturn().getResponse();

        assertThat(answer.getRedirectedUrl()).isEqualTo(connectFailureUrl);
    }

    @Test
    void answerOfTheProviderWorksOnce() throws Exception {
        Started started = start(GOOGLE);
        answerFor(started, "code-once", "sub-once", "once@gmail.com", claims -> { });

        signedIn(finish(started, "code-once", started.state()));
        refused(finish(started, "code-once", started.state()));
    }

    @Test
    void answerForOneProviderIsRefusedAtTheOther() throws Exception {
        Started started = start(GOOGLE);
        answerFor(started, "code-crossed", "sub-crossed", "crossed@gmail.com", claims -> { });

        refused(mockMvc.perform(get("/auth/oidc/microsoft/callback").cookie(started.flow())
                        .param("code", "code-crossed").param("state", started.state()))
                .andReturn().getResponse());
    }

    @Test
    void codeTheProviderRejectsAndErrorsOfTheProviderAreRefused() throws Exception {
        Started started = start(GOOGLE);
        refused(finish(started, "code-unknown", started.state()));

        Started cancelled = start(GOOGLE);
        refused(mockMvc.perform(get("/auth/oidc/google/callback").cookie(cancelled.flow())
                        .param("error", "access_denied").param("state", cancelled.state()))
                .andReturn().getResponse());
    }

    // Or a provider that hangs would hold the request, and with many of them every request thread
    @Test
    void providerThatDoesNotAnswerInTimeIsRefused() throws Exception {
        Started started = start(GOOGLE);
        answerFor(started, "code-slow", "sub-slow", "slow@gmail.com", claims -> { });
        PROVIDER.answerAfter(Duration.ofMillis(3L * TIMEOUT));
        try {
            long before = System.nanoTime();
            refused(finish(started, "code-slow", started.state()));
            assertThat(Duration.ofNanos(System.nanoTime() - before)).isLessThan(Duration.ofMillis(2L * TIMEOUT));
        } finally {
            PROVIDER.answerAfter(Duration.ZERO);
        }
        assertThat(users.findByEmail("slow@gmail.com")).isEmpty();
    }

    @Test
    void providerThatIsNotSetUpIsNotFound() throws Exception {
        mockMvc.perform(get("/auth/oidc/unknown")).andExpect(status().isNotFound());
        mockMvc.perform(get("/auth/oidc/unknown/callback")).andExpect(status().isNotFound());
    }

    // Spring Security reads %61 as a, so the limit must too
    @Test
    void pathWrittenWithEncodedLettersIsCountedTheSame() throws Exception {
        mockMvc.perform(get(URI.create("/%61uth/oidc/unknown"))).andExpect(status().isNotFound());
        for (int request = 0; request < LIMIT; request++) {
            mockMvc.perform(get(URI.create("/%61uth/oidc/google"))).andExpect(status().isFound());
        }
        mockMvc.perform(get(URI.create("/%61uth/oidc/google"))).andExpect(status().isTooManyRequests());
        mockMvc.perform(get("/auth/oidc/google")).andExpect(status().isTooManyRequests());
    }

    // Another site can make a browser send answers, but only without the flow cookie
    @Test
    void answersWithoutTheFlowCookieDoNotUseUpTheLimit() throws Exception {
        for (int request = 0; request < LIMIT + 1; request++) {
            refused(mockMvc.perform(get("/auth/oidc/google/callback").param("code", "any").param("state", "any"))
                    .andReturn().getResponse());
        }

        signedIn(signIn(GOOGLE, "sub-not-used-up", "not-used-up@gmail.com", claims -> { }));
    }

    @Test
    void onlyGetStartsOrFinishes() throws Exception {
        mockMvc.perform(post("/auth/oidc/google")).andExpect(status().isMethodNotAllowed());
        mockMvc.perform(post("/auth/oidc/google/callback")).andExpect(status().isMethodNotAllowed());
    }

    // Sign-in through providers must not make the other endpoints send a browser to a login page
    @Test
    void requestWithoutATokenIsStillUnauthorized() throws Exception {
        mockMvc.perform(get("/auth/me"))
                .andExpect(status().isUnauthorized())
                .andExpect(header().string(HttpHeaders.WWW_AUTHENTICATE, "Bearer"));
    }

    @Test
    void noServerSessionIsMade() throws Exception {
        Started started = start(GOOGLE);
        answerFor(started, "code-session", "sub-session", "session@gmail.com", claims -> { });
        MockHttpServletResponse answer = finish(started, "code-session", started.state());

        signedIn(answer);
        assertThat(answer.getCookie("JSESSIONID")).isNull();
        assertThat(mockMvc.perform(get("/auth/oidc/google")).andReturn().getRequest().getSession(false)).isNull();
    }

    // The reason is logged, and part of it comes from the request
    @Test
    void errorOfTheRequestCannotWriteItsOwnLogLines(CapturedOutput log) throws Exception {
        Started started = start(GOOGLE);

        refused(mockMvc.perform(get("/auth/oidc/google/callback").cookie(started.flow())
                        .param("error", "denied\nforged log line").param("state", started.state()))
                .andReturn().getResponse());

        assertThat(log.getOut()).doesNotContain("forged log line").contains("refused: other");
    }

    @Test
    void startsAndAnswersAreCountedApartPerAddressAndProvider() throws Exception {
        for (int request = 0; request < LIMIT; request++) {
            mockMvc.perform(get("/auth/oidc/google")).andExpect(status().isFound());
        }
        mockMvc.perform(get("/auth/oidc/google"))
                .andExpect(status().isTooManyRequests())
                .andExpect(header().string(HttpHeaders.RETRY_AFTER, "600"));

        // The starts did not use up the answers
        Cookie flow = new Cookie(FLOW, "any");
        for (int request = 0; request < LIMIT; request++) {
            mockMvc.perform(get("/auth/oidc/google/callback").cookie(flow)).andExpect(status().isFound());
        }
        mockMvc.perform(get("/auth/oidc/google/callback").cookie(flow).param("code", "any").param("state", "any"))
                .andExpect(status().isTooManyRequests())
                .andExpect(header().string(HttpHeaders.RETRY_AFTER, "600"));
        mockMvc.perform(get("/auth/oidc/microsoft/callback").cookie(flow)).andExpect(status().isFound());
        mockMvc.perform(get("/auth/oidc/google/callback").cookie(flow).with(request -> {
            request.setRemoteAddr("203.0.113.40");
            return request;
        })).andExpect(status().isFound());
        mockMvc.perform(get("/auth/oidc/microsoft")).andExpect(status().isFound());
        mockMvc.perform(get("/auth/oidc/google").with(request -> {
            request.setRemoteAddr("203.0.113.40");
            return request;
        })).andExpect(status().isFound());
    }

    @Test
    void firstSignInsSentAtOnceMakeOneAccount() throws Exception {
        int requests = 3;
        List<Started> started = List.of(start(GOOGLE), start(GOOGLE), start(GOOGLE));
        for (int request = 0; request < requests; request++) {
            answerFor(started.get(request), "code-at-once-" + request, "sub-at-once", "at-once@gmail.com", claims -> { });
        }

        CountDownLatch go = new CountDownLatch(1);
        try (var threads = Executors.newFixedThreadPool(requests)) {
            List<Future<MockHttpServletResponse>> answers = new ArrayList<>();
            for (int request = 0; request < requests; request++) {
                Started mine = started.get(request);
                String code = "code-at-once-" + request;
                answers.add(threads.submit((Callable<MockHttpServletResponse>) () -> {
                    go.await();
                    return finish(mine, code, mine.state());
                }));
            }
            go.countDown();
            for (Future<MockHttpServletResponse> answer : answers) {
                signedIn(answer.get());
            }
        }

        assertThat(database.queryForObject("SELECT count(*) FROM users WHERE email = 'at-once@gmail.com'", Integer.class))
                .isEqualTo(1);
        assertThat(identitiesOf("at-once@gmail.com")).isEqualTo(1);
    }

    // What the loser of two first sign-ins at once gets from the database, here for sure and not by luck
    @Test
    void signInThatLosesToAnotherAtTheSameMomentIsTriedAgain() throws Exception {
        doThrow(new DataIntegrityViolationException("duplicate key")).doCallRealMethod()
                .when(accounts).accountOf(any(), eq("sub-tried-again"), any());

        signedIn(signIn(GOOGLE, "sub-tried-again", "tried-again@gmail.com", claims -> { }));

        verify(accounts, times(2)).accountOf(any(), eq("sub-tried-again"), any());
        assertThat(identitiesOf("tried-again@gmail.com")).isEqualTo(1);
    }

    // The account was made a moment ago by another request: it is new, so no mail says a sign-in was connected to it
    @Test
    void signInTriedAgainAfterTheAccountWasMadeAtThatMomentSendsNoMail() throws Exception {
        doAnswer(lost -> {
            account("lost-race@gmail.com");
            throw new DataIntegrityViolationException("duplicate key");
        }).doCallRealMethod().when(accounts).accountOf(any(), eq("sub-lost-race"), any());

        signedIn(signIn(GOOGLE, "sub-lost-race", "lost-race@gmail.com", claims -> { }));

        assertThat(identitiesOf("lost-race@gmail.com")).isEqualTo(1);
        verifyNoInteractions(mailSender);
    }

    @Test
    void googleAndMicrosoftSigningOneNewEmailInAtOnceMakeOneAccount() throws Exception {
        String email = "both-at-once@outlook.com";
        Started google = start(GOOGLE);
        answerFor(google, "code-both-google", "sub-both-google", email, claims -> claims.claim("hd", "outlook.com"));
        Started microsoft = start(MICROSOFT);
        answerFor(microsoft, "code-both-microsoft", "sub-both-microsoft", email, claims -> claims.claim("xms_edov", true));

        CountDownLatch go = new CountDownLatch(1);
        try (var threads = Executors.newFixedThreadPool(2)) {
            Future<MockHttpServletResponse> first = threads.submit(() -> {
                go.await();
                return finish(google, "code-both-google", google.state());
            });
            Future<MockHttpServletResponse> second = threads.submit(() -> {
                go.await();
                return finish(microsoft, "code-both-microsoft", microsoft.state());
            });
            go.countDown();
            signedIn(first.get());
            signedIn(second.get());
        }

        assertThat(database.queryForObject("SELECT count(*) FROM users WHERE email = ?", Integer.class, email))
                .isEqualTo(1);
        assertThat(identitiesOf(email)).isEqualTo(2);
    }

    private MockHttpServletResponse signIn(String provider, String subject, String email,
                                           Consumer<JWTClaimsSet.Builder> change) throws Exception {
        Started started = start(provider);
        String code = "code-" + UUID.randomUUID();
        answerFor(started, code, subject, email, change);
        return finish(started, code, started.state());
    }

    /** Connects the provider account to the account and returns the token cookie of its session. */
    private Cookie connected(String email, String provider, String subject) throws Exception {
        Cookie token = passwordSession(email);
        Started started = start(provider, token);
        String code = "code-" + UUID.randomUUID();
        answerFor(started, code, subject, "any@elsewhere.example", claims -> { });
        assertThat(finish(started, code, started.state()).getRedirectedUrl()).isEqualTo(successUrl);
        clearInvocations(mailSender);
        return token;
    }

    // A session as a login with password and code gives it
    private Cookie passwordSession(String email) {
        AppUser user = users.findByEmail(email).orElseThrow();
        return new Cookie(TOKEN, tokens.create(user.getId(), user.getSessionGeneration()).value());
    }

    private Cookie csrfOf(Cookie token) throws Exception {
        return mockMvc.perform(get("/auth/me").cookie(token)).andReturn().getResponse().getCookie(CSRF_COOKIE);
    }

    /** Starts as a signed-in user who connects the provider account. */
    private Started start(String provider, Cookie token) throws Exception {
        MockHttpServletResponse answer = mockMvc.perform(get("/auth/oidc/" + provider).param("connect", "true").cookie(token))
                .andExpect(status().isFound())
                .andReturn().getResponse();
        return new Started(provider, answer.getCookie(FLOW), sentTo(answer.getRedirectedUrl()));
    }

    private Started start(String provider) throws Exception {
        MockHttpServletResponse answer = mockMvc.perform(get("/auth/oidc/" + provider))
                .andExpect(status().isFound())
                .andReturn().getResponse();
        return new Started(provider, answer.getCookie(FLOW), sentTo(answer.getRedirectedUrl()));
    }

    // The query of the address the browser is sent to, as the provider reads it
    private static Map<String, String> sentTo(String location) {
        Map<String, String> sent = new HashMap<>();
        UriComponentsBuilder.fromUriString(location).build().getQueryParams().toSingleValueMap()
                .forEach((name, value) -> sent.put(name, URLDecoder.decode(value, StandardCharsets.UTF_8)));
        return sent;
    }

    private void answerFor(Started started, String code, String subject, String email,
                           Consumer<JWTClaimsSet.Builder> change) {
        JWTClaimsSet.Builder claims = claims(started, subject, email);
        change.accept(claims);
        PROVIDER.answer(code, PROVIDER.idToken(claims.build()), started.sent().get("code_challenge"));
    }

    // What a provider puts in the ID token of a user whose email it confirmed
    @SuppressWarnings("JavaUtilDate")
    private static JWTClaimsSet.Builder claims(Started started, String subject, String email) {
        return new JWTClaimsSet.Builder()
                .issuer(PROVIDER.issuer(started.provider()))
                .audience(FakeOidcProvider.CLIENT_ID)
                .subject(subject)
                .issueTime(new Date())
                .expirationTime(Date.from(Instant.now().plusSeconds(300)))
                .claim("nonce", started.sent().get("nonce"))
                .claim("email", email)
                .claim("email_verified", true);
    }

    private MockHttpServletResponse finish(Started started, String code, String state) throws Exception {
        return mockMvc.perform(get("/auth/oidc/" + started.provider() + "/callback").cookie(started.flow())
                        .param("code", code).param("state", state))
                .andReturn().getResponse();
    }

    private void signedIn(MockHttpServletResponse answer) {
        assertThat(answer.getStatus()).isEqualTo(302);
        assertThat(answer.getRedirectedUrl()).isEqualTo(successUrl);
        assertThat(answer.getCookie(TOKEN)).isNotNull();
    }

    // The same answer for every reason but a provider account that is not connected
    private void refused(MockHttpServletResponse answer) {
        assertThat(answer.getStatus()).isEqualTo(302);
        assertThat(answer.getRedirectedUrl()).isEqualTo(failureUrl);
        assertThat(answer.getCookie(TOKEN)).isNull();
    }

    private void notConnected(MockHttpServletResponse answer, String provider) {
        assertThat(answer.getStatus()).isEqualTo(302);
        assertThat(answer.getRedirectedUrl()).isEqualTo(failureUrl + "&reason=not_connected&provider=" + provider);
        assertThat(answer.getCookie(TOKEN)).isNull();
    }

    private String userOf(MockHttpServletResponse answer) throws Exception {
        signedIn(answer);
        String body = mockMvc.perform(get("/auth/me").cookie(answer.getCookie(TOKEN)))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
        return com.jayway.jsonpath.JsonPath.read(body, "$.email");
    }

    private List<String> eventsOf(AppUser user) {
        return database.queryForList("SELECT event || ' ' || provider || ' ' || client FROM security_events "
                + "WHERE user_id = ? ORDER BY created_at", String.class, user.getId());
    }

    private int identitiesOf(String email) {
        return database.queryForObject(
                "SELECT count(*) FROM user_identities i JOIN users u ON u.id = i.user_id WHERE u.email = ?",
                Integer.class, email);
    }

    private AppUser account(String email) {
        return users.findByEmail(email).orElseGet(() -> users.save(new AppUser(email, encoder.encode("correct-horse-battery"))));
    }

    private void disable(String email) {
        assertThat(database.update("UPDATE users SET enabled = FALSE WHERE email = ?", email)).isEqualTo(1);
    }
}
