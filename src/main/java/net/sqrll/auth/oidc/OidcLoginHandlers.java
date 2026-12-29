package net.sqrll.auth.oidc;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.validation.Validator;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import net.sqrll.auth.activity.Client;
import net.sqrll.auth.activity.SecurityEvent.Kind;
import net.sqrll.auth.activity.SecurityEvents;
import net.sqrll.auth.security.TokenCookie;
import net.sqrll.auth.oidc.OidcAccounts.SignedIn;
import net.sqrll.auth.signin.MailQueue;
import net.sqrll.auth.signin.MailTexts;
import net.sqrll.auth.signin.MailTexts.Mail;
import net.sqrll.auth.signin.TokenStore;
import net.sqrll.auth.oidc.OidcFlowStore.Connecting;
import net.sqrll.auth.user.AppUser;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;
import org.springframework.web.util.UriComponentsBuilder;

import java.io.IOException;
import java.util.Optional;
import java.util.regex.Pattern;

/** What happens after the provider sent the browser back: the user is signed in, or the sign-in is refused. */
@Component
public class OidcLoginHandlers {
    private static final Pattern PLAIN_WORD = Pattern.compile("[A-Za-z_]{1,40}");

    // The rule the other endpoints have for an email, or the account could never ask for a password reset
    private record VouchedEmail(@NotBlank @Email @Size(max = 255) String email) { }

    private static final Logger log = LoggerFactory.getLogger(OidcLoginHandlers.class);

    private final OidcProperties properties;
    private final OidcAccounts accounts;
    private final TokenStore tokens;
    private final MailQueue mails;
    private final MailTexts mailTexts;
    private final Validator validator;
    private final SecurityEvents events;

    public OidcLoginHandlers(OidcProperties properties, OidcAccounts accounts, TokenStore tokens,
                             MailQueue mails, MailTexts mailTexts, Validator validator, SecurityEvents events) {
        this.validator = validator;
        this.events = events;
        this.mails = mails;
        this.mailTexts = mailTexts;
        this.properties = properties;
        this.accounts = accounts;
        this.tokens = tokens;
    }

    /** The ID token was right: signs the user in with a token of this service, or connects the provider account. */
    public void onSuccess(HttpServletRequest request, HttpServletResponse response, Authentication authentication)
            throws IOException {
        String provider = ((OAuth2AuthenticationToken) authentication).getAuthorizedClientRegistrationId();
        OidcUser signedIn = (OidcUser) authentication.getPrincipal();
        Connecting connecting = (Connecting) request.getAttribute(OidcFlowStore.CONNECT_USER);

        // A connect needs no email: the user is signed in here already
        Optional<String> ownEmail = connecting != null ? Optional.empty()
                : ownEmail(properties.providers().get(provider), signedIn);
        Optional<SignedIn> account;
        try {
            account = connecting != null ? accounts.connect(connecting, provider, signedIn.getSubject())
                    : signIn(provider, signedIn, ownEmail);
        } catch (DataIntegrityViolationException e) {
            // Two requests connected the same provider account, or the same user, at the same moment
            account = Optional.empty();
        }
        if (account.isEmpty()) {
            if (connecting == null && ownEmail.isEmpty() && !accounts.isConnected(provider, signedIn.getSubject())) {
                // The user can connect it on the account page: the frontend says so. Says nothing about the email: one
                // the provider does not vouch for is never looked up
                log.info("Sign-in through a provider refused: not connected");
                response.sendRedirect(UriComponentsBuilder.fromUriString(properties.failureUrl())
                        .queryParam("reason", "not_connected").queryParam("provider", provider).build().toUriString());
                return;
            }
            refuse(request, response, "no account for this sign-in");
            return;
        }
        AppUser user = account.get().user();
        if (account.get().joined()) {
            events.record(user.getId(), connecting != null ? Kind.PROVIDER_CONNECTED : Kind.PROVIDER_JOINED, provider,
                    Client.of(request));
            tellTheOwner(user, provider);
        }

        // A connecting user is signed in already, and the request that asked for it proved so
        if (connecting == null) {
            // TODO: ask for the second factor here too, once an account can switch one on (authenticator app)
            TokenCookie.set(response, tokens.create(user.getId(), user.getSessionGeneration()));
            events.record(user.getId(), Kind.SIGNED_IN, provider, Client.of(request));
        }
        response.sendRedirect(properties.successUrl());
    }

    private Optional<SignedIn> signIn(String provider, OidcUser signedIn, Optional<String> ownEmail) {
        try {
            return accounts.accountOf(provider, signedIn.getSubject(), ownEmail);
        } catch (DataIntegrityViolationException e) {
            // Two first sign-ins of one user at the same moment: the other one made the account, so it is found now.
            // That account is new, so its owner needs no mail about this sign-in
            return accounts.accountOf(provider, signedIn.getSubject(), ownEmail)
                    .map(found -> new SignedIn(found.user(), false));
        }
    }

    // The owner of the account may not be the one who connected: this mail is how they notice
    private void tellTheOwner(AppUser user, String provider) {
        String name = properties.providers().get(provider).displayName();
        mails.send(mailTexts.message(Mail.OIDC_JOINED, user.getEmail(), name));
    }

    /** The same answer for every reason, so it does not show whether an email has an account. */
    public void onFailure(HttpServletRequest request, HttpServletResponse response, AuthenticationException failure)
            throws IOException {
        String kind = failure instanceof OAuth2AuthenticationException known ? known.getError().getErrorCode()
                : failure.getClass().getSimpleName();
        // The kind can be the error parameter of the request: anything else than a plain word would forge log lines
        refuse(request, response, kind != null && PLAIN_WORD.matcher(kind).matches() ? kind : "other");
    }

    private void refuse(HttpServletRequest request, HttpServletResponse response, String reason) throws IOException {
        log.info("Sign-in through a provider refused: {}", reason);
        // A connecting user goes back to the account page, not to the login page
        response.sendRedirect(request.getAttribute(OidcFlowStore.CONNECT_USER) != null
                ? properties.connectFailureUrl() : properties.failureUrl());
    }

    // The email, when the provider says it is the user's own: see OidcProperties.Provider
    private Optional<String> ownEmail(OidcProperties.Provider provider, OidcUser signedIn) {
        String email = signedIn.getEmail();
        if (!validator.validate(new VouchedEmail(email)).isEmpty()
                || !isTrue(signedIn.getClaim(provider.verifiedEmailClaim()))) {
            return Optional.empty();
        }
        String normalized = AppUser.normalizeEmail(email);
        String domain = normalized.substring(normalized.lastIndexOf('@') + 1);
        boolean ownDomain = provider.ownEmailDomains().stream().anyMatch(domain::equalsIgnoreCase);
        boolean hosted = StringUtils.hasText(provider.hostedDomainClaim())
                && StringUtils.hasText(signedIn.getClaimAsString(provider.hostedDomainClaim()));
        return ownDomain || hosted ? Optional.of(normalized) : Optional.empty();
    }

    // Providers send it as true or as "true"
    private static boolean isTrue(Object claim) {
        return Boolean.TRUE.equals(claim) || "true".equals(claim);
    }
}
