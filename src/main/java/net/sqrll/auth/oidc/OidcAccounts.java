package net.sqrll.auth.oidc;

import net.sqrll.auth.oidc.OidcFlowStore.Connecting;
import net.sqrll.auth.signin.TokenStore;
import net.sqrll.auth.user.AppUser;
import net.sqrll.auth.user.UserIdentity;
import net.sqrll.auth.user.UserIdentityRepository;
import net.sqrll.auth.user.UserRepository;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionTemplate;

import java.security.SecureRandom;
import java.util.Base64;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;

/** Finds, links or makes the account of a user who signed in at another identity provider. */
@Service
public class OidcAccounts {
    private static final int LONGEST_SUBJECT = 255;

    /** The account of a sign-in; joined when the provider account was added to an account that existed before. */
    public record SignedIn(AppUser user, boolean joined) { }

    private final UserRepository users;
    private final UserIdentityRepository identities;
    private final PasswordEncoder encoder;
    private final SecureRandom random = new SecureRandom();

    private final TransactionTemplate transaction;
    private final TokenStore tokens;

    public OidcAccounts(UserRepository users, UserIdentityRepository identities, PasswordEncoder encoder,
                        TransactionTemplate transaction, TokenStore tokens) {
        this.transaction = transaction;
        this.tokens = tokens;
        this.users = users;
        this.identities = identities;
        this.encoder = encoder;
    }

    /**
     * The account the user signs in to; empty when the sign-in is refused.
     * A user the provider signed in before keeps their account, whatever email the provider reports now.
     * A first sign-in needs an email that is surely the user's own (ownEmail): it joins the account of that email,
     * or makes one.
     */
    public Optional<SignedIn> accountOf(String provider, String subject, Optional<String> ownEmail) {
        if (isNoSubject(subject)) {
            return Optional.empty();
        }
        Optional<UserIdentity> known = identities.findByProviderAndSubject(provider, subject);
        if (known.isPresent()) {
            return users.findById(known.get().getUserId()).filter(AppUser::isEnabled)
                    .map(user -> new SignedIn(user, false));
        }
        if (ownEmail.isEmpty()) {
            return Optional.empty();
        }

        // Hashed before the transaction: the hash is slow, and a database connection would be held meanwhile
        String unknownPassword = users.findByEmail(ownEmail.get()).isPresent() ? null : encoder.encode(randomText());
        return transaction.execute(status -> {
            Optional<AppUser> ofEmail = users.findByEmail(ownEmail.get());
            if (ofEmail.isPresent() && !ofEmail.get().isEnabled()) {
                return Optional.<SignedIn>empty();
            }
            Optional<UserIdentity> ofProvider = ofEmail
                    .flatMap(user -> identities.findByUserIdAndProvider(user.getId(), provider));
            if (ofProvider.isPresent()) {
                // Its own: the same sign-in sent twice at once. Another one: only one account of a provider per user
                return ofProvider.filter(identity -> identity.getSubject().equals(subject))
                        .map(identity -> new SignedIn(ofEmail.get(), false));
            }
            AppUser user = ofEmail.orElseGet(() -> users.save(new AppUser(ownEmail.get(),
                    unknownPassword != null ? unknownPassword : encoder.encode(randomText()))));
            identities.save(new UserIdentity(user.getId(), provider, subject));
            // An account that appeared while this request ran is new: its owner needs no mail about this sign-in
            return Optional.of(new SignedIn(user, ofEmail.isPresent() && unknownPassword == null));
        });
    }

    /** Whether the provider account is connected to an account here, also to one that is disabled. */
    public boolean isConnected(String provider, String subject) {
        return !isNoSubject(subject) && identities.findByProviderAndSubject(provider, subject).isPresent();
    }

    /**
     * Adds the provider account to the account of a signed-in user; empty when it is refused.
     * No email is needed: the user is signed in here and at the provider.
     */
    @Transactional
    public Optional<SignedIn> connect(Connecting session, String provider, String subject) {
        UUID userId = session.userId();
        // A log-out, a log-out everywhere or a password reset since the start ends the connect as it ends the session
        Optional<AppUser> user = users.findById(userId)
                .filter(found -> found.acceptsSessionOf(session.sessionGeneration()));
        if (user.isEmpty() || isNoSubject(subject) || !tokens.isRunning(session.sessionName())) {
            return Optional.empty();
        }
        Optional<UserIdentity> known = identities.findByProviderAndSubject(provider, subject);
        if (known.isPresent()) {
            // Of this user already, or of another user: a provider account signs in to one account only
            return user.filter(same -> known.get().getUserId().equals(userId)).map(same -> new SignedIn(same, false));
        }
        if (identities.findByUserIdAndProvider(userId, provider).isPresent()) {
            return Optional.empty();
        }
        identities.save(new UserIdentity(userId, provider, subject));
        return Optional.of(new SignedIn(user.get(), true));
    }

    /** The providers the user can sign in through. */
    public Set<String> connections(UUID userId) {
        return identities.findByUserId(userId).stream().map(UserIdentity::getProvider).collect(Collectors.toSet());
    }

    /** Whether the provider was connected until now. */
    public boolean disconnect(UUID userId, String provider) {
        return identities.deleteByUserIdAndProvider(userId, provider) > 0;
    }

    private static boolean isNoSubject(String subject) {
        return subject == null || subject.isBlank() || subject.length() > LONGEST_SUBJECT;
    }

    // The account has no password until its user sets one by a password reset: nobody knows this one
    private String randomText() {
        byte[] bytes = new byte[32];
        random.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }
}
