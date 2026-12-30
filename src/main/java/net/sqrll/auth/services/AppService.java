package net.sqrll.auth.services;

import jakarta.persistence.*;

import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;

/** Another service whose users sign in here: an OAuth 2.1 / OpenID Connect client. It never learns the user's email. */
@Entity
@Table(name = "services")
public class AppService {
    /** Which sign-ins to the service go into the Recent activity of the user. */
    public enum Activity { NEVER, FIRST_SIGN_IN, EVERY_SIGN_IN }

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    private UUID id;

    @Column(name = "client_id", nullable = false, unique = true, updatable = false)
    private String clientId;

    @Column(name = "secret_hash", nullable = false)
    private String secretHash;

    @Column(nullable = false)
    private String name;

    @Column(name = "access_token_seconds", nullable = false)
    private int accessTokenSeconds;

    @Column(name = "refresh_token_seconds", nullable = false)
    private int refreshTokenSeconds;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false)
    private Activity activity;

    @Column(name = "share_name", nullable = false)
    private boolean shareName;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt = Instant.now();

    @ElementCollection(fetch = FetchType.EAGER)
    @CollectionTable(name = "service_redirect_uris", joinColumns = @JoinColumn(name = "service_id"))
    @Column(name = "uri", nullable = false)
    private Set<String> redirectUris = new LinkedHashSet<>();

    protected AppService() {
    }

    AppService(String clientId, String secretHash, String name, List<String> redirectUris,
               Duration accessTokenLifetime, Duration refreshTokenLifetime, Activity activity, boolean shareName) {
        this.clientId = clientId;
        this.secretHash = secretHash;
        this.name = name;
        this.redirectUris.addAll(redirectUris);
        this.accessTokenSeconds = Math.toIntExact(accessTokenLifetime.toSeconds());
        this.refreshTokenSeconds = Math.toIntExact(refreshTokenLifetime.toSeconds());
        this.activity = activity;
        this.shareName = shareName;
    }

    public UUID getId() { return id; }
    public String getClientId() { return clientId; }
    public String getSecretHash() { return secretHash; }
    public String getName() { return name; }
    public Set<String> getRedirectUris() { return Set.copyOf(redirectUris); }
    public Duration getAccessTokenLifetime() { return Duration.ofSeconds(accessTokenSeconds); }
    /** Zero when the service gets no refresh token. */
    public Duration getRefreshTokenLifetime() { return Duration.ofSeconds(refreshTokenSeconds); }
    public Activity getActivity() { return activity; }
    /** Whether the service gets the user's name; it always gets the public id. */
    public boolean isShareName() { return shareName; }
    public Instant getCreatedAt() { return createdAt; }
}
