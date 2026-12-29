package net.sqrll.auth.activity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "security_events")
public class SecurityEvent {

    public enum Kind {
        // With a password and a mailed code, or through the provider: shown to the owner, not written to the security log
        SIGNED_IN,
        PASSWORD_CHANGED,
        LOGOUT_ALL,
        PROVIDER_CONNECTED,
        // A first sign-in through the provider added it to the account of its email
        PROVIDER_JOINED,
        PROVIDER_DISCONNECTED,
        COPIED_TOKEN
    }

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    private UUID id;

    @Column(name = "user_id", nullable = false, updatable = false)
    private UUID userId;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, updatable = false)
    private Kind event;

    @Column(updatable = false)
    private String provider;

    @Column(nullable = false, updatable = false)
    private String client;

    @Column(name = "user_agent", updatable = false)
    private String userAgent;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt = Instant.now();

    protected SecurityEvent() {
    }

    SecurityEvent(UUID userId, Kind event, String provider, Client client) {
        this.userId = userId;
        this.event = event;
        this.provider = provider;
        this.client = client.address();
        this.userAgent = client.userAgent();
    }

    public UUID getId() { return id; }
    public Kind getEvent() { return event; }
    public String getProvider() { return provider; }
    public String getClient() { return client; }
    public String getUserAgent() { return userAgent; }
    public Instant getCreatedAt() { return createdAt; }
}
