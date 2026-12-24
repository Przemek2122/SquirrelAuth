package net.sqrll.auth.user;

import jakarta.persistence.*;

import java.time.Instant;
import java.util.Locale;
import java.util.UUID;

@Entity
@Table(name = "users")
public class AppUser {

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    private UUID id;

    @Column(nullable = false, unique = true)
    private String email;

    @Column(name = "password_hash", nullable = false)
    private String passwordHash;

    @Column(nullable = false)
    private boolean enabled = true;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt = Instant.now();

    // Never written back by a save: only the database raises it, so an account read earlier cannot undo that
    @Column(name = "session_generation", nullable = false, updatable = false)
    private int sessionGeneration;

    protected AppUser() {
    }

    public AppUser(String email) {
        this.email = email;
    }

    public AppUser(String email, String passwordHash) {
        this.email = email;
        this.passwordHash = passwordHash;
    }

    /** The form emails are stored and looked up in. */
    public static String normalizeEmail(String email) {
        return email.trim().toLowerCase(Locale.ROOT);
    }

    public UUID getId() { return id; }
    public String getEmail() { return email; }
    public String getPasswordHash() { return passwordHash; }
    public boolean isEnabled() { return enabled; }
    public Instant getCreatedAt() { return createdAt; }

    public int getSessionGeneration() { return sessionGeneration; }

    /** Whether a session made under this generation still signs the user in. */
    public boolean acceptsSessionOf(int generation) {
        return enabled && generation == sessionGeneration;
    }
}
