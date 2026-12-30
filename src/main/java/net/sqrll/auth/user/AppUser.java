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

    @Column(name = "public_id", nullable = false, unique = true, updatable = false, length = PublicIds.LENGTH)
    private String publicId;

    @Column(nullable = false, length = UserNames.LONGEST)
    private String name;

    @Column(name = "password_hash", nullable = false)
    private String passwordHash;

    @Column(nullable = false)
    private boolean enabled = true;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt = Instant.now();

    @Column(name = "session_generation", nullable = false)
    private int sessionGeneration;

    // A save fails when the account was changed since it was read, so an old copy cannot undo that change
    @Version
    private int version;

    protected AppUser() {
    }

    // Made here, not where the fields are: the database loads accounts through the constructor above
    public AppUser(String email) {
        this.email = email;
        this.publicId = PublicIds.random();
        this.name = UserNames.random();
    }

    public AppUser(String email, String passwordHash) {
        this(email);
        this.passwordHash = passwordHash;
    }

    /**
     * An account with a password and a name of its own.
     *
     * @param name a name {@link UserName} accepts; null: a random one
     */
    public AppUser(String email, String passwordHash, String name) {
        this(email, passwordHash);
        if (name != null) {
            this.name = UserNames.normalize(name);
        }
    }

    /** The form emails are stored and looked up in. */
    public static String normalizeEmail(String email) {
        return email.trim().toLowerCase(Locale.ROOT);
    }

    public UUID getId() { return id; }
    public String getEmail() { return email; }
    /** As shown: with dashes. */
    public String getPublicId() { return PublicIds.shown(publicId); }
    public String getName() { return name; }
    public String getPasswordHash() { return passwordHash; }
    public boolean isEnabled() { return enabled; }
    public Instant getCreatedAt() { return createdAt; }

    public int getSessionGeneration() { return sessionGeneration; }

    /**
     * Sets the name the user is shown by.
     *
     * @param name in the form of {@link UserNames#normalize}, and allowed
     */
    void changeName(String name) {
        this.name = name;
    }

    /** Sessions made before no longer sign the user in. */
    public void endSessions() {
        sessionGeneration++;
    }

    /** Sets the password and ends every session. */
    public void resetPassword(String passwordHash) {
        this.passwordHash = passwordHash;
        endSessions();
    }

    /** Whether a session made under this generation still signs the user in. */
    public boolean acceptsSessionOf(int generation) {
        return enabled && generation == sessionGeneration;
    }
}
