package net.sqrll.auth.user;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.transaction.annotation.Transactional;

import java.util.Optional;
import java.util.UUID;

/** Emails are stored normalized ({@link AppUser#normalizeEmail}); pass normalized values. */
public interface UserRepository extends JpaRepository<AppUser, UUID> {

    Optional<AppUser> findByEmail(String email);

    boolean existsByEmail(String email);

    /** Ends every session of the user. One statement, so two of these at once both count and no other column is touched. */
    @Modifying
    @Transactional
    @Query("update AppUser u set u.sessionGeneration = u.sessionGeneration + 1 where u.id = :id")
    void endSessions(@Param("id") UUID id);
}
