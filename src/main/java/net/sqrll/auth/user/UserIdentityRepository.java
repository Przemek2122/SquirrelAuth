package net.sqrll.auth.user;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface UserIdentityRepository extends JpaRepository<UserIdentity, UUID> {
    Optional<UserIdentity> findByProviderAndSubject(String provider, String subject);

    Optional<UserIdentity> findByUserIdAndProvider(UUID userId, String provider);

    List<UserIdentity> findByUserId(UUID userId);

    @Transactional
    @Modifying
    @Query("delete from UserIdentity identity where identity.userId = :userId and identity.provider = :provider")
    void deleteByUserIdAndProvider(UUID userId, String provider);
}
