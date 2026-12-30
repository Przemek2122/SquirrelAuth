package net.sqrll.auth.services;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;
import java.util.UUID;

public interface AppServiceRepository extends JpaRepository<AppService, UUID> {

    List<AppService> findAllByOrderByCreatedAtAsc();

    @Transactional
    @Modifying
    @Query("DELETE FROM AppService s WHERE s.clientId = :clientId")
    int deleteByClientId(String clientId);
}
