package net.sqrll.auth.activity;

import org.springframework.data.domain.Limit;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

public interface SecurityEventRepository extends JpaRepository<SecurityEvent, UUID> {
    // Ordered by time and then id, so events of the same moment have a fixed order and a page ends between two of them
    @Query("select event from SecurityEvent event where event.userId = :userId order by event.createdAt desc, event.id desc")
    List<SecurityEvent> newest(UUID userId, Limit limit);

    @Query("select event from SecurityEvent event where event.userId = :userId and (event.createdAt < :time"
            + " or (event.createdAt = :time and event.id < :id)) order by event.createdAt desc, event.id desc")
    List<SecurityEvent> olderThan(UUID userId, Instant time, UUID id, Limit limit);

    @Transactional
    @Modifying
    @Query("delete from SecurityEvent event where event.createdAt < :before")
    int deleteCreatedBefore(Instant before);
}
