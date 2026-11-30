package com.shemhazaicraft.helloauth.audit;

import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

import java.time.Instant;
import java.util.List;

@Repository
public interface AuditLogRepository extends JpaRepository<AuditLogEntry, Long> {

    Page<AuditLogEntry> findAllByOrderByIdDesc(Pageable pageable);

    long countByEventTypeAndOccurredAtAfter(String eventType, Instant since);

    long countByEventTypeAndDetailNotAndSubjectAndOccurredAtAfter(
            String eventType, String detail, String subject, Instant since);

    long countByEventTypeAndDetailNotAndIpAndOccurredAtAfter(
            String eventType, String detail, String ip, Instant since);

    /** Subjects whose failure count inside the window reached the lock threshold. */
    @Query("""
            select e.subject as username,
                   count(e.id) as failedAttempts,
                   max(e.occurredAt) as lastFailureAt
            from AuditLogEntry e
            where e.eventType = :eventType
              and e.detail <> :excludeDetail
              and e.subject is not null
              and e.occurredAt > :since
            group by e.subject
            having count(e.id) >= :minAttempts
            order by max(e.occurredAt) desc
            """)
    List<LockedAccountRow> findLockedAccounts(
            @Param("eventType") String eventType,
            @Param("excludeDetail") String excludeDetail,
            @Param("since") Instant since,
            @Param("minAttempts") long minAttempts);

    interface LockedAccountRow {
        String getUsername();
        long getFailedAttempts();
        Instant getLastFailureAt();
    }
}
