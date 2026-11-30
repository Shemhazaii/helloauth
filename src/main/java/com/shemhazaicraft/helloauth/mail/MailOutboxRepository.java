package com.shemhazaicraft.helloauth.mail;

import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

public interface MailOutboxRepository extends JpaRepository<MailOutboxEntry, UUID> {

    Page<MailOutboxEntry> findAllByOrderBySentAtDesc(Pageable pageable);

    Page<MailOutboxEntry> findByStatusOrderBySentAtDesc(String status, Pageable pageable);

    /** Queue poll: PENDING rows whose backoff window has elapsed. */
    List<MailOutboxEntry> findByStatusAndNextRetryAtLessThanEqualOrderBySentAtAsc(
            String status, Instant now, Pageable pageable);
}
