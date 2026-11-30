package com.shemhazaicraft.helloauth.mail;

import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.UUID;

public interface MailOutboxRepository extends JpaRepository<MailOutboxEntry, UUID> {

    Page<MailOutboxEntry> findAllByOrderBySentAtDesc(Pageable pageable);
}
