package com.shemhazaicraft.helloauth.admin.audit;

import com.shemhazaicraft.helloauth.admin.audit.dto.AuditEntryResponse;
import com.shemhazaicraft.helloauth.audit.AuditLogRepository;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * Read-only audit trail for admins. Newest first.
 */
@RestController
@RequestMapping("/api/v1/admin/audit")
public class AdminAuditController {

    private final AuditLogRepository auditLogRepository;

    public AdminAuditController(AuditLogRepository auditLogRepository) {
        this.auditLogRepository = auditLogRepository;
    }

    @GetMapping
    public Page<AuditEntryResponse> getEntries(
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "25") int size
    ) {
        return auditLogRepository
                .findAllByOrderByIdDesc(
                        PageRequest.of(page, Math.min(size, 100)))
                .map(AuditEntryResponse::from);
    }
}
