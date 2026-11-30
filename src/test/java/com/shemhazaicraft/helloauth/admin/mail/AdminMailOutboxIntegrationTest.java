package com.shemhazaicraft.helloauth.admin.mail;

import tools.jackson.databind.ObjectMapper;
import com.shemhazaicraft.helloauth.mail.MailOutboxEntry;
import com.shemhazaicraft.helloauth.mail.MailOutboxRepository;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.RequestPostProcessor;

import java.time.Instant;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.jwt;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Delivery-state visibility + manual re-queue on the admin outbox API.
 * Runs in the default (outbox) profile: rows stay PENDING until drained.
 */
@SpringBootTest
@AutoConfigureMockMvc
class AdminMailOutboxIntegrationTest {

    @Autowired private MockMvc mockMvc;
    @Autowired private MailOutboxRepository repository;
    @Autowired private ObjectMapper objectMapper;

    private static RequestPostProcessor adminJwt() {
        return jwt().jwt(jwt -> jwt.claim("sub", "admin"))
                .authorities(new SimpleGrantedAuthority("ROLE_ADMIN"),
                        new SimpleGrantedAuthority("ROLE_USER"));
    }

    private MailOutboxEntry seed(String status) {
        String suffix = "outbox-it-" + System.nanoTime();
        MailOutboxEntry entry = new MailOutboxEntry();
        entry.setRecipient(suffix + "@example.com");
        entry.setSubject("subject " + suffix);
        entry.setBody("body " + suffix);
        entry.setStatus(status);
        entry.setNextRetryAt(Instant.now());
        if (MailOutboxEntry.STATUS_FAILED.equals(status)) {
            entry.setAttempts(5);
            entry.setLastError("smtp exploded");
        }
        return repository.saveAndFlush(entry);
    }

    @Test
    @SuppressWarnings("unchecked")
    void listExposesDeliveryStateFieldsAndStatusFilter() throws Exception {
        MailOutboxEntry entry = seed(MailOutboxEntry.STATUS_FAILED);

        String body = mockMvc.perform(get("/api/v1/admin/outbox")
                        .param("status", "failed")
                        .param("size", "100")
                        .with(adminJwt()))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();

        List<Map<String, Object>> content =
                ((Map<String, Object>) objectMapper.readValue(body, Map.class))
                        .get("content") instanceof List<?> rows
                        ? (List<Map<String, Object>>) rows : List.of();

        Map<String, Object> row = content.stream()
                .filter(r -> entry.getId().toString().equals(r.get("id")))
                .findFirst().orElseThrow();

        assertThat(row).containsEntry("status", "FAILED")
                .containsEntry("attempts", 5)
                .containsEntry("lastError", "smtp exploded");

        // The filter must exclude PENDING rows.
        assertThat(content).allSatisfy(r ->
                assertThat(r.get("status")).isEqualTo("FAILED"));
    }

    @Test
    void invalidStatusFilterIsRejected() throws Exception {
        mockMvc.perform(get("/api/v1/admin/outbox")
                        .param("status", "bogus")
                        .with(adminJwt()))
                .andExpect(status().isBadRequest());
    }

    @Test
    void failedEntryCanBeRequeued() throws Exception {
        MailOutboxEntry entry = seed(MailOutboxEntry.STATUS_FAILED);

        mockMvc.perform(post("/api/v1/admin/outbox/" + entry.getId() + "/retry")
                        .with(adminJwt())
                        .with(csrf()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("PENDING"))
                .andExpect(jsonPath("$.attempts").value(0));

        MailOutboxEntry after = repository.findById(entry.getId()).orElseThrow();
        assertThat(after.getStatus()).isEqualTo(MailOutboxEntry.STATUS_PENDING);
        assertThat(after.getAttempts()).isZero();
        assertThat(after.getLastError()).isNull();
    }

    @Test
    void alreadyPendingEntryCannotBeRetried() throws Exception {
        MailOutboxEntry entry = seed(MailOutboxEntry.STATUS_PENDING);

        mockMvc.perform(post("/api/v1/admin/outbox/" + entry.getId() + "/retry")
                        .with(adminJwt())
                        .with(csrf()))
                .andExpect(status().isBadRequest());
    }

    @Test
    void retryRequiresAdmin() throws Exception {
        MailOutboxEntry entry = seed(MailOutboxEntry.STATUS_FAILED);

        mockMvc.perform(post("/api/v1/admin/outbox/" + entry.getId() + "/retry")
                        .with(csrf()))
                .andExpect(status().isUnauthorized());
    }
}
