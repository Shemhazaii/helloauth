package com.shemhazaicraft.helloauth.audit;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.RequestPostProcessor;

import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.hasItems;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.jwt;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
class AuditIntegrationTest {

    @Autowired
    private MockMvc mockMvc;

    private RequestPostProcessor adminJwt() {
        return jwt().jwt(jwt -> jwt.claim("sub", "admin-e2e")
                        .claim("username", "admin-e2e"))
                .authorities(new SimpleGrantedAuthority("ROLE_ADMIN"),
                        new SimpleGrantedAuthority("ROLE_USER"));
    }

    @Test
    void anonymousAndNonAdminAreRejected() throws Exception {
        mockMvc.perform(get("/api/v1/admin/audit"))
                .andExpect(status().isUnauthorized());

        mockMvc.perform(get("/api/v1/admin/audit")
                        .with(jwt().jwt(jwt -> jwt.claim("sub", "someone"))
                                .authorities(new SimpleGrantedAuthority("ROLE_USER"))))
                .andExpect(status().isForbidden());
    }

    @Test
    void badFormLoginIsRecordedAsLoginFailure() throws Exception {
        // Unique subject and source IP per run: the dev database is shared
        // across suite runs, and leftover failures could trip the
        // lockout/throttle policies for this test's own rows.
        String subject = "e2e-audit-" + System.nanoTime();

        mockMvc.perform(post("/login")
                        .param("username", subject)
                        .param("password", "definitely-wrong")
                        .header("User-Agent", "e2e-audit-agent/1.0")
                        .header("X-Forwarded-For", "10.99.1." + (System.nanoTime() % 200))
                        .with(org.springframework.security.test.web.servlet.request
                                .SecurityMockMvcRequestPostProcessors.csrf()))
                .andExpect(status().is3xxRedirection())
                .andExpect(redirectedUrl("/login?error"));

        mockMvc.perform(get("/api/v1/admin/audit?size=50").with(adminJwt()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.content[0].id").isNumber())
                .andExpect(jsonPath("$.content[?(@.subject == '" + subject + "'"
                                + " && @.eventType == 'LOGIN_FAILURE'"
                                + " && @.outcome == 'FAILURE')]").exists())
                .andExpect(jsonPath("$.content[?(@.subject == '" + subject + "'"
                                + " && @.eventType == 'LOGIN_FAILURE')].detail")
                        .value(hasItems(containsString("BadCredentials"))))
                .andExpect(jsonPath("$.content[?(@.subject == '" + subject + "'"
                                + " && @.eventType == 'LOGIN_FAILURE')].userAgent")
                        .value(hasItems("e2e-audit-agent/1.0")));
    }
}
