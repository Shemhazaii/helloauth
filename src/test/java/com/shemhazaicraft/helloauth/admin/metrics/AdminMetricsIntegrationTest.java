package com.shemhazaicraft.helloauth.admin.metrics;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.RequestPostProcessor;

import static org.hamcrest.Matchers.greaterThanOrEqualTo;
import static org.hamcrest.Matchers.hasSize;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.jwt;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
class AdminMetricsIntegrationTest {

    @Autowired
    private MockMvc mockMvc;

    private RequestPostProcessor adminJwt() {
        return jwt().jwt(jwt -> jwt.claim("sub", "admin-e2e"))
                .authorities(new SimpleGrantedAuthority("ROLE_ADMIN"),
                        new SimpleGrantedAuthority("ROLE_USER"));
    }

    @Test
    void anonymousAndNonAdminAreRejected() throws Exception {
        mockMvc.perform(get("/api/v1/admin/metrics/overview"))
                .andExpect(status().isUnauthorized());

        mockMvc.perform(get("/api/v1/admin/metrics/overview")
                        .with(jwt().jwt(jwt -> jwt.claim("sub", "someone"))
                                .authorities(new SimpleGrantedAuthority("ROLE_USER"))))
                .andExpect(status().isForbidden());
    }

    @Test
    void overviewReturnsZeroFilledSeries() throws Exception {
        // dev DataInitializer guarantees at least the seeded admin user
        mockMvc.perform(get("/api/v1/admin/metrics/overview")
                        .with(adminJwt()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalUsers").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.activeUsers").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.totalClients").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.totalScopes").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.activeSessions").value(greaterThanOrEqualTo(0)))
                .andExpect(jsonPath("$.activeUsersLast24h").value(greaterThanOrEqualTo(0)))
                .andExpect(jsonPath("$.loginsFailedLast24h").value(greaterThanOrEqualTo(0)))
                .andExpect(jsonPath("$.loginsPerDay", hasSize(30)))
                .andExpect(jsonPath("$.loginsPerDay[29].date").exists())
                .andExpect(jsonPath("$.loginsPerDay[29].count").isNumber())
                .andExpect(jsonPath("$.newUsersPerMonth", hasSize(12)))
                .andExpect(jsonPath("$.newUsersPerMonth[11].month").exists())
                .andExpect(jsonPath("$.topClients").isArray());
    }
}
