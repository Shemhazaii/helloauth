package com.shemhazaicraft.helloauth.web;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.RequestPostProcessor;

import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.jwt;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
class ProblemDetailContractIntegrationTest {

    @Autowired
    private MockMvc mockMvc;

    private RequestPostProcessor adminJwt() {
        return jwt().jwt(jwt -> jwt.claim("sub", "admin-e2e"))
                .authorities(new SimpleGrantedAuthority("ROLE_ADMIN"),
                        new SimpleGrantedAuthority("ROLE_USER"));
    }

    // IllegalArgumentException from a controller: previously 500, now a 400 problem.
    @Test
    void badPagingInputBecomesProblemDetail400() throws Exception {
        mockMvc.perform(get("/api/v1/admin/outbox?page=-1").with(adminJwt()))
                .andExpect(status().isBadRequest())
                .andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON))
                .andExpect(jsonPath("$.status").value(400))
                .andExpect(jsonPath("$.title").value("Bad Request"))
                .andExpect(jsonPath("$.detail").value("Page must not be negative"));
    }

    @Test
    void badPageSizeBecomesProblemDetail400() throws Exception {
        mockMvc.perform(get("/api/v1/admin/outbox?size=0").with(adminJwt()))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.detail").value("Size must be between 1 and 100"));
    }

    // The advice must not disturb existing contracts: validation on
    // registration already produced field-error 4xx responses.
    @Test
    void frameworkHandledErrorsKeepTheirShape() throws Exception {
        // Unknown admin user id -> the service raises ResponseStatusException(404)
        mockMvc.perform(get("/api/v1/admin/users/00000000-0000-0000-0000-000000000000").with(adminJwt()))
                .andExpect(status().isNotFound())
                .andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON));
    }
}
