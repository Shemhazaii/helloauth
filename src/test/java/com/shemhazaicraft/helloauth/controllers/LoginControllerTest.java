package com.shemhazaicraft.helloauth.controllers;

import org.junit.jupiter.api.Test;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Standalone (no Spring context) contract for the issuer-host front door:
 * "/" and "/login" bounce to the configured web login page; unknown paths
 * must not accidentally resolve to the redirect handler.
 */
class LoginControllerTest {

    private final MockMvc mvc = MockMvcBuilders
            .standaloneSetup(new LoginController("https://login.example.test/login"))
            .build();

    @Test
    void rootRedirectsToWebLoginPage() throws Exception {
        mvc.perform(get("/"))
                .andExpect(status().is3xxRedirection())
                .andExpect(redirectedUrl("https://login.example.test/login"));
    }

    @Test
    void loginWithoutErrorRedirectsClean() throws Exception {
        mvc.perform(get("/login"))
                .andExpect(status().is3xxRedirection())
                .andExpect(redirectedUrl("https://login.example.test/login"));
    }

    @Test
    void loginCarriesErrorMarker() throws Exception {
        mvc.perform(get("/login").param("error", "locked"))
                .andExpect(status().is3xxRedirection())
                .andExpect(redirectedUrl("https://login.example.test/login?error=locked"));
    }
}
