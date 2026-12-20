
package com.shemhazaicraft.helloauth.configs;

import com.shemhazaicraft.helloauth.configs.AlertProperties;
import com.shemhazaicraft.helloauth.configs.MfaProperties;
import com.shemhazaicraft.helloauth.mfa.MfaAuthenticationFilter;
import com.shemhazaicraft.helloauth.mfa.MfaAuthenticationProvider;
import com.shemhazaicraft.helloauth.mfa.MfaDeviceRepository;
import com.shemhazaicraft.helloauth.mfa.MfaAwareAuthenticationSuccessHandler;
import com.shemhazaicraft.helloauth.mfa.MfaPushService;
import com.shemhazaicraft.helloauth.mfa.MfaSecretCipher;
import com.shemhazaicraft.helloauth.mfa.MfaSecretRepository;
import com.shemhazaicraft.helloauth.mfa.TrustedDeviceService;
import com.shemhazaicraft.helloauth.mfa.MfaService;
import com.shemhazaicraft.helloauth.mfa.TrustedDeviceCookieService;
import com.shemhazaicraft.helloauth.audit.AuditService;
import com.shemhazaicraft.helloauth.user.UserRepository;
import com.shemhazaicraft.helloauth.security.LoginLockoutProperties;
import com.shemhazaicraft.helloauth.security.LoginThrottleFilter;
import com.shemhazaicraft.helloauth.webauthn.WebAuthnConfig;
import com.shemhazaicraft.helloauth.configs.WebAuthnProperties;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpMethod;
import org.springframework.http.converter.json.JacksonJsonHttpMessageConverter;
import org.springframework.security.authentication.DisabledException;
import org.springframework.security.authentication.LockedException;
import org.springframework.security.authentication.ProviderManager;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationConverter;
import org.springframework.security.oauth2.server.resource.authentication.JwtGrantedAuthoritiesConverter;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.SavedRequestAwareAuthenticationSuccessHandler;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.security.web.authentication.WebAuthenticationDetailsSource;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.security.web.csrf.CookieCsrfTokenRepository;
import org.springframework.security.web.savedrequest.HttpSessionRequestCache;
import org.springframework.security.web.savedrequest.SavedRequest;
import org.springframework.security.web.webauthn.authentication.PublicKeyCredentialRequestOptionsFilter;
import org.springframework.security.web.webauthn.authentication.HttpSessionPublicKeyCredentialRequestOptionsRepository;
import org.springframework.security.web.webauthn.authentication.WebAuthnAuthenticationFilter;
import org.springframework.security.web.webauthn.authentication.WebAuthnAuthenticationProvider;
import org.springframework.security.web.webauthn.management.WebAuthnRelyingPartyOperations;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.CorsConfigurationSource;
import org.springframework.web.cors.UrlBasedCorsConfigurationSource;

import java.util.List;

@Configuration
@EnableConfigurationProperties({LoginLockoutProperties.class, AlertProperties.class, MfaProperties.class, CorsProperties.class, WebAuthnProperties.class})
public class SecurityConfig {

    /**
     * Admin API - JWT Resource Server
     */
    @Bean
    @Order(2)
    public SecurityFilterChain adminApiSecurityFilterChain(
            HttpSecurity http
    ) throws Exception {

        JwtGrantedAuthoritiesConverter authoritiesConverter =
                new JwtGrantedAuthoritiesConverter();

        authoritiesConverter.setAuthoritiesClaimName("roles");
        authoritiesConverter.setAuthorityPrefix("ROLE_");

        JwtAuthenticationConverter authenticationConverter =
                new JwtAuthenticationConverter();

        authenticationConverter.setJwtGrantedAuthoritiesConverter(
                authoritiesConverter
        );

        http
                .securityMatcher("/api/v1/admin/**")
                .cors(Customizer.withDefaults())
                .csrf(AbstractHttpConfigurer::disable)
                .sessionManagement(session ->
                        session.sessionCreationPolicy(
                                SessionCreationPolicy.STATELESS
                        )
                )
                .authorizeHttpRequests(authorize ->
                        authorize
                                .anyRequest()
                                .hasRole("ADMIN")
                )
                .oauth2ResourceServer(oauth2 ->
                        oauth2.jwt(jwt ->
                                jwt.jwtAuthenticationConverter(
                                        authenticationConverter
                                )
                        )
                );

        return http.build();
    }

    @Bean
    @Order(3)
    public SecurityFilterChain mfaApiSecurityFilterChain(HttpSecurity http) throws Exception {
        // Device + push-challenge APIs: JWT resource server. Pairing
        // redemption is the one public entry (the code is the credential).
        http.securityMatcher("/api/v1/mfa/**")
                .cors(Customizer.withDefaults())
                .csrf(AbstractHttpConfigurer::disable)
                .sessionManagement(session ->
                        session.sessionCreationPolicy(
                                SessionCreationPolicy.STATELESS
                        )
                )
                .authorizeHttpRequests(authorize -> authorize
                        .requestMatchers(HttpMethod.POST, "/api/v1/mfa/pairing/redeem")
                        .permitAll()
                        .anyRequest().authenticated())
                .oauth2ResourceServer(oauth2 ->
                        oauth2.jwt(Customizer.withDefaults())
                );

        return http.build();
    }

    @Bean
    @Order(4)
    public SecurityFilterChain accountApiSecurityFilterChain(HttpSecurity http) throws Exception {
        http.securityMatcher("/api/v1/account/**")
                .cors(Customizer.withDefaults())
                .csrf(AbstractHttpConfigurer::disable)
                .sessionManagement(session ->
                        session.sessionCreationPolicy(SessionCreationPolicy.STATELESS)
                )
                .authorizeHttpRequests(authorize ->
                        authorize.anyRequest().authenticated()
                )
                .oauth2ResourceServer(oauth2 ->
                        oauth2.jwt(Customizer.withDefaults())
                );

        return http.build();
    }

    /**
     * Default Web Security
     */
    @Bean
    @Order(5)
    public SecurityFilterChain defaultSecurityFilterChain(
            HttpSecurity http,
            LoginThrottleFilter loginThrottleFilter,
            MfaAuthenticationFilter mfaAuthenticationFilter,
            MfaAwareAuthenticationSuccessHandler mfaSuccessHandler,
            PublicKeyCredentialRequestOptionsFilter webAuthnOptionsFilter,
            WebAuthnAuthenticationFilter webAuthnAuthenticationFilter
    ) throws Exception {

        CookieCsrfTokenRepository csrfRepository =
                CookieCsrfTokenRepository.withHttpOnlyFalse();

        http
                .cors(Customizer.withDefaults())
                // Deterministic session-backed context storage: the MFA
                // success handler clears it to downgrade a password-only
                // session to "pending challenge".
                .securityContext(sc ->
                        sc.securityContextRepository(new HttpSessionSecurityContextRepository()))
                .authorizeHttpRequests(authorize ->
                        authorize
                                .requestMatchers("/login", "/mfa", "/mfa/status", "/logout-federated", "/api/csrf",
                                        // Issuer root redirects to the web
                                        // login page (exact "/" only;
                                        // everything else stays authenticated).
                                        "/",
                                        "/api/v1/public/**", "/error",
                                        // Passkey ceremony entry point: options
                                        // are issued anonymously (usernameless
                                        // login); the POST lands on
                                        // /login/webauthn below.
                                        "/webauthn/authenticate/options",
                                        // Probe endpoints: status only,
                                        // component details stay gated.
                                        "/actuator/health", "/actuator/health/**",
                                        // OpenAPI surface (disabled entirely in
                                        // prod unless DOCS_ENABLED=true).
                                        "/api-docs/**", "/swagger-ui/**", "/swagger-ui.html")
                                .permitAll()
                                .anyRequest()
                                .authenticated()
                )
                .csrf(csrf ->
                        csrf.csrfTokenRepository(csrfRepository)
                )
                .formLogin(form ->
                        form
                                .loginPage("/login")
                                .loginProcessingUrl("/login")
                                // Enrolled users are bounced to the web /mfa
                                // page (pending marker in the session) before
                                // the session is considered authenticated.
                                .successHandler(mfaSuccessHandler)
                                // Locked accounts and unverified sign-ups get
                                // their own error params so the web login page
                                // can explain the state; everything else keeps
                                // the generic ?error.
                                .failureHandler((request, response, exception) ->
                                        response.sendRedirect(
                                                exception instanceof LockedException
                                                        ? "/login?error=locked"
                                                        : exception instanceof DisabledException
                                                        ? "/login?error=unverified"
                                                        : "/login?error"))
                                .permitAll()
                )
                .addFilterBefore(
                        loginThrottleFilter,
                        UsernamePasswordAuthenticationFilter.class
                )
                .addFilterAfter(
                        mfaAuthenticationFilter,
                        UsernamePasswordAuthenticationFilter.class
                )
                // Passkey login: options issued over GET, assertion POSTed to
                // /login/webauthn (the filter's default matcher).
                .addFilterBefore(
                        webAuthnOptionsFilter,
                        UsernamePasswordAuthenticationFilter.class
                )
                .addFilterAfter(
                        webAuthnAuthenticationFilter,
                        UsernamePasswordAuthenticationFilter.class
                );

        return http.build();
    }

    @Bean
    public MfaAuthenticationFilter mfaAuthenticationFilter(
            UserRepository userRepository,
            MfaService mfaService,
            MfaSecretRepository mfaSecretRepository,
            MfaSecretCipher mfaSecretCipher,
            MfaPushService mfaPushService,
            MfaProperties mfaProperties,
            AuditService auditService,
            TrustedDeviceCookieService trustedCookies,
            TrustedDeviceService trustedDevices,
            MfaDeviceRepository mfaDeviceRepository,
            @Value("${helloauth.web-home-url:/}") String webHomeUrl
    ) {
        // Dedicated ProviderManager: keeping MfaAuthenticationProvider out of
        // the global one so form login's dao auth stays intact.
        ProviderManager mfaManager =
                new ProviderManager(new MfaAuthenticationProvider(
                        userRepository, mfaService, mfaSecretRepository, mfaSecretCipher,
                        mfaPushService, mfaDeviceRepository));
        MfaAuthenticationFilter filter = new MfaAuthenticationFilter(
                mfaManager, mfaProperties, auditService, trustedCookies,
                trustedDevices, userRepository);
        // Raw-registered filters get no shared-object wiring: set the pieces
        // the configurer would normally provide.
        filter.setSecurityContextRepository(new HttpSessionSecurityContextRepository());
        SavedRequestAwareAuthenticationSuccessHandler mfaSuccess =
                new SavedRequestAwareAuthenticationSuccessHandler();
        // Same dead-end guard as the form-login handler: a passed MFA
        // challenge on a direct sign-in has no saved request to replay.
        mfaSuccess.setDefaultTargetUrl(webHomeUrl);
        filter.setAuthenticationSuccessHandler(mfaSuccess);
        // Required: SAS reads WebAuthenticationDetails (session id + auth time)
        // from the Authentication when minting tokens; null details blow up
        // the token generator ("authenticationTime cannot be null").
        filter.setAuthenticationDetailsSource(
                new org.springframework.security.web.authentication.WebAuthenticationDetailsSource());
        return filter;
    }

    @Bean
    public PublicKeyCredentialRequestOptionsFilter webAuthnRequestOptionsFilter(
            WebAuthnRelyingPartyOperations relyingPartyOperations
    ) {
        PublicKeyCredentialRequestOptionsFilter filter =
                new PublicKeyCredentialRequestOptionsFilter(relyingPartyOperations);
        // Default matcher is POST; the ceremony only needs an anonymous GET.
        filter.setRequestMatcher(PathPatternRequestMatcher.withDefaults()
                .matcher(HttpMethod.GET, "/webauthn/authenticate/options"));
        filter.setRequestOptionsRepository(
                new HttpSessionPublicKeyCredentialRequestOptionsRepository());
        filter.setConverter(webAuthnJsonConverter());
        return filter;
    }

    @Bean
    public WebAuthnAuthenticationFilter webAuthnAuthenticationFilter(
            WebAuthnRelyingPartyOperations relyingPartyOperations,
            UserDetailsService userDetailsService,
            @Value("${helloauth.web-home-url:/}") String webHomeUrl
    ) {
        // Same isolation as the MFA filter: passkey auth never shares the
        // global provider manager.
        ProviderManager webAuthnManager = new ProviderManager(
                new WebAuthnAuthenticationProvider(relyingPartyOperations, userDetailsService));
        WebAuthnAuthenticationFilter filter = new WebAuthnAuthenticationFilter();
        filter.setAuthenticationManager(webAuthnManager);
        filter.setRequestOptionsRepository(
                new HttpSessionPublicKeyCredentialRequestOptionsRepository());
        filter.setConverter(webAuthnJsonConverter());
        HttpSessionSecurityContextRepository contextRepository =
                new HttpSessionSecurityContextRepository();
        filter.setSecurityContextRepository(contextRepository);
        filter.setAuthenticationSuccessHandler((request, response, authentication) -> {
            // Raw filter: AbstractAuthenticationProcessingFilter keeps
            // requireExplicitSave=true, so persist the session ourselves.
            if (request.getSession(false) != null) {
                // Session was created by the anonymous options GET — rotate
                // the id on login like the form-login filter does.
                request.changeSessionId();
            }
            SecurityContext context = SecurityContextHolder.createEmptyContext();
            context.setAuthentication(authentication);
            contextRepository.saveContext(context, request, response);

            String target = webHomeUrl;
            SavedRequest savedRequest =
                    new HttpSessionRequestCache().getRequest(request, response);
            if (savedRequest != null) {
                target = savedRequest.getRedirectUrl();
            }
            // JSON instead of a 302: the assertion POST arrives via fetch
            // (JSON body), which cannot walk the cross-origin redirect chain
            // natively — the browser does, using this target.
            response.setStatus(HttpServletResponse.SC_OK);
            response.setContentType("application/json");
            response.getWriter().write("{\"redirect\":\""
                    + target.replace("\\", "\\\\").replace("\"", "\\\"") + "\"}");
        });
        filter.setAuthenticationFailureHandler((request, response, exception) ->
                response.sendRedirect("/login?error=passkey"));
        filter.setAuthenticationDetailsSource(new WebAuthenticationDetailsSource());
        return filter;
    }

    private static JacksonJsonHttpMessageConverter webAuthnJsonConverter() {
        return new JacksonJsonHttpMessageConverter(WebAuthnConfig.webAuthnJsonMapper());
    }

    @Bean
    public PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder();
    }

    @Bean
    public CorsConfigurationSource corsConfigurationSource(CorsProperties corsProperties) {

        CorsConfiguration configuration =
                new CorsConfiguration();

        configuration.setAllowedOrigins(corsProperties.allowedOrigins());

        configuration.setAllowedMethods(
                List.of(
                        "GET",
                        "POST",
                        "PUT",
                        "PATCH",
                        "DELETE",
                        "OPTIONS"
                )
        );

        configuration.setAllowedHeaders(
                List.of(
                        "Authorization",
                        "Content-Type",
                        "X-XSRF-TOKEN"
                )
        );

        configuration.setAllowCredentials(true);

        UrlBasedCorsConfigurationSource source =
                new UrlBasedCorsConfigurationSource();

        source.registerCorsConfiguration(
                "/**",
                configuration
        );

        return source;
    }
}
