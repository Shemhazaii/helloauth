package com.shemhazaicraft.helloauth.user;

import com.shemhazaicraft.helloauth.audit.AuditService;
import com.shemhazaicraft.helloauth.security.LoginLockoutService;
import org.jspecify.annotations.NonNull;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.stereotype.Service;

@Service
public class UserDetailsServiceImpl implements UserDetailsService {

    private final UserRepository userRepository;
    private final LoginLockoutService loginLockoutService;
    private final AuditService auditService;
    private final LoginIdentifierResolver loginIdentifierResolver;

    public UserDetailsServiceImpl(
            UserRepository userRepository,
            LoginLockoutService loginLockoutService,
            AuditService auditService,
            LoginIdentifierResolver loginIdentifierResolver
    ) {
        this.userRepository = userRepository;
        this.loginLockoutService = loginLockoutService;
        this.auditService = auditService;
        this.loginIdentifierResolver = loginIdentifierResolver;
    }

    @Override
    @NonNull
    public UserDetails loadUserByUsername(@NonNull String identifier)
            throws UsernameNotFoundException {

        // The submitted identifier may be a username or an email, per the
        // admin-configurable login policy; the resolver is the single place
        // that decides which forms are accepted.
        User user = loginIdentifierResolver.resolveForLogin(identifier).orElse(null);

        // Lockout state and audit subjects are always keyed on the canonical
        // username, so an email-addressed attempt counts against the same
        // per-account budget as a username-addressed one.
        String canonical = user != null
                ? user.getUsername()
                : loginIdentifierResolver.canonicalUsername(identifier);

        // The lock is surfaced via accountLocked() rather than by throwing
        // here: DaoAuthenticationProvider wraps foreign exceptions into
        // InternalAuthenticationServiceException, which would bypass failure
        // handling and auditing. Its preAuthenticationChecks reject a locked
        // principal before the password is ever compared.
        boolean locked = loginLockoutService.isLocked(canonical);

        if (user == null) {
            if (locked) {
                // Dummy principal: the only outcome is LockedException.
                auditService.record(
                        AuditService.USER_LOCKED,
                        AuditService.FAILURE,
                        canonical,
                        null,
                        "Login attempt on locked account (user not found)"
                );
                return org.springframework.security.core.userdetails.User
                        .withUsername(canonical)
                        .password("{noop}locked-account")
                        .accountLocked(true)
                        .authorities("ROLE_NONE")
                        .build();
            }
            throw new UsernameNotFoundException(
                    "User not found: " + identifier
            );
        }

        var authorities = user.getRoles()
                .stream()
                .map(role -> new SimpleGrantedAuthority(
                        "ROLE_" + role.getName()
                ))
                .toList();

        if (locked) {
            auditService.record(
                    AuditService.USER_LOCKED,
                    AuditService.FAILURE,
                    canonical,
                    null,
                    "Login attempt on locked account"
            );
        }

        return org.springframework.security.core.userdetails.User
                .withUsername(user.getUsername())
                .password(user.getPassword())
                .disabled(!user.isEnabled())
                .accountLocked(locked)
                .authorities(authorities)
                .build();
    }
}
