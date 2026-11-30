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

    public UserDetailsServiceImpl(
            UserRepository userRepository,
            LoginLockoutService loginLockoutService,
            AuditService auditService
    ) {
        this.userRepository = userRepository;
        this.loginLockoutService = loginLockoutService;
        this.auditService = auditService;
    }

    @Override
    @NonNull
    public UserDetails loadUserByUsername(@NonNull String username)
            throws UsernameNotFoundException {

        // Evaluated before the lookup so locked-vs-unknown usernames behave
        // identically (no existence leak). The lock is surfaced via
        // accountLocked() rather than by throwing here: DaoAuthenticationProvider
        // wraps foreign exceptions into InternalAuthenticationServiceException,
        // which would bypass failure handling and auditing. Its
        // preAuthenticationChecks reject a locked principal before the
        // password is ever compared.
        boolean locked = loginLockoutService.isLocked(username);

        User user = userRepository.findByUsername(username).orElse(null);

        if (user == null) {
            if (locked) {
                // Dummy principal: the only outcome is LockedException.
                auditService.record(
                        AuditService.USER_LOCKED,
                        AuditService.FAILURE,
                        username,
                        null,
                        "Login attempt on locked account (user not found)"
                );
                return org.springframework.security.core.userdetails.User
                        .withUsername(username)
                        .password("{noop}locked-account")
                        .accountLocked(true)
                        .authorities("ROLE_NONE")
                        .build();
            }
            throw new UsernameNotFoundException(
                    "User not found: " + username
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
                    username,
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
