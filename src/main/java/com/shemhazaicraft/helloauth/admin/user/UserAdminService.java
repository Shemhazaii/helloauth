package com.shemhazaicraft.helloauth.admin.user;

import com.shemhazaicraft.helloauth.admin.user.dto.CreateUserRequest;
import com.shemhazaicraft.helloauth.audit.AuditService;

import com.shemhazaicraft.helloauth.admin.user.dto.UpdateUserRequest;
import com.shemhazaicraft.helloauth.admin.user.dto.UserAdminResponse;
import com.shemhazaicraft.helloauth.passwordreset.PasswordResetService;
import com.shemhazaicraft.helloauth.user.Role;
import com.shemhazaicraft.helloauth.user.RoleRepository;
import com.shemhazaicraft.helloauth.user.User;
import com.shemhazaicraft.helloauth.user.UserRepository;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Pageable;
import org.springframework.data.domain.Sort;
import org.springframework.data.jpa.domain.Specification;
import org.springframework.http.HttpStatus;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

import java.util.Locale;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;

@Service
@Transactional(readOnly = true)
public class UserAdminService {

    private static final Set<String> ALLOWED_SORT_FIELDS = Set.of(
            "id",
            "username",
            "email",
            "enabled",
            "createdAt",
            "updatedAt"
    );

    private final UserRepository userRepository;
    private final RoleRepository roleRepository;
    private final PasswordEncoder passwordEncoder;
    private final AuditService auditService;
    private final PasswordResetService passwordResetService;

    public UserAdminService(UserRepository userRepository, RoleRepository roleRepository, PasswordEncoder passwordEncoder, AuditService auditService, PasswordResetService passwordResetService) {
        this.userRepository = userRepository;
        this.roleRepository = roleRepository;
        this.passwordEncoder = passwordEncoder;
        this.auditService = auditService;
        this.passwordResetService = passwordResetService;
    }

    public UserAdminResponse findUserById(UUID id) {
        User user = userRepository.findById(id)
                .orElseThrow(() -> new ResponseStatusException(
                        HttpStatus.NOT_FOUND,
                        "User not found"
                ));

        return toResponse(user);
    }

    public Page<UserAdminResponse> findUsers(
            int page,
            int size,
            String sortBy,
            String direction,
            String search,
            Boolean enabled
    ) {

        if (!ALLOWED_SORT_FIELDS.contains(sortBy)) {
            throw new IllegalArgumentException(
                    "Unsupported sort field: " + sortBy
            );
        }

        Sort.Direction sortDirection;

        try {
            sortDirection = Sort.Direction.fromString(direction);
        } catch (IllegalArgumentException exception) {
            throw new IllegalArgumentException(
                    "Direction must be ASC or DESC"
            );
        }

        Pageable pageable = PageRequest.of(
                page,
                size,
                Sort.by(sortDirection, sortBy)
        );

        Specification<User> specification = Specification
                .where(hasSearch(search))
                .and(hasEnabledStatus(enabled));

        return userRepository.findAll(specification, pageable)
                .map(this::toResponse);
    }



    @Transactional
    public UserAdminResponse updateUser(
            UUID id,
            UpdateUserRequest request,
            String actorSubject
    ) {
        if (request.enabled() == null && request.roles() == null) {
            throw new ResponseStatusException(
                    HttpStatus.BAD_REQUEST,
                    "At least one of 'enabled' or 'roles' must be provided"
            );
        }

        User user = userRepository.findById(id)
                .orElseThrow(() -> new ResponseStatusException(
                        HttpStatus.NOT_FOUND,
                        "User not found"
                ));

        Set<Role> newRoles = null;
        if (request.roles() != null) {
            newRoles = request.roles().stream()
                    .map(roleName -> roleRepository.findByName(roleName)
                            .orElseThrow(() -> new ResponseStatusException(
                                    HttpStatus.BAD_REQUEST,
                                    "Invalid role: " + roleName
                            )))
                    .collect(Collectors.toSet());
        }

        // Self-lockout guard: an admin may not demote or disable their own account.
        if (user.getId().toString().equals(actorSubject)) {
            boolean wouldStayAdmin = (newRoles == null || newRoles.stream()
                    .anyMatch(role -> "ADMIN".equals(role.getName())));
            boolean wouldStayEnabled = request.enabled() == null || request.enabled();

            if (!wouldStayAdmin || !wouldStayEnabled) {
                throw new ResponseStatusException(
                        HttpStatus.BAD_REQUEST,
                        "You cannot remove your own ADMIN role or disable your own account"
                );
            }
        }

        if (request.enabled() != null) {
            user.setEnabled(request.enabled());
        }
        if (newRoles != null) {
            user.setRoles(newRoles);
        }

        User saved = userRepository.saveAndFlush(user);

        String changes = describeUserChanges(request, saved);
        auditService.record(
                AuditService.USER_UPDATED,
                AuditService.SUCCESS,
                saved.getUsername(),
                null,
                changes
        );

        return toResponse(saved);
    }

    @Transactional
    public UserAdminResponse createUser(CreateUserRequest request) {
        if (userRepository.existsByUsername(request.username())) {
            throw new ResponseStatusException(
                    HttpStatus.CONFLICT,
                    "Username already exists"
            );
        }

        // Stored lowercase so email login/reset lookups always match.
        String email = request.email() == null
                ? null
                : request.email().trim().toLowerCase(java.util.Locale.ROOT);

        if (userRepository.existsByEmail(email)) {
            throw new ResponseStatusException(
                    HttpStatus.CONFLICT,
                    "Email already exists"
            );
        }

        Set<String> requestedRoles = request.roles() == null || request.roles().isEmpty()
                ? Set.of("USER")
                : request.roles();

        Set<Role> roles = requestedRoles.stream()
                .map(roleName -> roleRepository.findByName(roleName)
                        .orElseThrow(() -> new ResponseStatusException(
                                HttpStatus.BAD_REQUEST,
                                "Invalid role: " + roleName
                        )))
                .collect(Collectors.toSet());

        boolean invite = request.password() == null || request.password().isBlank();

        User user = new User();
        user.setUsername(request.username());
        user.setEmail(email);
        // Invite flow: the placeholder is random and never shared; the user
        // picks the real password through the emailed set-password link.
        user.setPassword(passwordEncoder.encode(
                invite ? java.util.UUID.randomUUID().toString() : request.password()));
        user.setEnabled(true);
        user.setRoles(roles);

        User savedUser = userRepository.saveAndFlush(user);

        auditService.record(
                AuditService.USER_CREATED,
                AuditService.SUCCESS,
                savedUser.getUsername(),
                null,
                "roles=" + String.join(",", savedUser.getRoles().stream()
                        .map(Role::getName).sorted().toList())
                        + (invite ? "; invited via email" : "")
        );

        if (invite) {
            passwordResetService.inviteUser(savedUser);
        }

        return toResponse(savedUser);
    }

    /** Re-send the set-password invite email for an existing user. */
    @Transactional
    public void resendInvite(UUID id) {
        User user = userRepository.findById(id)
                .orElseThrow(() -> new ResponseStatusException(
                        HttpStatus.NOT_FOUND,
                        "User not found"
                ));

        passwordResetService.inviteUser(user);
    }

    private String describeUserChanges(UpdateUserRequest request, User saved) {
        StringBuilder changes = new StringBuilder();
        if (request.enabled() != null) {
            changes.append("enabled=").append(request.enabled());
        }
        if (request.roles() != null) {
            if (!changes.isEmpty()) {
                changes.append(' ');
            }
            changes.append("roles=")
                    .append(String.join(",", saved.getRoles().stream()
                            .map(Role::getName).sorted().toList()));
        }
        return changes.toString();
    }


    private Specification<User> hasSearch(String search) {

        return (root, query, criteriaBuilder) -> {

            if (search == null || search.isBlank()) {
                return criteriaBuilder.conjunction();
            }

            String keyword = "%"
                    + search.trim().toLowerCase(Locale.ROOT)
                    + "%";

            return criteriaBuilder.or(
                    criteriaBuilder.like(
                            criteriaBuilder.lower(root.get("username")),
                            keyword
                    ),
                    criteriaBuilder.like(
                            criteriaBuilder.lower(root.get("email")),
                            keyword
                    )
            );
        };
    }

    private Specification<User> hasEnabledStatus(Boolean enabled) {

        return (root, query, criteriaBuilder) -> {

            if (enabled == null) {
                return criteriaBuilder.conjunction();
            }

            return criteriaBuilder.equal(
                    root.get("enabled"),
                    enabled
            );
        };
    }

    private UserAdminResponse toResponse(User user) {

        Set<String> roles = user.getRoles()
                .stream()
                .map(Role::getName)
                .collect(java.util.stream.Collectors.toSet());

        return new UserAdminResponse(
                user.getId(),
                user.getUsername(),
                user.getEmail(),
                user.isEnabled(),
                roles,
                user.getPicture(),
                user.getCreatedAt(),
                user.getUpdatedAt()
        );
    }
}