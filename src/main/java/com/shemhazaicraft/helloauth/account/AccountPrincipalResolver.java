package com.shemhazaicraft.helloauth.account;

import com.shemhazaicraft.helloauth.user.User;
import com.shemhazaicraft.helloauth.user.UserRepository;
import org.springframework.http.HttpStatus;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ResponseStatusException;

import java.util.UUID;

@Component
public class AccountPrincipalResolver {

    private final UserRepository userRepository;

    public AccountPrincipalResolver(UserRepository userRepository) {
        this.userRepository = userRepository;
    }

    public User resolve(Jwt jwt) {
        try {
            UUID userId = UUID.fromString(jwt.getSubject());

            return userRepository.findById(userId)
                    .orElseThrow(() -> new ResponseStatusException(
                            HttpStatus.NOT_FOUND,
                            "User not found"
                    ));
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(
                    HttpStatus.UNAUTHORIZED,
                    "Invalid user identity"
            );
        }
    }
}
