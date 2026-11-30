
package com.shemhazaicraft.helloauth.account;

import com.shemhazaicraft.helloauth.account.dto.AccountProfileResponse;
import com.shemhazaicraft.helloauth.account.dto.UpdateAccountProfileRequest;
import com.shemhazaicraft.helloauth.admin.user.dto.ProfilePictureResponse;
import com.shemhazaicraft.helloauth.storage.ProfilePictureService;
import com.shemhazaicraft.helloauth.user.User;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestPart;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;

@RestController
@RequestMapping("/api/v1/account/profile")
public class AccountProfileController {

    private final AccountService accountService;
    private final ProfilePictureService profilePictureService;
    private final AccountPrincipalResolver principalResolver;

    public AccountProfileController(
            AccountService accountService,
            ProfilePictureService profilePictureService,
            AccountPrincipalResolver principalResolver
    ) {
        this.accountService = accountService;
        this.profilePictureService = profilePictureService;
        this.principalResolver = principalResolver;
    }

    @GetMapping
    public AccountProfileResponse profile(@AuthenticationPrincipal Jwt jwt) {
        User user = principalResolver.resolve(jwt);
        return accountService.profile(user);
    }

    @PatchMapping(consumes = MediaType.APPLICATION_JSON_VALUE)
    public AccountProfileResponse updateProfile(
            @AuthenticationPrincipal Jwt jwt,
            @RequestBody UpdateAccountProfileRequest request
    ) {
        User user = principalResolver.resolve(jwt);
        return accountService.updateProfile(user, request);
    }

    @PostMapping(consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    public ProfilePictureResponse uploadPicture(
            @AuthenticationPrincipal Jwt jwt,
            @RequestPart("file") MultipartFile file
    ) {
        User user = principalResolver.resolve(jwt);
        return profilePictureService.upload(user, file);
    }

    @DeleteMapping("/picture")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void deletePicture(@AuthenticationPrincipal Jwt jwt) {
        User user = principalResolver.resolve(jwt);
        profilePictureService.delete(user);
    }
}
