package com.shemhazaicraft.helloauth.storage;

import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties(prefix = "storage")
public record StorageProperties(
        String url,
        // Browser-facing endpoint used to presign download URLs. SigV4 binds
        // to the Host header, so presigning MUST use the exact host the
        // browser will hit. Blank/unset = same as url.
        String publicUrl,
        String accessKey,
        String secretKey,
        String bucketName
) {
    public String effectivePublicUrl() {
        return publicUrl == null || publicUrl.isBlank() ? url : publicUrl;
    }
}
