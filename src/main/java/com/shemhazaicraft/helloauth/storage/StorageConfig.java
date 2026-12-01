package com.shemhazaicraft.helloauth.storage;

import io.minio.MinioClient;
import lombok.extern.slf4j.Slf4j;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@Slf4j
@Configuration
@EnableConfigurationProperties(StorageProperties.class)
public class StorageConfig {

    @Bean
    public MinioClient storageClient(StorageProperties properties) {
        return MinioClient.builder()
                .endpoint(properties.url())
                .credentials(
                        properties.accessKey(),
                        properties.secretKey()
                )
                .build();
    }

    // Presigning must sign against the host the browser will call; the
    // in-cluster endpoint is unreachable (its DNS unresolvable) from
    // outside, so presigning gets its own client pinned to the public URL.
    @Bean
    public MinioClient presignClient(StorageProperties properties) {
        return MinioClient.builder()
                .endpoint(properties.effectivePublicUrl())
                .credentials(
                        properties.accessKey(),
                        properties.secretKey()
                )
                .build();
    }
}
