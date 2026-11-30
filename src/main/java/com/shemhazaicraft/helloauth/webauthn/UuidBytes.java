package com.shemhazaicraft.helloauth.webauthn;

import org.springframework.security.web.webauthn.api.Bytes;

import java.nio.ByteBuffer;
import java.util.UUID;

/**
 * The WebAuthn API carries user ids as opaque {@link Bytes}; our users are
 * UUIDs. Pin the wire form: the standard 16-byte big-endian UUID layout.
 */
final class UuidBytes {

    private UuidBytes() {
    }

    static Bytes toBytes(UUID uuid) {
        ByteBuffer buffer = ByteBuffer.allocate(16);
        buffer.putLong(uuid.getMostSignificantBits());
        buffer.putLong(uuid.getLeastSignificantBits());
        return new Bytes(buffer.array());
    }

    static UUID toUuid(Bytes bytes) {
        byte[] raw = bytes.getBytes();
        if (raw.length != 16) {
            throw new IllegalArgumentException("not a UUID-encoded user id");
        }
        ByteBuffer buffer = ByteBuffer.wrap(raw);
        return new UUID(buffer.getLong(), buffer.getLong());
    }
}
