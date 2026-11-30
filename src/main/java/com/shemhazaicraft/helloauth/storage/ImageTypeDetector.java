
package com.shemhazaicraft.helloauth.storage;

public final class ImageTypeDetector {

    private ImageTypeDetector() {}

    public record ImageType(String extension, String contentType) {}

    public static ImageType detect(byte[] content) {
        // JPEG: FF D8 FF
        if (content.length >= 3
                && (content[0] & 0xFF) == 0xFF
                && (content[1] & 0xFF) == 0xD8
                && (content[2] & 0xFF) == 0xFF) {
            return new ImageType("jpg", "image/jpeg");
        }

        // PNG signature
        if (content.length >= 8
                && (content[0] & 0xFF) == 0x89
                && content[1] == 0x50
                && content[2] == 0x4E
                && content[3] == 0x47
                && content[4] == 0x0D
                && content[5] == 0x0A
                && content[6] == 0x1A
                && content[7] == 0x0A) {
            return new ImageType("png", "image/png");
        }

        // WebP: RIFF....WEBP
        if (content.length >= 12
                && content[0] == 'R'
                && content[1] == 'I'
                && content[2] == 'F'
                && content[3] == 'F'
                && content[8] == 'W'
                && content[9] == 'E'
                && content[10] == 'B'
                && content[11] == 'P') {
            return new ImageType("webp", "image/webp");
        }

        return null;
    }
}
