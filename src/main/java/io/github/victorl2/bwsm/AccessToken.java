package io.github.victorl2.bwsm;

import java.util.Arrays;
import java.util.Base64;
import java.util.UUID;

/**
 * A machine account access token: {@code 0.<tokenId>.<clientSecret>:<base64 16-byte key>}.
 *
 * <p>The first part authenticates against the identity server. The part after the
 * colon never leaves this process: it is stretched into the key that decrypts the
 * organization key returned at login.
 */
final class AccessToken {

    private static final int SEED_LENGTH = 16;

    final UUID id;
    final String clientSecret;
    final Crypto.SymmetricKey encryptionKey;

    private AccessToken(UUID id, String clientSecret, Crypto.SymmetricKey encryptionKey) {
        this.id = id;
        this.clientSecret = clientSecret;
        this.encryptionKey = encryptionKey;
    }

    static AccessToken parse(String token) {
        if (token == null || token.isBlank()) {
            throw new BitwardenException("Access token is empty");
        }
        String trimmed = token.strip();
        int colon = trimmed.indexOf(':');
        if (colon < 0) {
            throw new BitwardenException("Invalid access token: it has no encryption key part");
        }
        String[] parts = trimmed.substring(0, colon).split("\\.", -1);
        if (parts.length != 3) {
            throw new BitwardenException("Invalid access token: wrong number of parts");
        }
        if (!"0".equals(parts[0])) {
            throw new BitwardenException("Invalid access token: unsupported version '" + parts[0] + "'");
        }
        UUID id;
        try {
            id = UUID.fromString(parts[1]);
        } catch (IllegalArgumentException e) {
            throw new BitwardenException("Invalid access token: the id is not a UUID");
        }
        if (parts[2].isEmpty()) {
            throw new BitwardenException("Invalid access token: empty client secret");
        }
        byte[] seed;
        try {
            seed = Base64.getDecoder().decode(trimmed.substring(colon + 1));
        } catch (IllegalArgumentException e) {
            throw new BitwardenException("Invalid access token: the encryption key is not base64");
        }
        try {
            if (seed.length != SEED_LENGTH) {
                throw new BitwardenException("Invalid access token: encryption key must be "
                        + SEED_LENGTH + " bytes, got " + seed.length);
            }
            return new AccessToken(id, parts[2],
                    Crypto.deriveShareableKey(seed, "accesstoken", "sm-access-token"));
        } finally {
            Arrays.fill(seed, (byte) 0);
        }
    }

    @Override
    public String toString() {
        return "AccessToken[id=" + id + ", secret=REDACTED]";
    }
}
