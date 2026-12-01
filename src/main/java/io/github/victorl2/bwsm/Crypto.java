package io.github.victorl2.bwsm;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;

/**
 * The cryptographic primitives Secrets Manager uses, built on the JDK alone.
 *
 * <p>Everything a machine account handles is AES-256-CBC with an HMAC-SHA256 tag
 * (encrypt-then-MAC), under a 64-byte key split as {@code encKey || macKey}. The
 * access token's key is stretched from 16 random bytes with an HMAC-based extract
 * followed by HKDF-Expand (RFC 5869).
 */
final class Crypto {

    static final int KEY_LENGTH = 64;
    private static final int HALF = 32;
    private static final int IV_LENGTH = 16;
    private static final SecureRandom RANDOM = new SecureRandom();

    private Crypto() {
    }

    /** A 64-byte AES-256-CBC + HMAC-SHA256 key. */
    static final class SymmetricKey {
        private final byte[] encKey;
        private final byte[] macKey;

        private SymmetricKey(byte[] encKey, byte[] macKey) {
            this.encKey = encKey;
            this.macKey = macKey;
        }

        static SymmetricKey of(byte[] composite) {
            if (composite.length != KEY_LENGTH) {
                throw new BitwardenException("Unsupported key: expected a " + KEY_LENGTH
                        + "-byte AES-256-CBC-HMAC key, got " + composite.length + " bytes. Organizations "
                        + "using newer key types are not supported by this client yet.");
            }
            return new SymmetricKey(Arrays.copyOfRange(composite, 0, HALF),
                    Arrays.copyOfRange(composite, HALF, KEY_LENGTH));
        }

        /** {@code encKey || macKey}, the layout Bitwarden serialises keys in. */
        byte[] composite() {
            byte[] out = new byte[KEY_LENGTH];
            System.arraycopy(encKey, 0, out, 0, HALF);
            System.arraycopy(macKey, 0, out, HALF, HALF);
            return out;
        }

        /** Overwrites the key bytes. The key is unusable afterwards. */
        void destroy() {
            Arrays.fill(encKey, (byte) 0);
            Arrays.fill(macKey, (byte) 0);
        }

        @Override
        public String toString() {
            return "SymmetricKey[REDACTED]";
        }
    }

    static byte[] hmacSha256(byte[] key, byte[]... parts) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(key, "HmacSHA256"));
            for (byte[] part : parts) {
                mac.update(part);
            }
            return mac.doFinal();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("HmacSHA256 unavailable", e);
        }
    }

    /** RFC 5869 HKDF-Expand with SHA-256. */
    static byte[] hkdfExpand(byte[] prk, byte[] info, int length) {
        if (prk.length < HALF) {
            throw new IllegalArgumentException("PRK must be at least 32 bytes");
        }
        if (length > 255 * HALF) {
            throw new IllegalArgumentException("HKDF output too long");
        }
        ByteArrayOutputStream okm = new ByteArrayOutputStream(length);
        byte[] previous = new byte[0];
        for (int counter = 1; okm.size() < length; counter++) {
            previous = hmacSha256(prk, previous, info, new byte[] {(byte) counter});
            okm.write(previous, 0, Math.min(previous.length, length - okm.size()));
        }
        return okm.toByteArray();
    }

    /**
     * Stretches a 16-byte secret into a 64-byte key: HMAC-SHA256 keyed with
     * {@code "bitwarden-" + name} over the secret, then HKDF-Expand to 64 bytes.
     */
    static SymmetricKey deriveShareableKey(byte[] secret, String name, String info) {
        byte[] prk = hmacSha256(("bitwarden-" + name).getBytes(StandardCharsets.UTF_8), secret);
        byte[] infoBytes = info == null ? new byte[0] : info.getBytes(StandardCharsets.UTF_8);
        byte[] okm = hkdfExpand(prk, infoBytes, KEY_LENGTH);
        try {
            return SymmetricKey.of(okm);
        } finally {
            Arrays.fill(prk, (byte) 0);
            Arrays.fill(okm, (byte) 0);
        }
    }

    /**
     * Decrypts an encrypted string of type 2: {@code 2.<iv>|<ciphertext>|<mac>},
     * each part base64. The MAC is checked before anything is decrypted.
     */
    static byte[] decrypt(String encString, SymmetricKey key) {
        if (encString == null) {
            return null;
        }
        int dot = encString.indexOf('.');
        if (dot < 0) {
            throw new BitwardenException("Malformed encrypted value: no type header");
        }
        String type = encString.substring(0, dot);
        if (!"2".equals(type)) {
            throw new BitwardenException("Unsupported encrypted value type " + type
                    + "; only type 2 (AES-256-CBC + HMAC-SHA256) is supported");
        }
        String[] parts = encString.substring(dot + 1).split("\\|", -1);
        if (parts.length != 3) {
            throw new BitwardenException("Malformed encrypted value: expected 3 parts, got " + parts.length);
        }
        byte[] iv;
        byte[] data;
        byte[] mac;
        try {
            Base64.Decoder b64 = Base64.getDecoder();
            iv = b64.decode(parts[0]);
            data = b64.decode(parts[1]);
            mac = b64.decode(parts[2]);
        } catch (IllegalArgumentException e) {
            throw new BitwardenException("Malformed encrypted value: invalid base64");
        }
        if (iv.length != IV_LENGTH || mac.length != HALF) {
            throw new BitwardenException("Malformed encrypted value: wrong IV or MAC length");
        }
        if (!MessageDigest.isEqual(mac, hmacSha256(key.macKey, iv, data))) {
            throw new BitwardenException("Decryption failed: MAC mismatch (wrong key or tampered data)");
        }
        try {
            Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
            cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key.encKey, "AES"), new IvParameterSpec(iv));
            return cipher.doFinal(data);
        } catch (GeneralSecurityException e) {
            throw new BitwardenException("Decryption failed: " + e.getClass().getSimpleName());
        }
    }

    static String decryptToString(String encString, SymmetricKey key) {
        byte[] plain = decrypt(encString, key);
        if (plain == null) {
            return null;
        }
        try {
            return new String(plain, StandardCharsets.UTF_8);
        } finally {
            Arrays.fill(plain, (byte) 0);
        }
    }

    /** Encrypts to a type 2 string with a fresh random IV. */
    static String encrypt(byte[] plain, SymmetricKey key) {
        byte[] iv = new byte[IV_LENGTH];
        RANDOM.nextBytes(iv);
        try {
            Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
            cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key.encKey, "AES"), new IvParameterSpec(iv));
            byte[] data = cipher.doFinal(plain);
            byte[] mac = hmacSha256(key.macKey, iv, data);
            Base64.Encoder b64 = Base64.getEncoder();
            return "2." + b64.encodeToString(iv) + "|" + b64.encodeToString(data) + "|" + b64.encodeToString(mac);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("AES/CBC/PKCS5Padding unavailable", e);
        }
    }

    static String encrypt(String plain, SymmetricKey key) {
        byte[] bytes = plain.getBytes(StandardCharsets.UTF_8);
        try {
            return encrypt(bytes, key);
        } finally {
            Arrays.fill(bytes, (byte) 0);
        }
    }
}
