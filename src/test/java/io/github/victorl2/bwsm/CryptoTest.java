package io.github.victorl2.bwsm;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.HexFormat;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CryptoTest {

    private static final HexFormat HEX = HexFormat.of();

    /** enc = 00..1f, mac = 20..3f. */
    static Crypto.SymmetricKey sequentialKey() {
        byte[] bytes = new byte[64];
        for (int i = 0; i < 64; i++) {
            bytes[i] = (byte) i;
        }
        return Crypto.SymmetricKey.of(bytes);
    }

    @Test
    void hkdfExpandMatchesRfc5869TestCase1() {
        byte[] prk = HEX.parseHex("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5");
        byte[] info = HEX.parseHex("f0f1f2f3f4f5f6f7f8f9");
        byte[] okm = Crypto.hkdfExpand(prk, info, 42);
        assertEquals("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865",
                HEX.formatHex(okm));
    }

    /** Published vectors from Bitwarden's SDK, so the derivation is checked against theirs, not ours. */
    @Test
    void shareableKeyMatchesBitwardenVectors() {
        Crypto.SymmetricKey noInfo = Crypto.deriveShareableKey(
                "&/$%F1a895g67HlX".getBytes(StandardCharsets.US_ASCII), "test_key", null);
        assertEquals("4PV6+PcmF2w7YHRatvyMcVQtI7zvCyssv/wFWmzjiH6Iv9altjmDkuBD1aagLVaLezbthbSe+ktR+U6qswxNnQ==",
                Base64.getEncoder().encodeToString(noInfo.composite()));

        Crypto.SymmetricKey withInfo = Crypto.deriveShareableKey(
                "67t9b5g67$%Dh89n".getBytes(StandardCharsets.US_ASCII), "test_key", "test");
        assertEquals("F9jVQmrACGx9VUPjuzfMYDjr726JtL300Y3Yg+VYUnVQtQ1s8oImJ5xtp1KALC9h2nav04++1LDW4iFD+infng==",
                Base64.getEncoder().encodeToString(withInfo.composite()));
    }

    /** Built independently with openssl enc + openssl dgst -hmac (see README, "Test vectors"). */
    @Test
    void decryptsAnIndependentlyProducedValue() {
        String enc = "2.Dw4NDAsKCQgHBgUEAwIBAA==|sfaLxq16a4QemVKim+yzGffJjLDUoQ73nsQKBq1kVCU="
                + "|isEsMVfGpUzwfWBppTz+ocQTZ4P9A4mVOLsCcS9v57Q=";
        assertEquals("hello bitwarden ✓", Crypto.decryptToString(enc, sequentialKey()));
    }

    @Test
    void roundTripsAndUsesAFreshIvEachTime() {
        Crypto.SymmetricKey key = sequentialKey();
        String a = Crypto.encrypt("same plaintext", key);
        String b = Crypto.encrypt("same plaintext", key);
        assertNotEquals(a, b);
        assertTrue(a.startsWith("2."));
        assertEquals("same plaintext", Crypto.decryptToString(a, key));
        assertEquals("same plaintext", Crypto.decryptToString(b, key));
    }

    @Test
    void roundTripsBinaryAndEmptyValues() {
        Crypto.SymmetricKey key = sequentialKey();
        byte[] binary = new byte[3000];
        for (int i = 0; i < binary.length; i++) {
            binary[i] = (byte) (i * 31);
        }
        assertArrayEquals(binary, Crypto.decrypt(Crypto.encrypt(binary, key), key));
        assertEquals("", Crypto.decryptToString(Crypto.encrypt("", key), key));
    }

    @Test
    void rejectsATamperedCiphertext() {
        Crypto.SymmetricKey key = sequentialKey();
        String[] parts = Crypto.encrypt("secret", key).substring(2).split("\\|");
        byte[] data = Base64.getDecoder().decode(parts[1]);
        data[0] ^= 1;
        String tampered = "2." + parts[0] + "|" + Base64.getEncoder().encodeToString(data) + "|" + parts[2];
        BitwardenException e = assertThrows(BitwardenException.class, () -> Crypto.decrypt(tampered, key));
        assertTrue(e.getMessage().contains("MAC mismatch"));
    }

    @Test
    void rejectsTheWrongKey() {
        String enc = Crypto.encrypt("secret", sequentialKey());
        Crypto.SymmetricKey other = Crypto.SymmetricKey.of(new byte[64]);
        assertThrows(BitwardenException.class, () -> Crypto.decrypt(enc, other));
    }

    @Test
    void rejectsMalformedAndUnsupportedValues() {
        Crypto.SymmetricKey key = sequentialKey();
        assertThrows(BitwardenException.class, () -> Crypto.decrypt("no-header", key));
        assertThrows(BitwardenException.class, () -> Crypto.decrypt("2.onlyone", key));
        assertThrows(BitwardenException.class, () -> Crypto.decrypt("2.a|b|c|d", key));
        assertThrows(BitwardenException.class, () -> Crypto.decrypt("2.!!|!!|!!", key));
        assertThrows(BitwardenException.class, () -> Crypto.decrypt("0.aaaa|bbbb", key));
        BitwardenException cose = assertThrows(BitwardenException.class, () -> Crypto.decrypt("7.AAAA", key));
        assertTrue(cose.getMessage().contains("type 7"));
        assertNull(Crypto.decrypt(null, key));
    }

    @Test
    void rejectsKeysOfTheWrongLength() {
        assertThrows(BitwardenException.class, () -> Crypto.SymmetricKey.of(new byte[32]));
    }

    @Test
    void neverPrintsKeyMaterial() {
        assertEquals("SymmetricKey[REDACTED]", sequentialKey().toString());
    }
}
