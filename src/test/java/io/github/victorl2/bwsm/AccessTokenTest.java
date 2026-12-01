package io.github.victorl2.bwsm;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.Base64;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;

class AccessTokenTest {

    /** Bitwarden's own published example token and its expected derived key. */
    static final String SAMPLE =
            "0.ec2c1d46-6a4b-4751-a310-af9601317f2d.C2IgxjjLF7qSshsbwe8JGcbM075YXw:X8vbvA0bduihIDe/qrzIQQ==";

    @Test
    void parsesAndDerivesTheSameKeyAsBitwarden() {
        AccessToken token = AccessToken.parse(SAMPLE);
        assertEquals(UUID.fromString("ec2c1d46-6a4b-4751-a310-af9601317f2d"), token.id);
        assertEquals("C2IgxjjLF7qSshsbwe8JGcbM075YXw", token.clientSecret);
        assertEquals("H9/oIRLtL9nGCQOVDjSMoEbJsjWXSOCb3qeyDt6ckzS3FhyboEDWyTP/CQfbIszNmAVg2ExFganG1FVFGXO/Jg==",
                Base64.getEncoder().encodeToString(token.encryptionKey.composite()));
    }

    @Test
    void toleratesSurroundingWhitespace() {
        assertEquals("C2IgxjjLF7qSshsbwe8JGcbM075YXw", AccessToken.parse("  " + SAMPLE + "\n").clientSecret);
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "",
            "   ",
            // no key part
            "0.ec2c1d46-6a4b-4751-a310-af9601317f2d.C2IgxjjLF7qSshsbwe8JGcbM075YXw",
            // key separated with a dot instead of a colon
            "0.ec2c1d46-6a4b-4751-a310-af9601317f2d.C2IgxjjLF7qSshsbwe8JGcbM075YXw.X8vbvA0bduihIDe/qrzIQQ==",
            // wrong version
            "1.ec2c1d46-6a4b-4751-a310-af9601317f2d.C2IgxjjLF7qSshsbwe8JGcbM075YXw:X8vbvA0bduihIDe/qrzIQQ==",
            // id is not a UUID
            "0.not-a-uuid.C2IgxjjLF7qSshsbwe8JGcbM075YXw:X8vbvA0bduihIDe/qrzIQQ==",
            // empty secret
            "0.ec2c1d46-6a4b-4751-a310-af9601317f2d.:X8vbvA0bduihIDe/qrzIQQ==",
            // key is not 16 bytes
            "0.ec2c1d46-6a4b-4751-a310-af9601317f2d.C2IgxjjLF7qSshsbwe8JGcbM075YXw:AAAA",
            // key is not base64
            "0.ec2c1d46-6a4b-4751-a310-af9601317f2d.C2IgxjjLF7qSshsbwe8JGcbM075YXw:!!!!",
    })
    void rejectsMalformedTokens(String token) {
        assertThrows(BitwardenException.class, () -> AccessToken.parse(token));
    }

    @Test
    void rejectsNull() {
        assertThrows(BitwardenException.class, () -> AccessToken.parse(null));
    }

    @Test
    void neverPrintsTheSecret() {
        String printed = AccessToken.parse(SAMPLE).toString();
        assertFalse(printed.contains("C2IgxjjLF7qSshsbwe8JGcbM075YXw"));
        assertFalse(printed.contains("X8vbvA0bduihIDe"));
    }

    @Test
    void errorMessagesNeverEchoTheToken() {
        String bad = "0.ec2c1d46-6a4b-4751-a310-af9601317f2d.SuperSecretValue:AAAA";
        BitwardenException e = assertThrows(BitwardenException.class, () -> AccessToken.parse(bad));
        assertFalse(e.getMessage().contains("SuperSecretValue"));
    }
}
