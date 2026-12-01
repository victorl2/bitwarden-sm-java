package io.github.victorl2.bwsm;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.math.BigDecimal;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

class JsonTest {

    @Test
    void parsesNestedStructures() {
        Map<String, Object> obj = Json.parseObject(
                "{ \"a\": [1, -2.5, 3e2], \"b\": {\"c\": true, \"d\": false, \"e\": null}, \"s\": \"x\" }");
        assertEquals(List.of(new BigDecimal("1"), new BigDecimal("-2.5"), new BigDecimal("3e2")), obj.get("a"));
        @SuppressWarnings("unchecked")
        Map<String, Object> b = (Map<String, Object>) obj.get("b");
        assertEquals(Boolean.TRUE, b.get("c"));
        assertEquals(Boolean.FALSE, b.get("d"));
        assertNull(b.get("e"));
        assertEquals("x", obj.get("s"));
    }

    @Test
    void decodesEscapes() {
        assertEquals("a\"b\\c/d\b\f\n\r\t✓", Json.parse("\"a\\\"b\\\\c\\/d\\b\\f\\n\\r\\t\\u2713\""));
    }

    @Test
    void parsesEmptyContainers() {
        assertEquals(Map.of(), Json.parse("{}"));
        assertEquals(List.of(), Json.parse("[ ]"));
    }

    @Test
    void writesAndReadsBack() {
        Map<String, Object> value = new LinkedHashMap<>();
        value.put("key", "line1\nline2 \"quoted\" \\ ✓ \u0001");
        value.put("ids", List.of(UUID.fromString("ec2c1d46-6a4b-4751-a310-af9601317f2d")));
        value.put("flag", true);
        value.put("none", null);
        String json = Json.write(value);
        Map<String, Object> back = Json.parseObject(json);
        assertEquals(value.get("key"), back.get("key"));
        assertEquals(List.of("ec2c1d46-6a4b-4751-a310-af9601317f2d"), back.get("ids"));
        assertEquals(Boolean.TRUE, back.get("flag"));
        assertNull(back.get("none"));
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "{", "[1,", "{\"a\" 1}", "{\"a\":1,}x", "\"unterminated", "tru", "{\"a\":1} extra",
            "\"\\x\"", "\"\\u12\""})
    void rejectsMalformedInput(String text) {
        assertThrows(BitwardenException.class, () -> Json.parse(text));
    }

    @Test
    void errorsNeverEchoTheInput() {
        BitwardenException e = assertThrows(BitwardenException.class,
                () -> Json.parse("{\"value\": \"2.sensitive-ciphertext\" oops}"));
        assertFalse(e.getMessage().contains("sensitive"));
    }
}
