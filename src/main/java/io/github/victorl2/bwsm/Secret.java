package io.github.victorl2.bwsm;

import java.time.Instant;
import java.util.UUID;

/**
 * A decrypted secret.
 *
 * <p>{@link #toString()} never prints the value or the note, so a secret that ends
 * up in a log line or an exception message does not leak.
 *
 * @param id             the secret's id
 * @param organizationId the organization that owns it
 * @param projectId      the project it belongs to, or {@code null} if it has none
 * @param key            the secret's name
 * @param value          the secret itself
 * @param note           the free-text note, empty when there is none
 * @param creationDate   when it was created
 * @param revisionDate   when it last changed
 */
public record Secret(
        UUID id,
        UUID organizationId,
        UUID projectId,
        String key,
        String value,
        String note,
        Instant creationDate,
        Instant revisionDate) {

    @Override
    public String toString() {
        return "Secret[id=" + id + ", key=" + key + ", projectId=" + projectId
                + ", revisionDate=" + revisionDate + ", value=REDACTED]";
    }
}
