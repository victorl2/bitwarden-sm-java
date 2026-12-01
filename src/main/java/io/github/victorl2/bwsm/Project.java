package io.github.victorl2.bwsm;

import java.time.Instant;
import java.util.UUID;

/**
 * A decrypted project.
 *
 * @param id             the project's id
 * @param organizationId the organization that owns it
 * @param name           the project's name
 * @param creationDate   when it was created
 * @param revisionDate   when it last changed
 */
public record Project(UUID id, UUID organizationId, String name, Instant creationDate, Instant revisionDate) {
}
