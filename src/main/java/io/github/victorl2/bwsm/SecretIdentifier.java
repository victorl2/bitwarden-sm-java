package io.github.victorl2.bwsm;

import java.util.UUID;

/**
 * A secret's id and decrypted name, without its value: what the list endpoints
 * return. Fetch values with {@link SecretsManagerClient.Secrets#get(UUID)} or
 * {@link SecretsManagerClient.Secrets#getByIds(java.util.Collection)}.
 *
 * @param id             the secret's id
 * @param organizationId the organization that owns it
 * @param key            the secret's name
 */
public record SecretIdentifier(UUID id, UUID organizationId, String key) {
}
