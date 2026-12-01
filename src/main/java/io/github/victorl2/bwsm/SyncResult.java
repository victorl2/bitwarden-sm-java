package io.github.victorl2.bwsm;

import java.util.List;

/**
 * The result of {@link SecretsManagerClient.Secrets#sync(java.time.Instant)}.
 *
 * @param hasChanges whether anything changed since the given date; always
 *                   {@code true} when no date was given
 * @param secrets    every secret the machine account can read, with values;
 *                   empty when {@code hasChanges} is {@code false}
 */
public record SyncResult(boolean hasChanges, List<Secret> secrets) {
}
