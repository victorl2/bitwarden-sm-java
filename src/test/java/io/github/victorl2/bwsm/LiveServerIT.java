package io.github.victorl2.bwsm;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;

import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Runs against the real service. Opt in with:
 *
 * <pre>
 * BWS_ACCESS_TOKEN=... BWS_LIVE_PROJECT_ID=... mvn test -Dtest=LiveServerIT
 * </pre>
 *
 * The token needs read-write access to the project. The test creates one secret
 * with a random name and deletes it again.
 */
@EnabledIfEnvironmentVariable(named = "BWS_LIVE_PROJECT_ID", matches = ".+")
class LiveServerIT {

    @Test
    void roundTripsASecretThroughTheRealService() {
        UUID project = UUID.fromString(System.getenv("BWS_LIVE_PROJECT_ID"));
        String key = "BWSM_JAVA_IT_" + UUID.randomUUID().toString().substring(0, 8);
        String value = "line1\nline2 \"quoted\" ✓";
        try (SecretsManagerClient client = SecretsManagerClient.fromEnvironment()) {
            Secret created = client.secrets().create(key, value, "integration test", project);
            try {
                assertEquals(value, client.secrets().get(created.id()).value());
                assertTrue(client.secrets().listByProject(project).stream().anyMatch(s -> s.key().equals(key)));
                assertTrue(client.secrets().sync(null).secrets().stream().anyMatch(s -> s.value().equals(value)));
                assertEquals("v2", client.secrets().update(created.id(), key, "v2", "", project).value());
                assertTrue(client.projects().list().stream().anyMatch(p -> p.id().equals(project)));
            } finally {
                client.secrets().delete(created.id());
            }
            assertFalse(client.secrets().list().stream().anyMatch(s -> s.key().equals(key)));
        }
    }
}
