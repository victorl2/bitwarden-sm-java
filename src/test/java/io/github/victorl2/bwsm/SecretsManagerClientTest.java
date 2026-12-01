package io.github.victorl2.bwsm;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SecretsManagerClientTest {

    private FakeBitwarden server;
    private UUID project;

    @BeforeEach
    void start() throws Exception {
        server = new FakeBitwarden();
        project = server.addProject("personal");
    }

    @AfterEach
    void stop() {
        server.close();
    }

    @Test
    void logsInLazilyAndLearnsTheOrganization() {
        try (SecretsManagerClient client = server.client().build()) {
            assertEquals(0, server.logins.get());
            assertEquals(server.organizationId, client.organizationId());
            assertEquals(1, server.logins.get());
        }
    }

    @Test
    void createsAndReadsBackASecret() {
        try (SecretsManagerClient client = server.client().build()) {
            String value = "-----BEGIN PRIVATE KEY-----\nMIIE…\n-----END PRIVATE KEY-----\n";
            Secret created = client.secrets().create("  INTER_KEY_PEM  ", value, " a note ", project);

            assertEquals("INTER_KEY_PEM", created.key());
            assertEquals(value, created.value());
            assertEquals("a note", created.note());
            assertEquals(project, created.projectId());
            assertEquals(server.organizationId, created.organizationId());
            assertNotNull(created.revisionDate());

            Secret read = client.secrets().get(created.id());
            assertEquals(value, read.value());
        }
    }

    @Test
    void theServerOnlyEverSeesCiphertext() {
        try (SecretsManagerClient client = server.client().build()) {
            client.secrets().create("PLAIN_KEY", "plain-value", "plain-note", project);
        }
        Map<String, Object> stored = server.secrets.values().iterator().next();
        for (String field : List.of("key", "value", "note")) {
            String raw = stored.get(field).toString();
            assertTrue(raw.startsWith("2."), field + " should be encrypted");
            assertFalse(raw.contains("plain"), field + " leaked plaintext");
        }
    }

    @Test
    void listsSyncsAndFetchesByIds() {
        try (SecretsManagerClient client = server.client().build()) {
            Secret a = client.secrets().create("A", "1", null, project);
            Secret b = client.secrets().create("B", "2", null, project);

            assertEquals(List.of("A", "B"), client.secrets().list().stream().map(SecretIdentifier::key).sorted().toList());
            assertEquals(2, client.secrets().listByProject(project).size());

            SyncResult sync = client.secrets().sync(null);
            assertTrue(sync.hasChanges());
            assertEquals(Map.of("A", "1", "B", "2"),
                    Map.of(sync.secrets().get(0).key(), sync.secrets().get(0).value(),
                            sync.secrets().get(1).key(), sync.secrets().get(1).value()));

            SyncResult unchanged = client.secrets().sync(Instant.now());
            assertFalse(unchanged.hasChanges());
            assertTrue(unchanged.secrets().isEmpty());

            assertEquals(2, client.secrets().getByIds(List.of(a.id(), b.id())).size());
            assertTrue(client.secrets().getByIds(List.of()).isEmpty());
        }
    }

    @Test
    void updatesAndDeletes() {
        try (SecretsManagerClient client = server.client().build()) {
            Secret s = client.secrets().create("K", "old", "", project);
            Secret updated = client.secrets().update(s.id(), "K", "new", "changed", project);
            assertEquals("new", updated.value());
            assertEquals("new", client.secrets().get(s.id()).value());

            client.secrets().delete(s.id());
            assertTrue(server.secrets.isEmpty());

            BitwardenException e = assertThrows(BitwardenException.class, () -> client.secrets().delete(s.id()));
            assertTrue(e.getMessage().contains(s.id().toString()));
        }
    }

    @Test
    void decryptsProjects() {
        try (SecretsManagerClient client = server.client().build()) {
            List<Project> projects = client.projects().list();
            assertEquals(1, projects.size());
            assertEquals("personal", projects.get(0).name());
            assertEquals(Instant.parse("2026-01-02T03:04:05.1234567Z"), projects.get(0).creationDate());
            assertEquals("personal", client.projects().get(project).name());
            assertEquals("new", client.projects().create("new").name());
        }
    }

    @Test
    void sendsTheBearerTokenOnEveryApiCall() {
        try (SecretsManagerClient client = server.client().build()) {
            client.secrets().list();
            client.projects().list();
        }
        assertEquals(2, server.bearers.size());
        assertTrue(server.bearers.stream().allMatch(h -> h.startsWith("Bearer ey")));
    }

    @Test
    void renewsTheTokenShortlyBeforeItExpires() {
        MutableClock clock = new MutableClock();
        server.expiresIn = 600;
        try (SecretsManagerClient client = server.client().clock(clock).build()) {
            client.secrets().list();
            clock.advance(Duration.ofMinutes(8));
            client.secrets().list();
            assertEquals(1, server.logins.get());
            clock.advance(Duration.ofMinutes(1)); // now inside the one-minute renewal window
            client.secrets().list();
            assertEquals(2, server.logins.get());
        }
    }

    @Test
    void logsInAgainOnceWhenTheServerRejectsTheToken() {
        try (SecretsManagerClient client = server.client().build()) {
            client.login();
            server.rejectNextApiCallsWith401 = 1;
            client.secrets().list();
            assertEquals(2, server.logins.get());
        }
    }

    @Test
    void givesUpAfterASecond401() {
        try (SecretsManagerClient client = server.client().build()) {
            server.rejectNextApiCallsWith401 = 2;
            BitwardenException e = assertThrows(BitwardenException.class, () -> client.secrets().list());
            assertEquals(401, e.statusCode());
        }
    }

    @Test
    void reportsARejectedLogin() {
        server.rejectLogin = true;
        try (SecretsManagerClient client = server.client().build()) {
            BitwardenException e = assertThrows(BitwardenException.class, client::login);
            assertEquals(400, e.statusCode());
            assertTrue(e.getMessage().contains("invalid_client"));
        }
    }

    @Test
    void reportsNotFound() {
        try (SecretsManagerClient client = server.client().build()) {
            BitwardenException e = assertThrows(BitwardenException.class, () -> client.secrets().get(UUID.randomUUID()));
            assertEquals(404, e.statusCode());
            assertTrue(e.getMessage().contains("Resource not found"));
        }
    }

    @Test
    void failsClearlyWhenTheServerIsUnreachable() {
        try (SecretsManagerClient client = SecretsManagerClient.builder()
                .accessToken(server.accessToken())
                .serverUrl("http://127.0.0.1:1")
                .connectTimeout(Duration.ofSeconds(2))
                .build()) {
            BitwardenException e = assertThrows(BitwardenException.class, client::login);
            assertTrue(e.getMessage().contains("Could not reach"));
        }
    }

    @Test
    void refusesToWorkAfterClose() {
        SecretsManagerClient client = server.client().build();
        client.login();
        client.close();
        assertThrows(IllegalStateException.class, () -> client.secrets().list());
    }

    @Test
    void aWrongEncryptionKeyFailsAtLoginNotLater() {
        String token = server.accessToken();
        String wrongKey = token.substring(0, token.indexOf(':') + 1) + "AAAAAAAAAAAAAAAAAAAAAA==";
        try (SecretsManagerClient client = SecretsManagerClient.builder()
                .accessToken(wrongKey).serverUrl(server.baseUrl()).build()) {
            BitwardenException e = assertThrows(BitwardenException.class, client::login);
            assertTrue(e.getMessage().contains("MAC mismatch"));
        }
    }

    @Test
    void secretToStringRedactsTheValue() {
        try (SecretsManagerClient client = server.client().build()) {
            Secret s = client.secrets().create("K", "do-not-print-me", "nor-me", project);
            assertFalse(s.toString().contains("do-not-print-me"));
            assertFalse(s.toString().contains("nor-me"));
        }
    }

    @Test
    void regionsAndServerUrlsResolve() {
        assertEquals("https://api.bitwarden.eu", SecretsManagerClient.Region.EU.apiUrl);
        // serverUrl() appends /api and /identity like bws does; exercised by every test above.
        assertNotNull(server.client().serverUrl(server.baseUrl() + "///").build());
    }

    private static final class MutableClock extends Clock {
        private Instant now = Instant.parse("2026-06-01T00:00:00Z");

        void advance(Duration d) {
            now = now.plus(d);
        }

        @Override
        public ZoneOffset getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(java.time.ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return now;
        }
    }
}
