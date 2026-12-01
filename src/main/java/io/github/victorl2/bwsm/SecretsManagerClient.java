package io.github.victorl2.bwsm;

import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;

/**
 * A Bitwarden Secrets Manager client for one machine account access token.
 *
 * <pre>{@code
 * try (var client = SecretsManagerClient.fromEnvironment()) {   // reads BWS_ACCESS_TOKEN
 *     for (Secret s : client.secrets().sync(null).secrets()) {
 *         System.out.println(s.key());
 *     }
 * }
 * }</pre>
 *
 * <p>Login is lazy and happens on the first call. The bearer token is renewed
 * shortly before it expires, and once more if the server rejects it early.
 * Instances are thread-safe; create one and share it.
 *
 * <p>Secrets are end-to-end encrypted: the server only ever sees ciphertext. The
 * access token carries the key that unlocks the organization key at login, and
 * everything is decrypted here, in process.
 */
public final class SecretsManagerClient implements AutoCloseable {

    /** Environment variable holding the access token, the same one {@code bws} uses. */
    public static final String ENV_ACCESS_TOKEN = "BWS_ACCESS_TOKEN";
    /** Optional environment variable with a self-hosted or EU server base URL, as for {@code bws}. */
    public static final String ENV_SERVER_URL = "BWS_SERVER_URL";

    private static final String VERSION = versionString();
    private static final Duration RENEW_BEFORE_EXPIRY = Duration.ofMinutes(1);

    private final AccessToken accessToken;
    private final URI apiUrl;
    private final URI identityUrl;
    private final HttpClient http;
    private final Duration requestTimeout;
    private final Clock clock;
    private final Secrets secrets = new Secrets();
    private final Projects projects = new Projects();

    private Session session;
    private boolean closed;

    private SecretsManagerClient(Builder b) {
        this.accessToken = AccessToken.parse(b.accessToken);
        this.apiUrl = stripTrailingSlash(b.apiUrl);
        this.identityUrl = stripTrailingSlash(b.identityUrl);
        this.http = b.httpClient != null ? b.httpClient
                : HttpClient.newBuilder().connectTimeout(b.connectTimeout).build();
        this.requestTimeout = b.requestTimeout;
        this.clock = b.clock;
    }

    public static Builder builder() {
        return new Builder();
    }

    /**
     * A client for {@code BWS_ACCESS_TOKEN}, against {@code BWS_SERVER_URL} when set
     * and the US cloud otherwise.
     *
     * @throws BitwardenException if {@code BWS_ACCESS_TOKEN} is not set or is malformed
     */
    public static SecretsManagerClient fromEnvironment() {
        String token = System.getenv(ENV_ACCESS_TOKEN);
        if (token == null || token.isBlank()) {
            throw new BitwardenException(ENV_ACCESS_TOKEN + " is not set");
        }
        Builder builder = builder().accessToken(token);
        String server = System.getenv(ENV_SERVER_URL);
        if (server != null && !server.isBlank()) {
            builder.serverUrl(server);
        }
        return builder.build();
    }

    public Secrets secrets() {
        return secrets;
    }

    public Projects projects() {
        return projects;
    }

    /** The organization this access token belongs to. Logs in if needed. */
    public UUID organizationId() {
        return session().organizationId;
    }

    /** Logs in now instead of on the first call, to fail fast on a bad token. */
    public void login() {
        session();
    }

    /** Forgets the bearer token and overwrites the organization key in memory. */
    @Override
    public synchronized void close() {
        closed = true;
        if (session != null) {
            session.organizationKey.destroy();
            session = null;
        }
        accessToken.encryptionKey.destroy();
    }

    // =================================================================== secrets

    /** Operations on secrets. */
    public final class Secrets {

        private Secrets() {
        }

        /** Names and ids of every secret in the organization this token can see. */
        public List<SecretIdentifier> list() {
            Session s = session();
            return identifiers(s, httpGet("/organizations/" + s.organizationId + "/secrets"));
        }

        /** Names and ids of the secrets in one project. */
        public List<SecretIdentifier> listByProject(UUID projectId) {
            Objects.requireNonNull(projectId, "projectId");
            return identifiers(session(), httpGet("/projects/" + projectId + "/secrets"));
        }

        public Secret get(UUID id) {
            Objects.requireNonNull(id, "id");
            return secret(session(), httpGet("/secrets/" + id));
        }

        public List<Secret> getByIds(Collection<UUID> ids) {
            Objects.requireNonNull(ids, "ids");
            if (ids.isEmpty()) {
                return List.of();
            }
            Map<String, Object> body = new LinkedHashMap<>();
            body.put("ids", new ArrayList<>(ids));
            Session s = session();
            return secretList(s, objects(httpPost("/secrets/get-by-ids", body).get("data")));
        }

        /**
         * Every secret this token can read, values included, in a single request.
         *
         * @param lastSyncedDate only report changes after this instant; {@code null} for everything
         */
        public SyncResult sync(Instant lastSyncedDate) {
            Session s = session();
            String path = "/organizations/" + s.organizationId + "/secrets/sync";
            if (lastSyncedDate != null) {
                path += "?lastSyncedDate=" + URLEncoder.encode(lastSyncedDate.toString(), StandardCharsets.UTF_8);
            }
            Map<String, Object> response = httpGet(path);
            boolean hasChanges = !Boolean.FALSE.equals(response.get("hasChanges"));
            Object secretsNode = response.get("secrets");
            if (secretsNode instanceof Map) {
                secretsNode = ((Map<?, ?>) secretsNode).get("data");
            }
            return new SyncResult(hasChanges, secretList(s, objects(secretsNode)));
        }

        /**
         * Creates a secret. The key and note are trimmed, the value is stored as given.
         *
         * @param projectIds the project to put it in; a machine account can only
         *                   create secrets inside a project it has write access to
         */
        public Secret create(String key, String value, String note, UUID... projectIds) {
            Session s = session();
            return secret(s, httpPost("/organizations/" + s.organizationId + "/secrets",
                    secretBody(s, key, value, note, projectIds)));
        }

        /** Replaces a secret's key, value, note and projects. */
        public Secret update(UUID id, String key, String value, String note, UUID... projectIds) {
            Objects.requireNonNull(id, "id");
            Session s = session();
            return secret(s, httpPut("/secrets/" + id, secretBody(s, key, value, note, projectIds)));
        }

        /**
         * Deletes secrets.
         *
         * @throws BitwardenException naming the ids the server refused to delete
         */
        public void delete(UUID... ids) {
            bulkDelete("/secrets/delete", ids);
        }

        private Map<String, Object> secretBody(Session s, String key, String value, String note, UUID[] projectIds) {
            Objects.requireNonNull(key, "key");
            Objects.requireNonNull(value, "value");
            Map<String, Object> body = new LinkedHashMap<>();
            body.put("key", Crypto.encrypt(key.strip(), s.organizationKey));
            body.put("value", Crypto.encrypt(value, s.organizationKey));
            body.put("note", Crypto.encrypt(note == null ? "" : note.strip(), s.organizationKey));
            body.put("projectIds", projectIds == null ? List.of() : Arrays.asList(projectIds));
            return body;
        }
    }

    // ================================================================== projects

    /** Operations on projects. */
    public final class Projects {

        private Projects() {
        }

        public List<Project> list() {
            Session s = session();
            List<Project> out = new ArrayList<>();
            for (Map<String, Object> node : objects(httpGet("/organizations/" + s.organizationId + "/projects").get("data"))) {
                out.add(project(s, node));
            }
            return out;
        }

        public Project get(UUID id) {
            Objects.requireNonNull(id, "id");
            return project(session(), httpGet("/projects/" + id));
        }

        public Project create(String name) {
            Session s = session();
            return project(s, httpPost("/organizations/" + s.organizationId + "/projects", projectBody(s, name)));
        }

        public Project update(UUID id, String name) {
            Objects.requireNonNull(id, "id");
            Session s = session();
            return project(s, httpPut("/projects/" + id, projectBody(s, name)));
        }

        public void delete(UUID... ids) {
            bulkDelete("/projects/delete", ids);
        }

        private Map<String, Object> projectBody(Session s, String name) {
            Objects.requireNonNull(name, "name");
            Map<String, Object> body = new LinkedHashMap<>();
            body.put("name", Crypto.encrypt(name.strip(), s.organizationKey));
            return body;
        }
    }

    // ================================================================ mapping

    private static Secret secret(Session s, Map<String, Object> node) {
        UUID projectId = null;
        List<Map<String, Object>> projects = objects(node.get("projects"));
        if (!projects.isEmpty()) {
            projectId = uuid(projects.get(0).get("id"));
        }
        String note = Crypto.decryptToString(string(node.get("note")), s.organizationKey);
        return new Secret(
                uuid(node.get("id")),
                uuid(node.get("organizationId")),
                projectId,
                Crypto.decryptToString(string(node.get("key")), s.organizationKey),
                Crypto.decryptToString(string(node.get("value")), s.organizationKey),
                note == null ? "" : note,
                instant(node.get("creationDate")),
                instant(node.get("revisionDate")));
    }

    private static List<Secret> secretList(Session s, List<Map<String, Object>> nodes) {
        List<Secret> out = new ArrayList<>(nodes.size());
        for (Map<String, Object> node : nodes) {
            out.add(secret(s, node));
        }
        return out;
    }

    private static List<SecretIdentifier> identifiers(Session s, Map<String, Object> response) {
        List<SecretIdentifier> out = new ArrayList<>();
        for (Map<String, Object> node : objects(response.get("secrets"))) {
            out.add(new SecretIdentifier(
                    uuid(node.get("id")),
                    uuid(node.get("organizationId")),
                    Crypto.decryptToString(string(node.get("key")), s.organizationKey)));
        }
        return out;
    }

    private static Project project(Session s, Map<String, Object> node) {
        return new Project(
                uuid(node.get("id")),
                uuid(node.get("organizationId")),
                Crypto.decryptToString(string(node.get("name")), s.organizationKey),
                instant(node.get("creationDate")),
                instant(node.get("revisionDate")));
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> objects(Object node) {
        if (node == null) {
            return List.of();
        }
        if (!(node instanceof List)) {
            throw new BitwardenException("Unexpected response: expected a JSON array");
        }
        List<Map<String, Object>> out = new ArrayList<>();
        for (Object item : (List<Object>) node) {
            if (!(item instanceof Map)) {
                throw new BitwardenException("Unexpected response: expected an array of objects");
            }
            out.add((Map<String, Object>) item);
        }
        return out;
    }

    private static String string(Object node) {
        return node == null ? null : node.toString();
    }

    private static UUID uuid(Object node) {
        if (node == null) {
            return null;
        }
        try {
            return UUID.fromString(node.toString());
        } catch (IllegalArgumentException e) {
            throw new BitwardenException("Unexpected response: '" + node + "' is not a UUID");
        }
    }

    /** The API's dates carry up to seven fractional digits and, usually, a zone. */
    private static Instant instant(Object node) {
        if (node == null) {
            return null;
        }
        String text = node.toString();
        try {
            return OffsetDateTime.parse(text).toInstant();
        } catch (DateTimeParseException e) {
            try {
                return LocalDateTime.parse(text).toInstant(ZoneOffset.UTC);
            } catch (DateTimeParseException ignored) {
                return null;
            }
        }
    }

    // ================================================================= session

    private static final class Session {
        final String bearer;
        final Instant expiresAt;
        final UUID organizationId;
        final Crypto.SymmetricKey organizationKey;

        Session(String bearer, Instant expiresAt, UUID organizationId, Crypto.SymmetricKey organizationKey) {
            this.bearer = bearer;
            this.expiresAt = expiresAt;
            this.organizationId = organizationId;
            this.organizationKey = organizationKey;
        }
    }

    private synchronized Session session() {
        if (closed) {
            throw new IllegalStateException("Client is closed");
        }
        if (session == null || !clock.instant().isBefore(session.expiresAt.minus(RENEW_BEFORE_EXPIRY))) {
            Session fresh = authenticate();
            if (session != null) {
                session.organizationKey.destroy();
            }
            session = fresh;
        }
        return session;
    }

    private synchronized void invalidate(Session stale) {
        if (session == stale) {
            session = null;
            stale.organizationKey.destroy();
        }
    }

    /**
     * OAuth client-credentials login. The response carries a bearer token and an
     * encrypted payload; the payload decrypts, with the access token's own key, to
     * {@code {"encryptionKey": "<base64 org key>"}}.
     */
    private Session authenticate() {
        String form = "scope=api.secrets"
                + "&client_id=" + URLEncoder.encode(accessToken.id.toString(), StandardCharsets.UTF_8)
                + "&client_secret=" + URLEncoder.encode(accessToken.clientSecret, StandardCharsets.UTF_8)
                + "&grant_type=client_credentials";
        HttpRequest request = HttpRequest.newBuilder(URI.create(identityUrl + "/connect/token"))
                .timeout(requestTimeout)
                .header("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
                .header("Accept", "application/json")
                .header("User-Agent", VERSION)
                .POST(HttpRequest.BodyPublishers.ofString(form))
                .build();
        HttpResponse<String> response = send(request);
        if (response.statusCode() != 200) {
            throw new BitwardenException("Login failed (HTTP " + response.statusCode() + "): "
                    + errorDetail(response.body()), response.statusCode(), null);
        }
        Map<String, Object> body = Json.parseObject(response.body());
        String bearer = string(body.get("access_token"));
        String payload = string(body.get("encrypted_payload"));
        if (bearer == null || payload == null) {
            throw new BitwardenException("Login response is missing the access token or encrypted payload");
        }
        Map<String, Object> decrypted = Json.parseObject(Crypto.decryptToString(payload, accessToken.encryptionKey));
        String orgKeyB64 = string(decrypted.get("encryptionKey"));
        if (orgKeyB64 == null) {
            throw new BitwardenException("Login payload has no organization key");
        }
        byte[] orgKeyBytes = Base64.getDecoder().decode(orgKeyB64);
        Crypto.SymmetricKey orgKey;
        try {
            orgKey = Crypto.SymmetricKey.of(orgKeyBytes);
        } finally {
            Arrays.fill(orgKeyBytes, (byte) 0);
        }
        Map<String, Object> claims = jwtClaims(bearer);
        UUID organizationId = uuid(claims.get("organization"));
        if (organizationId == null) {
            throw new BitwardenException("The access token's JWT has no organization claim");
        }
        long expiresIn = body.get("expires_in") instanceof Number
                ? ((Number) body.get("expires_in")).longValue() : 3600L;
        return new Session(bearer, clock.instant().plusSeconds(expiresIn), organizationId, orgKey);
    }

    private static Map<String, Object> jwtClaims(String jwt) {
        String[] parts = jwt.split("\\.");
        if (parts.length < 2) {
            throw new BitwardenException("Login returned a malformed JWT");
        }
        try {
            return Json.parseObject(new String(Base64.getUrlDecoder().decode(parts[1]), StandardCharsets.UTF_8));
        } catch (IllegalArgumentException e) {
            throw new BitwardenException("Login returned a malformed JWT");
        }
    }

    // ==================================================================== http

    private Map<String, Object> httpGet(String path) {
        return call("GET", path, null);
    }

    private Map<String, Object> httpPost(String path, Object body) {
        return call("POST", path, body);
    }

    private Map<String, Object> httpPut(String path, Object body) {
        return call("PUT", path, body);
    }

    private void bulkDelete(String path, UUID[] ids) {
        if (ids == null || ids.length == 0) {
            return;
        }
        Map<String, Object> response = httpPost(path, Arrays.asList(ids));
        List<String> failures = new ArrayList<>();
        for (Map<String, Object> item : objects(response.get("data"))) {
            Object error = item.get("error");
            if (error != null && !error.toString().isEmpty()) {
                failures.add(item.get("id") + " (" + error + ")");
            }
        }
        if (!failures.isEmpty()) {
            throw new BitwardenException("Could not delete: " + String.join(", ", failures));
        }
    }

    /** Sends an authenticated API request, logging in again once on a 401. */
    private Map<String, Object> call(String method, String path, Object body) {
        Session s = session();
        HttpResponse<String> response = send(apiRequest(s, method, path, body));
        if (response.statusCode() == 401) {
            invalidate(s);
            response = send(apiRequest(session(), method, path, body));
        }
        int status = response.statusCode();
        if (status < 200 || status >= 300) {
            throw new BitwardenException(method + " " + path + " failed (HTTP " + status + "): "
                    + errorDetail(response.body()), status, null);
        }
        String text = response.body();
        return text == null || text.isBlank() ? Map.of() : Json.parseObject(text);
    }

    private HttpRequest apiRequest(Session s, String method, String path, Object body) {
        HttpRequest.BodyPublisher publisher = body == null
                ? HttpRequest.BodyPublishers.noBody()
                : HttpRequest.BodyPublishers.ofString(Json.write(body));
        HttpRequest.Builder builder = HttpRequest.newBuilder(URI.create(apiUrl + path))
                .timeout(requestTimeout)
                .header("Authorization", "Bearer " + s.bearer)
                .header("Accept", "application/json")
                .header("User-Agent", VERSION)
                .method(method, publisher);
        if (body != null) {
            builder.header("Content-Type", "application/json; charset=utf-8");
        }
        return builder.build();
    }

    private HttpResponse<String> send(HttpRequest request) {
        try {
            return http.send(request, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
        } catch (IOException e) {
            throw new BitwardenException("Could not reach " + request.uri().getHost() + ": " + e.getMessage(), e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new BitwardenException("Interrupted while calling " + request.uri().getHost(), e);
        }
    }

    /** A short reason from an error body, which only ever holds server messages. */
    private static String errorDetail(String body) {
        if (body == null || body.isBlank()) {
            return "no details";
        }
        try {
            Map<String, Object> json = Json.parseObject(body);
            for (String field : new String[] {"message", "error_description", "error", "title"}) {
                Object value = json.get(field);
                if (value != null && !value.toString().isBlank()) {
                    return value.toString();
                }
            }
        } catch (BitwardenException ignored) {
            // Not JSON; fall through.
        }
        return body.length() > 200 ? body.substring(0, 200) + "…" : body;
    }

    private static URI stripTrailingSlash(String url) {
        String trimmed = url.strip();
        while (trimmed.endsWith("/")) {
            trimmed = trimmed.substring(0, trimmed.length() - 1);
        }
        return URI.create(trimmed);
    }

    private static String versionString() {
        String version = SecretsManagerClient.class.getPackage().getImplementationVersion();
        return "bitwarden-sm-java/" + (version == null ? "dev" : version);
    }

    // ================================================================= builder

    /** Configures a {@link SecretsManagerClient}. Only the access token is required. */
    public static final class Builder {
        private String accessToken;
        private String apiUrl = Region.US.apiUrl;
        private String identityUrl = Region.US.identityUrl;
        private HttpClient httpClient;
        private Duration connectTimeout = Duration.ofSeconds(10);
        private Duration requestTimeout = Duration.ofSeconds(30);
        private Clock clock = Clock.systemUTC();

        private Builder() {
        }

        /** The machine account access token, {@code 0.<id>.<secret>:<key>}. */
        public Builder accessToken(String accessToken) {
            this.accessToken = accessToken;
            return this;
        }

        /** One of Bitwarden's cloud regions. Defaults to {@link Region#US}. */
        public Builder region(Region region) {
            this.apiUrl = region.apiUrl;
            this.identityUrl = region.identityUrl;
            return this;
        }

        /**
         * A server's base URL, e.g. {@code https://vault.example.com}: the API is then
         * {@code <base>/api} and identity {@code <base>/identity}, as with {@code bws}.
         */
        public Builder serverUrl(String baseUrl) {
            String base = stripTrailingSlash(baseUrl).toString();
            this.apiUrl = base + "/api";
            this.identityUrl = base + "/identity";
            return this;
        }

        public Builder apiUrl(String apiUrl) {
            this.apiUrl = apiUrl;
            return this;
        }

        public Builder identityUrl(String identityUrl) {
            this.identityUrl = identityUrl;
            return this;
        }

        /** Use your own {@link HttpClient}, e.g. for a proxy. Overrides {@link #connectTimeout}. */
        public Builder httpClient(HttpClient httpClient) {
            this.httpClient = httpClient;
            return this;
        }

        public Builder connectTimeout(Duration connectTimeout) {
            this.connectTimeout = Objects.requireNonNull(connectTimeout);
            return this;
        }

        public Builder requestTimeout(Duration requestTimeout) {
            this.requestTimeout = Objects.requireNonNull(requestTimeout);
            return this;
        }

        Builder clock(Clock clock) {
            this.clock = Objects.requireNonNull(clock);
            return this;
        }

        /** @throws BitwardenException if the access token is missing or malformed */
        public SecretsManagerClient build() {
            return new SecretsManagerClient(this);
        }
    }

    /** Bitwarden's cloud regions. */
    public enum Region {
        US("https://api.bitwarden.com", "https://identity.bitwarden.com"),
        EU("https://api.bitwarden.eu", "https://identity.bitwarden.eu");

        final String apiUrl;
        final String identityUrl;

        Region(String apiUrl, String identityUrl) {
            this.apiUrl = apiUrl;
            this.identityUrl = identityUrl;
        }
    }
}
