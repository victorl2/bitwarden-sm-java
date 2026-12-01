package io.github.victorl2.bwsm;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * An in-memory stand-in for the identity and API servers. It stores secrets
 * exactly as the client sends them, i.e. as ciphertext, like the real service.
 */
final class FakeBitwarden implements AutoCloseable {

    final UUID tokenId = UUID.randomUUID();
    final String clientSecret = "fake-client-secret";
    final byte[] seed = new byte[16];
    final UUID organizationId = UUID.randomUUID();
    final Crypto.SymmetricKey organizationKey;
    final byte[] organizationKeyBytes = new byte[64];

    final Map<UUID, Map<String, Object>> secrets = new ConcurrentHashMap<>();
    final Map<UUID, Map<String, Object>> projects = new ConcurrentHashMap<>();
    final AtomicInteger logins = new AtomicInteger();
    final List<String> bearers = new ArrayList<>();
    volatile boolean rejectLogin;
    volatile int rejectNextApiCallsWith401;
    volatile long expiresIn = 3600;

    private final HttpServer server;

    FakeBitwarden() throws IOException {
        SecureRandom random = new SecureRandom();
        random.nextBytes(seed);
        random.nextBytes(organizationKeyBytes);
        organizationKey = Crypto.SymmetricKey.of(organizationKeyBytes);
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/identity/connect/token", this::token);
        server.createContext("/api/", this::api);
        server.start();
    }

    String accessToken() {
        return "0." + tokenId + "." + clientSecret + ":" + Base64.getEncoder().encodeToString(seed);
    }

    String baseUrl() {
        return "http://127.0.0.1:" + server.getAddress().getPort();
    }

    SecretsManagerClient.Builder client() {
        return SecretsManagerClient.builder().accessToken(accessToken()).serverUrl(baseUrl());
    }

    UUID addProject(String name) {
        UUID id = UUID.randomUUID();
        Map<String, Object> p = new LinkedHashMap<>();
        p.put("id", id.toString());
        p.put("organizationId", organizationId.toString());
        p.put("name", Crypto.encrypt(name, organizationKey));
        p.put("creationDate", "2026-01-02T03:04:05.1234567Z");
        p.put("revisionDate", "2026-01-02T03:04:05.1234567Z");
        projects.put(id, p);
        return id;
    }

    @Override
    public void close() {
        server.stop(0);
    }

    // ------------------------------------------------------------------ identity

    private void token(HttpExchange ex) throws IOException {
        Map<String, String> form = new HashMap<>();
        for (String pair : body(ex).split("&")) {
            String[] kv = pair.split("=", 2);
            form.put(URLDecoder.decode(kv[0], StandardCharsets.UTF_8), URLDecoder.decode(kv[1], StandardCharsets.UTF_8));
        }
        boolean valid = !rejectLogin
                && "client_credentials".equals(form.get("grant_type"))
                && "api.secrets".equals(form.get("scope"))
                && tokenId.toString().equals(form.get("client_id"))
                && clientSecret.equals(form.get("client_secret"));
        if (!valid) {
            respond(ex, 400, Map.of("error", "invalid_client"));
            return;
        }
        int n = logins.incrementAndGet();
        Crypto.SymmetricKey tokenKey = Crypto.deriveShareableKey(seed, "accesstoken", "sm-access-token");
        String payload = Json.write(Map.of("encryptionKey", Base64.getEncoder().encodeToString(organizationKeyBytes)));
        Map<String, Object> claims = Map.of("organization", organizationId.toString(), "n", n);
        String jwt = b64url("{\"alg\":\"none\"}") + "." + b64url(Json.write(claims)) + ".sig";
        Map<String, Object> response = new LinkedHashMap<>();
        response.put("access_token", jwt);
        response.put("expires_in", expiresIn);
        response.put("token_type", "Bearer");
        response.put("scope", "api.secrets");
        response.put("encrypted_payload", Crypto.encrypt(payload, tokenKey));
        respond(ex, 200, response);
    }

    // ----------------------------------------------------------------------- api

    private void api(HttpExchange ex) throws IOException {
        String auth = ex.getRequestHeaders().getFirst("Authorization");
        synchronized (bearers) {
            bearers.add(auth);
        }
        if (auth == null || !auth.startsWith("Bearer ") || rejectNextApiCallsWith401 > 0) {
            if (rejectNextApiCallsWith401 > 0) {
                rejectNextApiCallsWith401--;
            }
            respond(ex, 401, null);
            return;
        }
        String method = ex.getRequestMethod();
        String path = ex.getRequestURI().getPath().substring("/api".length());
        String org = "/organizations/" + organizationId;

        if (path.equals(org + "/secrets") && method.equals("GET")) {
            List<Object> items = new ArrayList<>();
            for (Map<String, Object> s : secrets.values()) {
                items.add(identifier(s));
            }
            respond(ex, 200, Map.of("secrets", items, "projects", List.of()));
        } else if (path.equals(org + "/secrets") && method.equals("POST")) {
            Map<String, Object> req = Json.parseObject(body(ex));
            UUID id = UUID.randomUUID();
            Map<String, Object> s = stored(id, req);
            secrets.put(id, s);
            respond(ex, 200, s);
        } else if (path.equals(org + "/secrets/sync")) {
            String query = ex.getRequestURI().getQuery();
            if (query != null && query.startsWith("lastSyncedDate=")) {
                respond(ex, 200, Map.of("hasChanges", false));
            } else {
                respond(ex, 200, Map.of("hasChanges", true, "secrets", Map.of("data", new ArrayList<>(secrets.values()))));
            }
        } else if (path.equals("/secrets/get-by-ids")) {
            Map<String, Object> req = Json.parseObject(body(ex));
            List<Object> out = new ArrayList<>();
            for (Object id : (List<?>) req.get("ids")) {
                Map<String, Object> s = secrets.get(UUID.fromString(id.toString()));
                if (s != null) {
                    out.add(s);
                }
            }
            respond(ex, 200, Map.of("data", out));
        } else if (path.equals("/secrets/delete")) {
            List<Object> out = new ArrayList<>();
            for (Object id : (List<?>) Json.parse(body(ex))) {
                boolean removed = secrets.remove(UUID.fromString(id.toString())) != null;
                Map<String, Object> item = new LinkedHashMap<>();
                item.put("id", id);
                item.put("error", removed ? null : "access denied");
                out.add(item);
            }
            respond(ex, 200, Map.of("data", out));
        } else if (path.startsWith("/secrets/")) {
            UUID id = UUID.fromString(path.substring("/secrets/".length()));
            if (method.equals("PUT")) {
                Map<String, Object> s = stored(id, Json.parseObject(body(ex)));
                secrets.put(id, s);
                respond(ex, 200, s);
            } else if (secrets.containsKey(id)) {
                respond(ex, 200, secrets.get(id));
            } else {
                respond(ex, 404, Map.of("message", "Resource not found."));
            }
        } else if (path.startsWith("/projects/") && path.endsWith("/secrets")) {
            String projectId = path.substring("/projects/".length(), path.length() - "/secrets".length());
            List<Object> items = new ArrayList<>();
            for (Map<String, Object> s : secrets.values()) {
                List<?> ps = (List<?>) s.get("projects");
                if (!ps.isEmpty() && projectId.equals(((Map<?, ?>) ps.get(0)).get("id"))) {
                    items.add(identifier(s));
                }
            }
            respond(ex, 200, Map.of("secrets", items, "projects", List.of()));
        } else if (path.equals(org + "/projects") && method.equals("GET")) {
            respond(ex, 200, Map.of("data", new ArrayList<>(projects.values())));
        } else if (path.equals(org + "/projects") && method.equals("POST")) {
            UUID id = UUID.randomUUID();
            Map<String, Object> p = new LinkedHashMap<>();
            p.put("id", id.toString());
            p.put("organizationId", organizationId.toString());
            p.put("name", Json.parseObject(body(ex)).get("name"));
            projects.put(id, p);
            respond(ex, 200, p);
        } else if (path.startsWith("/projects/")) {
            Map<String, Object> p = projects.get(UUID.fromString(path.substring("/projects/".length())));
            respond(ex, p == null ? 404 : 200, p == null ? Map.of("message", "Resource not found.") : p);
        } else {
            respond(ex, 404, Map.of("message", "no route " + method + " " + path));
        }
    }

    private Map<String, Object> stored(UUID id, Map<String, Object> req) {
        List<Object> ps = new ArrayList<>();
        for (Object pid : (List<?>) req.get("projectIds")) {
            ps.add(Map.of("id", pid.toString(), "name", "ignored"));
        }
        Map<String, Object> s = new LinkedHashMap<>();
        s.put("id", id.toString());
        s.put("organizationId", organizationId.toString());
        s.put("key", req.get("key"));
        s.put("value", req.get("value"));
        s.put("note", req.get("note"));
        s.put("creationDate", Instant.parse("2026-01-02T03:04:05Z").toString());
        s.put("revisionDate", "2026-01-02T03:04:05.1234567Z");
        s.put("projects", ps);
        return s;
    }

    private static Map<String, Object> identifier(Map<String, Object> s) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", s.get("id"));
        m.put("organizationId", s.get("organizationId"));
        m.put("key", s.get("key"));
        m.put("projects", s.get("projects"));
        return m;
    }

    private static String body(HttpExchange ex) throws IOException {
        return new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
    }

    private static void respond(HttpExchange ex, int status, Object body) throws IOException {
        byte[] bytes = body == null ? new byte[0] : Json.write(body).getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().set("Content-Type", "application/json");
        ex.sendResponseHeaders(status, bytes.length == 0 ? -1 : bytes.length);
        if (bytes.length > 0) {
            try (OutputStream out = ex.getResponseBody()) {
                out.write(bytes);
            }
        }
        ex.close();
    }

    private static String b64url(String s) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(s.getBytes(StandardCharsets.UTF_8));
    }
}
