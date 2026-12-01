# bitwarden-sm-java

An unofficial, dependency-free Java client for
[Bitwarden Secrets Manager](https://bitwarden.com/products/secrets-manager/).

- **Pure JDK.** Only `java.base` and `java.net.http`. No native library, no JNA, no
  Jackson, so it runs anywhere a JVM 17+ runs: glibc or musl (Alpine, distroless,
  busybox), x86-64 or arm64, and inside minimal `jlink` runtimes.
- **End-to-end encrypted, like the official clients.** The server only sees
  ciphertext. Your access token's key unlocks the organization key at login, and
  every secret is decrypted in your process.
- **Interoperable with `bws`.** Secrets written by one are readable by the other,
  verified against the live service.

> Not affiliated with or endorsed by Bitwarden Inc. Bitwarden publishes an official
> Java SDK (`com.bitwarden:sdk-secrets`) that wraps a native library. It is only on
> GitHub Packages and ships glibc x86-64 builds. This library exists for the cases
> it can't serve.

## Usage

Available through [JitPack](https://jitpack.io/#victorl2/bitwarden-sm-java), built from
the release tags in this repository:

```xml
<repositories>
    <repository>
        <id>jitpack.io</id>
        <url>https://jitpack.io</url>
    </repository>
</repositories>

<dependency>
    <groupId>com.github.victorl2</groupId>
    <artifactId>bitwarden-sm-java</artifactId>
    <version>v0.1.0</version>
</dependency>
```

Gradle: `implementation("com.github.victorl2:bitwarden-sm-java:v0.1.0")` with
`maven("https://jitpack.io")` among your repositories.

**Or download the jar.** Every [release](https://github.com/victorl2/bitwarden-sm-java/releases)
ships the jar, sources, javadoc, POM and `SHA256SUMS`, built by CI from the tag.
The jar has no dependencies, so it goes straight on the classpath:

```bash
curl -LO https://github.com/victorl2/bitwarden-sm-java/releases/download/v0.1.0/bitwarden-sm-java-0.1.0.jar
java -cp bitwarden-sm-java-0.1.0.jar:. MyApp.java
```

To use it from a Maven build without JitPack, install it into your local repository:

```bash
mvn install:install-file -Dfile=bitwarden-sm-java-0.1.0.jar -DpomFile=bitwarden-sm-java-0.1.0.pom
# then depend on io.github.victorl2:bitwarden-sm-java:0.1.0
```

```java
// Reads BWS_ACCESS_TOKEN (and BWS_SERVER_URL for self-hosted/EU, as bws does).
try (SecretsManagerClient client = SecretsManagerClient.fromEnvironment()) {

    // Everything the machine account can read, values included, in one request.
    for (Secret s : client.secrets().sync(null).secrets()) {
        System.out.println(s.key());              // s.value() holds the secret
    }

    UUID project = client.projects().list().get(0).id();
    Secret created = client.secrets().create("DB_PASSWORD", "hunter2", "note", project);
    client.secrets().update(created.id(), "DB_PASSWORD", "hunter3", "", project);
    client.secrets().delete(created.id());
}
```

Or configure it explicitly:

```java
SecretsManagerClient client = SecretsManagerClient.builder()
        .accessToken(token)
        .region(SecretsManagerClient.Region.EU)          // or .serverUrl("https://vault.example.com")
        .requestTimeout(Duration.ofSeconds(10))
        .build();
```

| Secrets | Projects |
|---|---|
| `list()` / `listByProject(id)`: ids and names | `list()` |
| `get(id)` / `getByIds(ids)` | `get(id)` |
| `sync(lastSyncedDate)`: all secrets with values | `create(name)` |
| `create` / `update` / `delete` | `update` / `delete` |

The client logs in lazily on first use (`login()` does it eagerly). It renews its
bearer token a minute before expiry, and logs in again once if the server rejects
the token early. One instance is thread-safe and meant to be shared. `close()`
overwrites the keys held in memory.

### Safety

- `Secret.toString()` redacts the value and note.
- Exception messages never include secret values, ciphertext, or token material.
- Every value's HMAC is verified, in constant time, before it is decrypted.

## Protocol

The protocol is undocumented, so here it is, for review and for whoever maintains this next.

1. **Access token**: `0.<tokenId>.<clientSecret>:<base64 16-byte seed>`.
2. **Token key**: `prk = HMAC-SHA256(key = "bitwarden-accesstoken", msg = seed)`,
   then `HKDF-Expand-SHA256(prk, info = "sm-access-token", 64)`. That gives a
   64-byte key used as `encKey (32) || macKey (32)`.
3. **Login**: `POST {identity}/connect/token` with the form fields
   `scope=api.secrets`, `grant_type=client_credentials`, `client_id=<tokenId>` and
   `client_secret=<clientSecret>`. The response holds `access_token` (a JWT whose
   `organization` claim is the org id), `expires_in`, and `encrypted_payload`.
4. **Organization key**: decrypt `encrypted_payload` with the token key to get
   `{"encryptionKey": "<base64 64-byte org key>"}`.
5. **Encrypted values** are `2.<iv>|<ciphertext>|<mac>` (base64 parts):
   AES-256-CBC/PKCS7, with `mac = HMAC-SHA256(macKey, iv || ciphertext)`.
6. **API** (`Authorization: Bearer <jwt>`), with every key, value, note and project name encrypted:

   | | |
   |---|---|
   | `GET  /organizations/{org}/secrets` | ids and names |
   | `GET  /organizations/{org}/secrets/sync[?lastSyncedDate=]` | all secrets with values |
   | `GET  /projects/{id}/secrets` | ids and names in a project |
   | `GET  /secrets/{id}` · `PUT /secrets/{id}` | read, update |
   | `POST /secrets/get-by-ids` `{"ids":[…]}` | read several |
   | `POST /organizations/{org}/secrets` `{key,value,note,projectIds}` | create |
   | `POST /secrets/delete` `[ids]` | delete |
   | `GET/POST /organizations/{org}/projects` · `GET/PUT /projects/{id}` · `POST /projects/delete` | projects |

Not supported yet: organizations whose keys use the newer COSE formats (type 7
values). Decrypting one fails with a clear error rather than returning garbage.

## Building and testing

```bash
mvn test        # unit tests + a fake in-process server, no network
BWS_ACCESS_TOKEN=... BWS_LIVE_PROJECT_ID=<project uuid> mvn test -Dtest=LiveServerIT
```

The live test creates one randomly named secret in the project and deletes it.

### Test vectors

The key derivation is checked against vectors published in Bitwarden's SDK, and
HKDF against RFC 5869. The decryption vector was produced independently with OpenSSL:

```bash
ENC=000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
MAC=202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f
IV=0f0e0d0c0b0a09080706050403020100
CT=$(printf 'hello bitwarden ✓' | openssl enc -aes-256-cbc -K $ENC -iv $IV | xxd -p | tr -d '\n')
(echo -n $IV$CT | xxd -r -p) | openssl dgst -sha256 -mac HMAC -macopt hexkey:$MAC -binary | base64
```

## License

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
