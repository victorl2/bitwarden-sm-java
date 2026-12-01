package io.github.victorl2.bwsm;

/**
 * Any failure talking to Secrets Manager: a malformed access token, a rejected
 * login, an HTTP error, or data that fails to decrypt.
 *
 * <p>Messages never include secret values or key material.
 */
public class BitwardenException extends RuntimeException {

    private final int statusCode;

    public BitwardenException(String message) {
        this(message, 0, null);
    }

    public BitwardenException(String message, Throwable cause) {
        this(message, 0, cause);
    }

    public BitwardenException(String message, int statusCode, Throwable cause) {
        super(message, cause);
        this.statusCode = statusCode;
    }

    /** The HTTP status code when the server rejected a request, otherwise 0. */
    public int statusCode() {
        return statusCode;
    }
}
