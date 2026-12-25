package ala.sdk;

/** An error answer from ALA (HTTP status and its message), or a failure to reach it (status 0). */
public final class AlaException extends RuntimeException {
    private static final long serialVersionUID = 1L;
    private final int status;
    private final transient Object detail;

    public AlaException(int status, String message, Object detail) {
        super(status == 0 ? message : "HTTP " + status + ": " + message);
        this.status = status;
        this.detail = detail;
    }

    public AlaException(String message, Throwable cause) {
        super(message, cause);
        this.status = 0;
        this.detail = null;
    }

    /** The HTTP status, or 0 when ALA could not be reached. */
    public int status() {
        return status;
    }

    /** ALA's "detail" (a message, or for a rollback conflict an object with the conflicting fields). */
    public Object detail() {
        return detail;
    }
}
