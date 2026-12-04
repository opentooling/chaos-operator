package io.opentooling.chaos.gremlin;

/** A failed call to Gremlin: a non-2xx answer (status set) or no answer at all (status 0). */
public class GremlinApiException extends Exception {
  private final int status;

  public GremlinApiException(int status, String message) {
    super(status == 0 ? message : "gremlin API returned " + status + ": " + message);
    this.status = status;
  }

  public GremlinApiException(String message, Throwable cause) {
    super(message, cause);
    this.status = 0;
  }

  public int status() {
    return status;
  }

  /**
   * Retrying the same request cannot help: a 4xx from Gremlin other than 408 and 429. A 401 (the
   * API key) and a 407 (the proxy's login) are configuration problems fixed outside the
   * experiment, so experiments wait and retry rather than fail.
   */
  public boolean permanent() {
    return status >= 400 && status < 500 && status != 401 && status != 407 && status != 408 && status != 429;
  }

  public boolean notFound() {
    return status == 404;
  }
}
