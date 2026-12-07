package io.opentooling.chaos.gremlin;

import java.util.Locale;

/** What an attack's stage means for the experiment. */
public enum Outcome {
  RUNNING,
  SUCCEEDED,
  FAILED,
  HALTED;

  /**
   * Maps Gremlin's stage to an outcome. Stages it does not recognise count as still running, so
   * the operator keeps watching (and maxDuration still applies).
   */
  public static Outcome classify(GremlinApi.Attack a) {
    String stage = lower(a.stage());
    switch (lower(a.stageLifecycle())) {
      case "complete":
        if (stage.equals("successful") || stage.equals("succeeded") || stage.isEmpty()) {
          return SUCCEEDED;
        }
        return stage.contains("halt") ? HALTED : FAILED;
      case "error":
        return FAILED;
      default:
        break;
    }
    if (stage.equals("successful") || stage.equals("succeeded") || stage.equals("complete")
        || stage.equals("completed") || stage.equals("finished")) {
      return SUCCEEDED;
    }
    if (stage.equals("userhalted") || stage.equals("halted") || stage.equals("halt")) {
      return HALTED;
    }
    if (stage.contains("fail") || stage.contains("notfound") || stage.equals("clientaborted")
        || stage.equals("lostcommunication")) {
      return FAILED;
    }
    return RUNNING;
  }

  private static String lower(String s) {
    return s == null ? "" : s.toLowerCase(Locale.ROOT);
  }
}
