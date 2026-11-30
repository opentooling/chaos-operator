package io.opentooling.chaos.app;

import java.util.Arrays;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

/**
 * Runs Gremlin experiments declared as GremlinExperiment objects, limited to the namespaces the
 * team that created them may use.
 */
@SpringBootApplication
public class ChaosOperatorApplication {

  public static void main(String[] args) {
    if (Arrays.asList(args).contains("--version")) {
      String v = System.getenv("CHAOS_OPERATOR_VERSION");
      System.out.println(v == null || v.isEmpty() ? "dev" : v);
      return;
    }
    SpringApplication.run(ChaosOperatorApplication.class, args);
  }
}
