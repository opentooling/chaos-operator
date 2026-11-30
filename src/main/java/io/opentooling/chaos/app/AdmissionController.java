package io.opentooling.chaos.app;

import io.opentooling.chaos.Json;
import io.opentooling.chaos.admission.Admission;
import org.springframework.http.MediaType;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

/**
 * Serves the mutating admission webhook. The chart's MutatingWebhookConfiguration points at
 * {@link #PATH}; the AdmissionReview is read and written as raw JSON and decided by
 * {@link Admission}.
 */
@RestController
public class AdmissionController {

  public static final String PATH = "/mutate-chaos-opentooling-io-v1alpha1-gremlinexperiment";

  private final Admission admission;

  public AdmissionController(Admission admission) {
    this.admission = admission;
  }

  @PostMapping(path = PATH, consumes = MediaType.APPLICATION_JSON_VALUE, produces = MediaType.APPLICATION_JSON_VALUE)
  public String review(@RequestBody String body) {
    return Json.MAPPER.writeValueAsString(admission.review(Json.MAPPER.readTree(body)));
  }
}
