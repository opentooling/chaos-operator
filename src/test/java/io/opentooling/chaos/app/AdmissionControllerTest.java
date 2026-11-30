package io.opentooling.chaos.app;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import io.opentooling.chaos.admission.Admission;
import io.opentooling.chaos.policy.Policy;
import io.opentooling.chaos.policy.PolicyConfig;
import java.time.Duration;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

/** The webhook endpoint speaks AdmissionReview over HTTP. */
class AdmissionControllerTest {

  @Test
  void answersAnAdmissionReview() throws Exception {
    Policy policy = new Policy(new PolicyConfig("prod-eu", List.of(), List.of(), Duration.ZERO, List.of(), 0));
    Admission admission = new Admission(policy, (user, uid, groups, extra) -> ns -> false, "operator");
    MockMvc mvc = MockMvcBuilders.standaloneSetup(new AdmissionController(admission)).build();

    String review = """
        {"apiVersion":"admission.k8s.io/v1","kind":"AdmissionReview","request":{
          "uid":"req-7","operation":"CREATE","namespace":"team-a",
          "userInfo":{"username":"bob","groups":["team-a"]},
          "object":{"metadata":{"name":"cpu","namespace":"team-a"},"spec":{"experiment":{
            "impactDefinition":{"commandType":"CPU"},
            "targetDefinition":{"strategy":{"k8sObjects":[{"namespace":"team-b","kind":"POD","name":"x"}]}}}}}}}
        """;
    mvc.perform(post(AdmissionController.PATH).contentType(MediaType.APPLICATION_JSON).content(review))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.kind").value("AdmissionReview"))
        .andExpect(jsonPath("$.response.uid").value("req-7"))
        .andExpect(jsonPath("$.response.allowed").value(false))
        .andExpect(jsonPath("$.response.status.code").value(403));
  }
}
