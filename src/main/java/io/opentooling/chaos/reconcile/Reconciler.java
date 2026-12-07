package io.opentooling.chaos.reconcile;

import io.opentooling.chaos.model.Annotations;
import io.opentooling.chaos.model.Apis;
import io.opentooling.chaos.model.Condition;
import io.opentooling.chaos.model.ExperimentStatus;
import io.opentooling.chaos.model.Phase;
import io.opentooling.chaos.model.TargetRef;
import io.opentooling.chaos.gremlin.GremlinApi;
import io.opentooling.chaos.gremlin.GremlinApiException;
import io.opentooling.chaos.gremlin.Outcome;
import io.opentooling.chaos.policy.Decision;
import io.opentooling.chaos.policy.Durations;
import io.opentooling.chaos.policy.Kinds;
import io.opentooling.chaos.policy.Policy;
import io.opentooling.chaos.policy.PolicyDenied;
import io.opentooling.chaos.policy.Target;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import tools.jackson.databind.JsonNode;

/**
 * Runs GremlinExperiments: checks them against the tenancy policy once more, proves their targets
 * exist where they claim to, sends them to Gremlin, watches them, and halts them on request, at
 * their maxDuration, or when they are deleted.
 */
public final class Reconciler {

  private static final Logger LOG = LoggerFactory.getLogger(Reconciler.class);
  private static final String READY = "Ready";

  /** What to do next: nothing, or look again after {@code requeueAfter}. */
  public record Result(Duration requeueAfter) {
    public static final Result DONE = new Result(null);

    public static Result after(Duration d) {
      return new Result(d);
    }
  }

  private final ExperimentStore store;
  private final GremlinApi gremlin;
  private final Policy policy;
  private final Duration pollInterval;
  private final Clock clock;

  public Reconciler(ExperimentStore store, GremlinApi gremlin, Policy policy, Duration pollInterval, Clock clock) {
    this.store = store;
    this.gremlin = gremlin;
    this.policy = policy;
    this.pollInterval = pollInterval;
    this.clock = clock;
  }

  /** Moves an experiment one step on. Throwing means "retry with backoff". */
  public Result reconcile(Experiment exp) throws Exception {
    if (exp.deleting()) {
      finalizeDeletion(exp);
      return Result.DONE;
    }
    if (!exp.finalizers().contains(Annotations.FINALIZER)) {
      store.addFinalizer(exp);
      return Result.after(Duration.ofSeconds(1));
    }

    ExperimentStatus st = exp.status();
    if (Phase.terminal(st.phase)) {
      return Result.DONE;
    }
    if (Phase.LAUNCHING.equals(st.phase) && isEmpty(st.attackId)) {
      // A cache can lag our own status write; only a fresh read is evidence that an earlier
      // launch was interrupted.
      Optional<Experiment> fresh = store.getFresh(exp.namespace(), exp.name());
      if (fresh.isEmpty()) {
        return Result.DONE;
      }
      ExperimentStatus fs = fresh.get().status();
      if (!isEmpty(fs.attackId) || !Phase.LAUNCHING.equals(fs.phase)) {
        return Result.after(Duration.ofSeconds(1));
      }
      LOG.info("{}: launch was interrupted; outcome unknown", exp.key());
      finish(exp, Phase.FAILED, "LaunchInterrupted",
          "the operator stopped while sending this attack to Gremlin, so it may or may not have started;"
              + " check Gremlin, then create a new experiment");
      return Result.DONE;
    }
    if (isEmpty(st.attackId)) {
      return launch(exp);
    }
    return watch(exp);
  }

  private Result launch(Experiment exp) throws Exception {
    if (exp.spec().halted()) {
      finish(exp, Phase.HALTED, "Halted", "halted before it started");
      return Result.DONE;
    }
    String api = exp.spec().effectiveApi();
    Duration maxDuration;
    try {
      maxDuration = Durations.parse(exp.spec().maxDuration);
    } catch (IllegalArgumentException e) {
      finish(exp, Phase.REJECTED, "InvalidExperiment", e.getMessage());
      return Result.DONE;
    }

    // The webhook already applied the policy; apply it again with what can be known now, in case
    // access was revoked or the webhook was bypassed. Without a recorded requester only the
    // experiment's own namespace may be targeted.
    Decision decision;
    try {
      decision = policy.evaluate(
          new Policy.Request(exp.namespace(), api, exp.spec().experiment, maxDuration),
          store.accessFor(exp.annotations()));
    } catch (PolicyDenied d) {
      finish(exp, Phase.REJECTED, "PolicyDenied", d.getMessage());
      return Result.DONE;
    }

    JsonNode body = exp.spec().experiment;
    if (api.equals(Apis.KUBERNETES) || api.equals(Apis.ATTACKS)) {
      List<Target> resolved = null;
      if (!decision.privileged()) {
        try {
          resolved = resolve(decision.targets());
        } catch (PolicyDenied d) {
          finish(exp, Phase.REJECTED, "TargetNotFound", d.getMessage());
          return Result.DONE;
        }
        decision = decision.withTargets(resolved);
      }
      body = Policy.normalise(api, body, policy.config().clusterId(), resolved);
    }

    // Record that a launch is under way before sending, so a crash mid-send is noticed rather
    // than silently sending the attack twice.
    ExperimentStatus launching = exp.status().copy();
    launching.phase = Phase.LAUNCHING;
    launching.privileged = decision.privileged();
    launching.targets = toRefs(decision.targets());
    launching.observedGeneration = exp.generation();
    launching.message = "";
    store.patchStatus(exp, launching);
    exp = exp.withStatus(launching);

    String id;
    try {
      id = gremlin.create(api, body);
    } catch (GremlinApiException e) {
      if (e.permanent()) {
        finish(exp, Phase.FAILED, "GremlinRejected", e.getMessage());
        return Result.DONE;
      }
      // Not accepted (or not known to be): back to Pending, and retry with backoff.
      ExperimentStatus pending = exp.status().copy();
      pending.phase = Phase.PENDING;
      pending.message = "sending to Gremlin failed, retrying: " + e.getMessage();
      try {
        store.patchStatus(exp, pending);
      } catch (RuntimeException pe) {
        LOG.error("{}: recording the retry", exp.key(), pe);
      }
      throw e;
    }

    Instant now = now();
    ExperimentStatus running = exp.status().copy();
    running.phase = Phase.RUNNING;
    running.attackId = id;
    running.startedAt = now.toString();
    if (!decision.maxDuration().isZero()) {
      running.haltAt = now.plus(decision.maxDuration()).toString();
    }
    setReady(running, exp.generation(), "False", "Running", "attack " + id + " is running");
    try {
      store.patchStatus(exp, running);
    } catch (RuntimeException e) {
      // An attack nobody can see or stop through Kubernetes is worse than no attack.
      LOG.error("{}: could not record attack {}; halting it", exp.key(), id, e);
      try {
        gremlin.halt(api, id, "chaos-operator could not record the attack");
      } catch (GremlinApiException he) {
        LOG.error("{}: halting unrecorded attack {}", exp.key(), id, he);
      }
      throw e;
    }
    exp = exp.withStatus(running);
    store.event(exp, "Normal", "Launched",
        "Gremlin attack " + id + " started against " + decision.targets().size() + " target(s)");
    LOG.info("{}: attack {} launched, privileged={} namespaces={}",
        exp.key(), id, decision.privileged(), decision.namespaces());
    return Result.after(nextPoll(exp));
  }

  private Result watch(Experiment exp) throws Exception {
    String api = exp.spec().effectiveApi();
    String id = exp.status().attackId;

    String reason = null;
    if (exp.spec().halted()) {
      reason = "halted: spec.halt was set";
    } else if (exp.status().haltAt != null && !now().isBefore(Instant.parse(exp.status().haltAt))) {
      reason = "halted: maxDuration reached"
          + (isEmpty(exp.status().stage) ? "" : " (Gremlin last reported stage " + exp.status().stage + ")");
    }
    if (reason != null) {
      gremlin.halt(api, id, "chaos-operator: " + reason);
      LOG.info("{}: {}; halting attack {}", exp.key(), reason, id);
      store.event(exp, "Normal", "Halted", reason);
      finish(exp, Phase.HALTED, "Halted", reason);
      return Result.DONE;
    }

    GremlinApi.Attack attack;
    try {
      attack = gremlin.get(api, id);
    } catch (GremlinApiException e) {
      if (e.notFound()) {
        finish(exp, Phase.FAILED, "AttackNotFound", "Gremlin no longer knows attack " + id);
        return Result.DONE;
      }
      throw e;
    }
    Outcome outcome = Outcome.classify(attack);
    if (outcome != Outcome.RUNNING) {
      LOG.info("{}: attack {} {} in Gremlin (stage {}, lifecycle {})", exp.key(), id, outcome, attack.stage(),
          attack.stageLifecycle());
    }
    switch (outcome) {
      case SUCCEEDED -> finishStage(exp, attack.stage(), Phase.SUCCEEDED, "Succeeded", "attack finished: " + attack.stage());
      case FAILED -> finishStage(exp, attack.stage(), Phase.FAILED, "AttackFailed", "attack failed: " + attack.stage());
      case HALTED -> finishStage(exp, attack.stage(), Phase.HALTED, "Halted", "attack halted in Gremlin: " + attack.stage());
      case RUNNING -> {
        LOG.info("{}: attack {} still running in Gremlin (stage {}, lifecycle {}); next check in {}s", exp.key(), id,
            attack.stage(), attack.stageLifecycle(), nextPoll(exp).toSeconds());
        if (attack.stage() != null && !attack.stage().equals(exp.status().stage)) {
          ExperimentStatus s = exp.status().copy();
          s.stage = attack.stage();
          store.patchStatus(exp, s);
          exp = exp.withStatus(s);
        }
        return Result.after(nextPoll(exp));
      }
    }
    return Result.DONE;
  }

  /** Halts a running attack before letting the experiment go. */
  private void finalizeDeletion(Experiment exp) throws Exception {
    if (!exp.finalizers().contains(Annotations.FINALIZER)) {
      return;
    }
    ExperimentStatus st = exp.status();
    if (!isEmpty(st.attackId) && !Phase.terminal(st.phase)) {
      try {
        gremlin.halt(exp.spec().effectiveApi(), st.attackId, "chaos-operator: experiment deleted");
      } catch (GremlinApiException e) {
        if (!e.permanent()) {
          throw e;
        }
        // Retrying cannot help, and holding the finalizer would block namespace deletion. The
        // attack still ends at its own length.
        LOG.error("{}: could not halt attack {} of a deleted experiment", exp.key(), st.attackId, e);
      }
    }
    store.removeFinalizer(exp);
  }

  /**
   * Proves every target exists in the namespace it names and pins it by UID, so the attack hits
   * that object and nothing that merely shares its name elsewhere.
   */
  private List<Target> resolve(List<Target> targets) throws PolicyDenied {
    List<Target> out = new ArrayList<>();
    for (Target t : targets) {
      Kinds.Kind kind = Kinds.ALL.get(t.kind());
      Optional<String> uid = store.uidOf(t);
      if (uid.isEmpty()) {
        throw new PolicyDenied(kind.kind() + " " + t.namespace() + "/" + t.name() + " does not exist");
      }
      if (!isEmpty(t.uid()) && !t.uid().equals(uid.get())) {
        throw new PolicyDenied(kind.kind() + " " + t.namespace() + "/" + t.name() + " has uid " + uid.get()
            + ", not " + t.uid());
      }
      out.add(t.withUid(uid.get()));
    }
    return out;
  }

  private void finishStage(Experiment exp, String stage, String phase, String reason, String message) {
    ExperimentStatus s = exp.status().copy();
    s.stage = stage;
    finish(exp.withStatus(s), phase, reason, message);
  }

  /** Moves an experiment to a terminal phase. */
  private void finish(Experiment exp, String phase, String reason, String message) {
    ExperimentStatus s = exp.status().copy();
    s.phase = phase;
    s.message = message;
    s.finishedAt = now().toString();
    s.observedGeneration = exp.generation();
    boolean bad = phase.equals(Phase.FAILED) || phase.equals(Phase.REJECTED);
    setReady(s, exp.generation(), bad ? "False" : "True", reason, message);
    if (bad) {
      store.event(exp, "Warning", reason, message);
    }
    store.patchStatus(exp, s);
  }

  private void setReady(ExperimentStatus s, long generation, String status, String reason, String message) {
    List<Condition> conditions = s.conditions == null ? new ArrayList<>() : new ArrayList<>(s.conditions);
    Condition existing = conditions.stream().filter(c -> READY.equals(c.type)).findFirst().orElse(null);
    Condition c = new Condition();
    c.type = READY;
    c.status = status;
    c.reason = reason;
    c.message = message;
    c.observedGeneration = generation;
    c.lastTransitionTime = existing != null && status.equals(existing.status) ? existing.lastTransitionTime : now().toString();
    conditions.removeIf(x -> READY.equals(x.type));
    conditions.add(c);
    s.conditions = conditions;
  }

  private Duration nextPoll(Experiment exp) {
    Duration next = pollInterval;
    if (exp.status().haltAt != null) {
      Duration until = Duration.between(now(), Instant.parse(exp.status().haltAt));
      if (until.compareTo(next) < 0) {
        next = until.compareTo(Duration.ofSeconds(1)) < 0 ? Duration.ofSeconds(1) : until;
      }
    }
    return next;
  }

  private Instant now() {
    return clock.instant().truncatedTo(ChronoUnit.SECONDS);
  }

  private static List<TargetRef> toRefs(List<Target> targets) {
    return targets.stream().map(t -> new TargetRef(t.namespace(), t.kind(), t.name(), t.uid())).toList();
  }

  private static boolean isEmpty(String s) {
    return s == null || s.isEmpty();
  }
}
