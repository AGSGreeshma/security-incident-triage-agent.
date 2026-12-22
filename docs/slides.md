# Slide outline - Team Gamma, Security Incident Triage Agent

Written for: whoever builds the deck. Seven slides, about eight minutes with
the live demo in the middle. Speaker notes are the indented lines; the bullets
are what goes on the slide.

---

## 1. The problem

- A mid-size SOC takes **thousands of alerts a day**. Most are noise. The ones
  that matter arrive as a dozen separate alerts, minutes apart, from different
  sensors.
- An analyst's first hour goes on the work a machine should do: grouping,
  looking up indicators, writing down what was already obvious.
- Nobody will let a machine *act*, and they are right not to.

  > The interesting problem is not "can a model triage an alert". It is: what
  > would have to be true before you let one propose containment on your
  > network. That question is what the whole system is shaped around.

---

## 2. What it does

- Ingests alerts, **correlates** them into incidents with a timeline.
- **Enriches** indicators from threat intel and MITRE ATT&CK, cached.
- **Triages**: severity and confidence, with cited evidence for every claim.
- **Proposes containment as a dry run** - and stops.
- Writes every step to an **append-only, hash-chained audit log**.

  > Five stages, and the fourth one stops. That is the design, not a
  > limitation we ran out of time to remove.

---

## 3. Architecture

A diagram, left to right. Copy it from the README.

```
alerts --> Redpanda --> ingest --> OpenSearch
                           |
                           v
                      correlate --> incidents (Postgres)
                           |
                           v
      intel (MCP) --> triage (LangGraph) --> verdict + citations
       cache: Redis         |
                            v
                   containment planner --> plan (dry run)
                            |
                     [ APPROVAL GATE ]  <-- separate analyst credential
                            |
                            v
                   executor --> sandbox (simulated)
                            |
                            v
                      audit log (hash chain) --> /audit/verify
```

- **Every** model call goes through the LiteLLM gateway. No provider SDK
  anywhere in the codebase.
- Alert text, log fields and intel responses are **untrusted data**. They are
  parsed into typed fields; free text never reaches a prompt.
- The console holds the analyst's read token and nothing else. It never holds
  the executor or service credential.

  > The three things worth defending on this slide: one egress point for
  > models, untrusted data never becomes instructions, and the console cannot
  > authorise anything.

---

## 4. Live demo

No slide. Switch to the console. See `DEMO.md`.

- Queue -> incident -> evidence -> plan -> approve -> execute -> verify.
- About four minutes.

  > Open the console *before* the talk starts. Have the screenshots open in a
  > second tab.

---

## 5. The failure path

- Threat intel goes down mid-run. The cache absorbs a short outage; when the
  outage outlasts it, enrichment comes back incomplete.
- The model still says **0.86**. The system records **0.53**, applies the
  penalty, and flags the incident.
- That drop takes it below the automation threshold, so it goes to a **human**
  instead of being acted on.
- The gateway going down does the same thing for a different reason:
  `needs_human`, with the reason written down. A model that cannot answer
  never becomes a silent auto-close.

  > This is the slide that makes the rest credible. Anyone can show a happy
  > path. Run it live - `make demo-intel-down` takes fifteen seconds.

---

## 6. Results

From `docs/evals/`, the saved reports. Quote the live one.

| | fake model | live (`openai/gpt-4.1`) |
|---|---|---|
| severity agreement | 100% | 67% exact, 100% within one rank |
| false positives | 0% | 0% |
| false negatives | 0% | 0% |
| mean time to triage | 0.6s | 4.0s |
| cost per incident | simulated | ~$0.010 |
| verdicts without citations | 0 | 0 |

- 53 alerts collapsed into **9 incidents**, 3 of them multi-alert.
- 1595 Python tests, 166 console tests, 20 end-to-end tests against the live
  stack, zero serious or critical accessibility violations.

  > Say the next sentence out loud, do not leave it on the slide only: three
  > scored incidents, synthetic data, labelled by the people who generated it.
  > The one real number here is that nothing was escalated that should not
  > have been, and nothing was closed that should not have been.

---

## 7. Limits, and what is next

**Limits** (also in the README, in more detail):

- The dataset is synthetic; the intel fixtures were written by hand, not
  recorded from real APIs.
- The executor targets a **simulated** environment. Nothing touches a network.
- Confidence is the model's own number, adjusted for enrichment gaps. It is
  not a calibrated probability.
- No object-lock mirror of the audit log: no store that actually enforces it
  could be pulled, and a mock would not be WORM.

**Next**:

- Triage as a stream worker, like the planner already is.
- Real intel keys, fixtures recorded from real responses.
- Calibrate confidence against outcomes once there are outcomes.
- An off-host audit checkpoint, so a truncated tail cannot verify clean.

  > End on the limits slide deliberately. The audience for this is people who
  > would have to trust it.
