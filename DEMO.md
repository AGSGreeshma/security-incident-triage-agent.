# Demo script - about five minutes

Written for: whoever is driving the showcase demo, reading this with a
terminal open.

Everything below has been run end to end twice from clean state; the
transcripts are in [`docs/rehearsals/`](docs/rehearsals/). Expected output is
quoted so you can tell at a glance whether a step did what it should.

---

## Before you start (about 3 minutes, do it beforehand)

```bash
make demo
```

One command. It wipes to clean state, starts the whole stack including the
console container, replays 53 alerts on the dataset's own clock, triages
everything, proposes containment, and prints the console URL and the sign-in
credentials. It takes about 75 seconds on a warm machine, four minutes if the
images need building.

It ends like this:

```
========================================================================
  READY
========================================================================

  alerts ingested:     53
  incidents:           9 (3 with more than one alert)
  triaged:             3   (deterministic fake model)
  plans proposed:      2 of 2 needs_action incidents

  console:   http://127.0.0.1:3001
  API:       http://127.0.0.1:8080/docs

  sign in with the analyst token. It reads; it cannot approve.
    API_ANALYST_TOKEN    <token>
    ...
```

Then, for the numbers on the dashboard:

```bash
make eval-save          # the fake-model eval, no network, no cost
make eval-save-live     # through the gateway; needs OPENAI_API_KEY, costs ~$0.03
```

Sign in to the console in the browser you will present from, so the demo does
not start with a login form and a typo.

**If you have five minutes and no machine:** every step below is captured in
[`docs/screenshots/`](docs/screenshots/), numbered in demo order. See
[Fallback](#fallback) at the end.

---

## 1. The architecture (30 seconds)

One slide. See [`docs/slides.md`](docs/slides.md).

Say: alerts arrive on Redpanda and land in OpenSearch; a correlator collapses
them into incidents; triage calls a model **only** through the LiteLLM
gateway; containment is proposed as a dry run and runs only against an
approval bound to the exact plan hash; everything is written to a hash-chained
audit log.

---

## 2. The queue (60 seconds)

Open **http://127.0.0.1:3001/queue**.

> Screenshot: `02-queue.png`

Nine incidents from fifty-three alerts. Point at:

- the ordering: severity first, then time;
- the two criticals, each with an alert count in the teens;
- one `auto closed` with a written reason - an incident nobody needs to look at;
- the decision and severity filters.

Say: the severity glyph is a glyph *and* a word. Nothing on this console is
conveyed by colour alone.

---

## 3. One incident (90 seconds)

Click the first critical. (`INC-cde094039945` in the rehearsal runs - the id
changes only if the dataset is regenerated.)

> Screenshot: `03-incident.png`

Walk it top to bottom:

- **The verdict.** Severity, confidence, and the model that answered.
- **The rationale.** Written by the model, rendered as plain text, never as
  markup.
- **The timeline.** Fourteen to eighteen events. Click any row: it opens the
  alert behind it, fields only - the raw event never leaves the server.
- **The evidence panel.** Every citation is clickable and resolves to the
  alert or the cached enrichment record behind it. A citation whose enrichment
  has expired says so instead of silently showing nothing.
- **Entities**, including the ones correlation deliberately ignored, with the
  reason it ignored them.
- **MITRE techniques**, with tactics.

Then the Langfuse trace: **http://localhost:3000**, one trace per incident,
spans for enrich / correlate / triage / plan, with cost and latency on each.

---

## 4. The auto-closed incident (20 seconds)

Back to the queue, filter to `auto closed`, open it.

Say: the system closed this by itself, and wrote down why. The confidence is
high, every indicator came back clean, and the reason is in words an analyst
can disagree with. Auto-close is not silence.

---

## 5. The failure path, live (45 seconds)

In the terminal:

```bash
make demo-intel-down
```

> Screenshot: `05-failure-intel.png`

It prints the verdict before and after. Expected:

```
  before
    decision               needs_action
    confidence             0.86
    enrichment_complete    True

  blocking: virustotal, abuseipdb (every lookup times out)
  ...
  after
    decision               needs_human
    confidence             0.527
    model_confidence       0.86
    penalty                0.333
    enrichment_complete    False
    failed_sources         ['abuseipdb', 'virustotal']
```

Reload the incident in the console. The badge **enrichment incomplete** is on
the queue row; the incident shows the penalty with the model's own figure next
to the recorded one; the evidence panel names the sources that failed.

Say: the model still said 0.86. The system recorded 0.53, because two of its
sources were guessing. That drop took the incident below the automation
threshold, so it went to a human instead of being acted on.

Put it back:

```bash
make demo-intel-restore
```

**The second failure path**, if there is time or if someone asks:

```bash
make demo-gateway-down      # stops the LiteLLM container
```

The verdict becomes `needs_human` with `failure: gateway_unavailable` and the
reason names both models it tried. No containment is planned off a verdict
nobody produced. `make demo-gateway-restore` puts it back.

---

## 6. Approve, execute, verify (60 seconds)

Back to the critical incident, **Containment plan**.

Each action shows its target, its dry-run result, how reversible it is, its
blast radius, and whether it needs senior approval.

1. Press **Approve**. The confirm step shows the **full 64-character plan
   hash** and every target.

   > Screenshot: `04-plan-confirm.png`

2. First, paste the *read* token on purpose. The server refuses:

   > Screenshot: `06-failure-refused.png`

   *"this credential may not approve. Approving containment requires a
   separate analyst credential from reading."*

   Say: the console did not decide that. It asked, and showed the answer.

3. Now the approval token. The panel shows who approved, an expiry countdown,
   and **single-use**.

4. Press **Execute**. Each action reports its result against the sandbox.

5. Press Execute again. Refused: *"this approval was already used ... -
   approvals are single-use."*

6. Go to **Audit** and press **Verify**.

   > Screenshot: `07-audit-verify.png`

   `INTACT`, with the entry count and the head hash. Filter by the incident id
   to see its own entries: `triage_completed`, `plan_proposed`, `dry_run`,
   `approval_granted`, `execution_completed`.

---

## 7. The numbers (30 seconds)

Open **Metrics**.

> Screenshot: `08-metrics.png`

Alerts per hour, auto-closed share, p95 triage latency, cost per incident,
severity agreement, enrichment-degraded share. Then the gate panel: executions
refused first, approvals granted, and the chain state.

Say two things plainly:

- Every number is computed from stored records. Nothing here is hard-coded.
- Severity agreement comes from the last saved **eval**, against a **synthetic**
  dataset of about fifty alerts labelled by the same people who generated them.
  It is a regression check, not a claim about real traffic. The page says so
  under the figure.

---

## If something goes wrong on the day

| Symptom | Do this |
|---|---|
| Console shows a refusal banner | Read it out. It is the server's sentence, and it is part of the point. |
| `make demo` hangs on "waiting for the services" | Docker Desktop restarted. `docker compose ps`, then rerun `make demo`. |
| Port 8080 already bound | Something else owns it. `API_PORT=8099 make demo`, and open the console as usual. |
| The approval countdown says 14:xx | Expected. `APPROVAL_TTL_MINUTES=1` is only for the expiry test. |
| Nothing is in the queue | Replay or correlation did not finish. `make incidents`, then `make demo`. |
| The demo is beyond saving | Go to the screenshots. They cover every step above. |

<a name="fallback"></a>

## Fallback

`docs/screenshots/` holds one capture per step, numbered in demo order:

| File | Step |
|---|---|
| `01-login.png` | sign-in |
| `02-queue.png` | the queue |
| `03-incident.png` | one incident, full page |
| `04-plan-confirm.png` | the confirm dialog, full hash and targets |
| `05-failure-intel.png` | the degraded verdict in the terminal |
| `06-failure-refused.png` | the server refusing a read credential |
| `07-audit-verify.png` | the chain verifying INTACT |
| `08-metrics.png` | the dashboard |
| `09-queue-degraded.png` | the queue with "enrichment incomplete" |

Regenerate them with the stack up:

```bash
cd console && node scripts/screenshots.mjs
```

**If the live demo has to be abandoned**, present from the screenshots in that
order and say what each one shows - the script above is written so it reads
the same either way. Do not try to fix the stack on stage; the audit chain and
the approval gate are the parts worth talking about, and neither needs a
working browser to explain.
