# Interview Deep Dive — REUSABLE TEMPLATE

> Copy this file into any project, rename to `INTERVIEW_DEEP_DIVE.md`, and fill
> the `[[ ... ]]` placeholders. Delete rows/sections that don't apply.
>
> **HOW TO USE THIS TEMPLATE (read once, then delete this box):**
> 1. Every answer must be grounded in what your code ACTUALLY does — build the
>    "Ground Truth" table (§0.1) FIRST, before writing any answer.
> 2. For every question, fill four slots: *what they're testing*, ✅ strong
>    answer, ❌ weak answer, ▶ the follow-up that's coming. The follow-up is the
>    most important slot — interviewers kill you on question 2, not question 1.
> 3. The rule that makes this whole doc work: **volunteer a weakness before
>    they find it.** Every section should have at least one honest caveat.
> 4. Never write a number you can't reproduce. Mark unmeasured things as
>    "estimated / not measured."

---

## 0. Ground Truth (fill this FIRST — everything else depends on it)

### 0.1 What's real vs. fallback vs. simulated
> The single most important table. An interviewer clones your repo; this is
> what they'll find. Be brutally honest — honesty here is a scoring signal.

| Component | Status (✅ real / ⚠️ fallback / 🟡 simulated / ❌ missing) | What you can honestly claim | Caveat to volunteer |
|---|---|---|---|
| [[component]] | [[status]] | [[claim]] | [[caveat]] |

### 0.2 Measured numbers (only what you've actually run)
| Metric | Value | How measured | Caveat (hardware / data / scope) |
|---|---|---|---|
| [[metric]] | [[value]] | [[benchmark/command]] | [[caveat]] |

### 0.3 Known gaps (say these before you're asked)
- [[gap 1 + one-line plan to fix]]
- [[gap 2 + plan]]

---

## Part 0 — How this interview works (keep as-is; universal)

Three loops run behind every project question:
| Loop | The real question | How to win it |
|---|---|---|
| Verification | "Did you actually build this?" | Specific numbers, file names, bugs you hit |
| Depth | "Do you understand *why*, not just *what*?" | Explain the alternative you rejected and why |
| Judgment | "Would I trust you to own something?" | Volunteer limitations before being asked |

Highest-scoring behaviour: name your own weakness first, then the fix.
Lowest-scoring behaviour: defending a number you can't derive.

---

## Part 1 — The Question Ladder

> For EACH question use this micro-format:
> **Q: "[[question]]"** — *Testing: [[what]].*
> ✅ **Strong:** [[answer grounded in ground truth]]
> ❌ **Weak:** [[the answer that loses the room]]
> ▶ *Follow-up:* "[[next question]]" → [[your answer / where to be honest]]

### 1.1 Screening (recruiter / first 5 min)
- What is [[project]]? (compress to one sentence)
- Why did you build it?
- What did *you* build vs. use a library for? *(never claim you wrote what you imported)*
- How long did it take?

### 1.2 Fundamentals (are you hollow?)
- What problem does it solve, and for whom? *(the user, not the tech)*
- Walk me through the end-to-end flow. *(name the components/data stores)*
- Explain your core metric / central abstraction.
  - ▶ *Always-comes follow-up:* "Where did those numbers/weights/thresholds come from?"

### 1.3 [[Domain]] depth (e.g. ML / OS / distributed / compiler)
> One question per core technique you used. For each: define it in one breath,
> then state its weakness.
- Explain [[technique 1]]. → weakness?
- Why [[technique 2]] as well / instead? → what does it catch that the other misses?
- Why [[paradigm — e.g. unsupervised]] at all? → the constraint that forced it
- [[technique 3]] — why this and not [[alternative]]?
- What's the fundamental limitation of [[your core approach]]?

### 1.4 Systems & scale
- How does this scale to [[10–1000×]]? *(diagnose YOUR bottleneck; don't hand-wave "add X")*
  - ▶ "What breaks first?"
- [[Concurrency / consistency / idempotency question specific to your system]]
- How do you handle [[backpressure / failure / partial writes]]?
- Schema/interface evolution — what breaks when an input changes?
- Where does state live, and why does that matter for scaling?

### 1.5 [[Specialty]] depth *(lead here if it matches the role)*
> e.g. Agentic/LLM, or GPU, or realtime, or security. Put your differentiator here.
- What makes this genuinely [[X]] and not just [[the shallow version]]?
- How do you keep [[the risky part]] safe / correct / bounded?
- How do you evaluate [[the non-deterministic / hard-to-measure part]]?
  - ▶ "What are your numbers?" → state them WITH sample size / caveat
- Why [[your architecture]] and not the simpler [[alternative]]?
- Cost / latency control?

### 1.6 Staff-level / judgment
- Biggest weakness of this project? *(pick a real one + the fix)*
- What would you cut?
- You have 3 more months — what do you build? *(ideally: not a new feature)*
- How do you *know* it works?

---

## Part 2 — Trade-off Questions (the differentiator)

> The highest-signal section. For EACH major decision use:
> **[[Decision]]: [[what you chose]] vs [[alternatives]]**
> ✅ chose X because [[reason]]; alternative Y is better when [[condition]];
> I'd switch to Y the moment [[trigger]].
> ▶ *Trap:* "[[so why not the obvious one?]]" → [[answer]]

List every real fork you hit. Common ones by domain:
- **Data store:** [[your choice]] vs [[columnar]] vs [[relational]]
- **Transport / queue:** [[your choice]] vs [[managed]] vs [[alternative]]
- **Heuristic vs ML** for [[the scored thing]]
- **Rules vs ML** for [[the explainable thing]]
- **Local vs hosted** [[model/service]] *(data residency + cost + quality)*
- **Fallback vs fail-closed** on [[dependency]] down
- **Automation vs human-in-the-loop** for [[consequential action]]
- **Batch vs streaming / per-item** *(latency vs throughput)*
- **[[Your language]] vs [[faster language]]** in the hot path
- **[[Model/algo A]] vs [[B]] vs [[C]]** for [[task]]
- **[[Frontend/state/infra choice]]** vs [[alternative]]

*(Aim for 8–12 filled trade-offs. Each must name a real alternative and a real
switch condition — "it's just better" scores zero.)*

---

## Part 3 — "How would this work in the real world?"

### 3.1 Who actually uses it (personas + what each wants)
- [[persona 1]] — wants [[X]]; served by [[your feature]]
- [[persona 2]] — wants [[Y]]

### 3.2 Where it sits in a real stack
```
[[upstream sources]] → [[your project]] → [[downstream systems]]
```
State what you are and what you're NOT (collector? brain? enforcement point?).

### 3.3 Realistic rollout / adoption path
> Shows you know trust is earned incrementally.
- Stage 1 — [[shadow / read-only / dry-run]]
- Stage 2 — [[warm-up / limited]]
- Stage 3 — [[human-in-the-loop]]
- Stage 4+ — [[full / autonomous, with guardrails]]

### 3.4 What breaks in the real world (volunteer these)
- [[messy real data]]
- [[scale reality vs your measured number]]
- [[failure mode specific to your domain]]
- [[trust / adoption failure mode]]

### 3.5 Compliance / audit / ops *(if relevant)*
What's logged, what's missing (auth? retention? tamper-evidence?).

---

## Part 4 — "Why is this better than [[incumbent products]]?"

> **This is a TRAP. Do not claim superiority over mature products.**

### 4.1 Honest positioning (say this)
> "It isn't better than [[Incumbent]], and I wouldn't pitch it that way. What it
> explores is [[the specific idea/differentiator]] — [[why that's interesting]]."

### 4.2 Where it's genuinely differentiated
| Capability | Typical [[incumbent]] | [[Your project]] |
|---|---|---|
| [[axis 1]] | [[theirs]] | [[yours]] |

### 4.3 What they have that you don't (volunteer it)
[[scale, integrations, validation on real data, support, certifications...]]

### 4.4 If pushed: "so why would anyone use yours?"
> Reframe from **product** to **idea/prototype**: "As a product today, they
> wouldn't — [[honest reason]]. As a prototype of [[the idea]], the interesting
> part is [[X]], and that pattern generalizes to [[beyond this domain]]."

---

## Part 5 — Behavioral (project edition)

> Build each from a REAL event. Structure every answer: symptom → root cause →
> why it mattered → fix → prevention.
- "A bug you're proud of finding." → [[your best debugging story]]
- "A time you were wrong." → [[a wrong assumption you corrected — e.g. a too-good result you distrusted]]
- "A hard technical decision." → [[a real trade-off with a measurement]]
- "What did you learn?" → [[ideally: something measurement taught you that intuition got wrong]]
- "What would you do differently from the start?" → [[architecture / testing / scope]]

---

## Part 6 — Traps & how to survive them

| Trap | What they're doing | Your move |
|---|---|---|
| "So it's basically just [[trivialization]]?" | composure + can you defend it | Concede the true part, defend the real part calmly |
| "Why should I believe [[your number]]?" | rigor | State the exact scope/caveat; don't defend beyond the data |
| Silence after your answer | will you ramble? | Stop. Ask "want me to go deeper anywhere?" |
| "Isn't this just a wrapper around [[library]]?" | do you know your own contribution? | Name precisely what YOU built vs. imported |
| "[[Your metric]] seems too good." | honesty | Agree instantly; state the limitation yourself |
| Asks about something you didn't build | will you bluff? | "I didn't build that. Here's how I'd approach it…" |

---

## Part 7 — Questions to ask THEM

> Signal seniority. Tie to real engineering concerns in your domain.
- [[question about how they handle the hard problem your project touches]]
- [[question about evaluation / reliability / drift / ownership]]
- "What do the first 90 days look like for someone joining this team?"
- Avoid: "what does your team do?" (no research) and comp in round one.

---

## Part 8 — Final drill (one breath each)

> 10–12 questions distilled from everything above. If you hesitate on any, that's
> your study list.
1. [[core technique A — why?]]
2. [[core technique B — why?]]
3. [[key design choice — why?]]
4. [[what your safety/correctness mechanism gates]]
5. [[your throughput/perf number + its caveat]]
6. [[your bottleneck]]
7. [[what makes it genuinely [[specialty]]]]
8. [[how the risky part is kept safe]]
9. [[biggest weakness]]
10. [[vs incumbent — the honest one-liner]]
11. [[best bug]]
12. [[what's real vs simulated]]

---

## Companion prompt — run a mock interview against this doc

> Paste into any LLM to be interviewed. Feed it your §0 Ground Truth so it can
> catch bluffs.

```
You are a Senior Staff Engineer (12+ yrs) at a top company interviewing me about
my project [[NAME]]. Ask ONE question at a time, ramp easy→hard (intro →
fundamentals → [[domain]] depth → systems → trade-offs → judgment), and always
ask the natural FOLLOW-UP. Test honesty against the GROUND TRUTH below — if I
claim something it contradicts, challenge me. Use occasional pushback/silence.
Don't answer for me. ~15 questions, then score me /10 on depth, honesty, and
communication, with my 3 strongest and 3 weakest moments.

GROUND TRUTH:
[[paste your §0 tables: what's real, measured numbers, known gaps]]
```

---

*Pair every project's deep-dive with: a one-page quick-reference (pitch +
honesty ledger + numbers) and a BENCHMARKS file (measured results + method).
When any doc conflicts with the Ground Truth (§0), the Ground Truth wins — it's
written to the code.*
