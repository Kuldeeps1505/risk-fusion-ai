# Deploy RiskFusion on Vercel + Render

> **Honest summary:** the **frontend** deploys to Vercel cleanly. The **backend**
> deploys to Render, but only a **"lite" version** — Elasticsearch must be a
> managed service (Render has none), and **Kafka, Ollama, and SecBERT do not run**
> in this footprint. The app degrades gracefully, so the lite version is a real,
> working demo — just know exactly what's on and off before you show it.

---

## 1. What can and cannot go where

| Component | Vercel | Render | Reality |
|---|---|---|---|
| React/Vite frontend | ✅ perfect | — | Static build, always-on, free |
| FastAPI backend | ❌ (not for a stateful ML app) | ✅ | Render web service |
| **Elasticsearch** | ❌ | ❌ **no managed ES** | Use **Bonsai** or **Elastic Cloud** (external) |
| Kafka | ❌ | ❌ (free tier) | **Turn off** — it's an optional pipeline |
| Ollama / Mistral | ❌ | ❌ (needs ~4GB) | **Turn off** → built-in fallback playbooks |
| SecBERT / torch | ❌ | ❌ (~2GB, OOM) | Already TF-IDF fallback; excluded from `requirements-cloud.txt` |

**So the deployable shape is:**
```
Vercel (frontend)  ──HTTPS──►  Render (FastAPI lite)  ──►  Bonsai/Elastic Cloud (managed ES)
                                     │
                          Kafka OFF · Ollama OFF (fallback playbooks) · SecBERT OFF (TF-IDF)
```

What still works in lite mode: ingestion, anomaly detection (IForest+ECOD),
UEBA, fidelity/verdicts, correlation, the agentic layer (deterministic path),
and template-based playbooks. That's the whole core.

---

## 2. Elasticsearch — the one hard dependency

Your `ESClient` passes only a host URL (no `api_key`/`basic_auth`). So pick a
provider whose URL **embeds basic-auth credentials** — then **no code change** is
needed.

**Recommended: Bonsai (bonsai.io)** — free sandbox tier, gives a URL like:
```
https://USER:PASS@your-cluster-1234.us-east-1.bonsaisearch.net:443
```
Put that whole string in `ELASTICSEARCH_HOST` and you're done.

> **Elastic Cloud** works too but authenticates via API key / Cloud ID, which
> your client does *not* pass — you'd have to edit `elasticsearch_client.py` to
> accept `ELASTIC_API_KEY`. Bonsai avoids that. (Bonsai sandbox has index/shard
> limits; fine for a demo, and you may need to trim which indices you create.)

---

## 3. Deploy the backend (Render)

A `render.yaml` blueprint is already in the repo root.

1. Push your repo to GitHub.
2. Render → **New → Blueprint** → select the repo. It reads `render.yaml`:
   - root dir `backend`, build `pip install -r requirements-cloud.txt`,
     start `uvicorn app.main:app --host 0.0.0.0 --port $PORT`, health `/health`.
3. In the service's **Environment**, set:
   | Key | Value |
   |---|---|
   | `ELASTICSEARCH_HOST` | your Bonsai URL (with user:pass) |
   | `OLLAMA_URL` | *(leave empty → fallback playbooks)* |
   | `ABUSEIPDB_API_KEY` | *(optional)* |
4. Deploy. First build takes a few minutes. Test: `https://riskfusion-api.onrender.com/health`.

> **RAM warning:** Render free = **512 MB**. pandas+sklearn+pyod+xgboost+shap
> together are borderline. If the deploy OOMs (exit 137 in logs), either upgrade
> to a paid instance or remove `shap` from `requirements-cloud.txt` (SHAP
> explanations then fall back to rule-based — the code handles it).

> **Cold start:** free Render services **spin down after ~15 min idle** and take
> **30–60 s** to wake. Fine for a portfolio demo; say so if presenting live.

---

## 4. Deploy the frontend (Vercel)

A `frontend/vercel.json` is already in the repo.

1. Vercel → **Add New → Project** → import the repo.
2. Set **Root Directory = `frontend`** (important — the app isn't at repo root).
   Vercel auto-detects Vite (build `npm run build`, output `dist`).
3. Add an **Environment Variable**:
   | Key | Value |
   |---|---|
   | `VITE_API_BASE_URL` | `https://riskfusion-api.onrender.com` |
   *(your Render URL, no trailing slash — the client falls back to `/api` if unset, which won't work cross-origin, so this is required)*
4. Deploy → you get `https://your-app.vercel.app`.

---

## 5. Make them talk (CORS) — already handled

`main.py` sets `CORSMiddleware(allow_origins=["*"])`, so the Vercel origin can
call Render out of the box. **Tighten it before calling this "production":**
```python
allow_origins=["https://your-app.vercel.app"]
```
Wildcard CORS on an unauthenticated API means anyone can drive your backend.

---

## 6. Order of operations (do it in this sequence)

1. **Bonsai** cluster → copy the credentialed URL.
2. **Render** backend → set `ELASTICSEARCH_HOST` → deploy → confirm `/health`
   returns `"elasticsearch":"connected"`.
3. **Vercel** frontend → set `VITE_API_BASE_URL` to the Render URL → deploy.
4. Open the Vercel URL, upload a small log file (**< 1 MB** — see gotchas), run
   detection, confirm data flows.

---

## 7. Gotchas (the things that will actually bite you)

- **No auth on 140 endpoints.** A public Render URL means anyone can hit
  `/agent/*`, `/ingest`, etc. Actions are *simulated* so it's not destructive,
  but don't call it production. This is the top thing to fix (JWT + RBAC).
- **Upload size.** The frontend posts whole files. Render's proxy is generous,
  but keep demo uploads modest; ingest is fast (~3k events/s) so a few thousand
  rows is plenty. (The old nginx 1 MB limit doesn't apply here — you're not
  using nginx.)
- **First request after idle is slow** (Render cold start). Hit `/health` once
  to warm it before a live demo.
- **Bonsai index/shard limits.** The app creates ~11 indices. On a free sandbox
  you may hit shard caps — create indices lazily or drop the ones you won't demo.
- **`git` LFS / model files.** `models/` holds pickles + a 535 KB catalog JSON;
  fine to commit. Don't commit `fidelity_model.pkl` if you want the cloud
  instance to train fresh — or do commit it for an instant-on demo.
- **Playbooks look canned** in lite mode (no Ollama) — that's the fallback
  template. Expected; mention it.

---

## 8. If you outgrow the free tiers

- **Kafka:** Upstash Kafka (serverless, free tier) → set the bootstrap servers
  and run `kafka_consumer` as a **second Render service** (a background worker).
- **LLM:** point `OLLAMA_URL` at any OpenAI-compatible endpoint, or move to the
  AWS/Bedrock path in `AWS_DEPLOYMENT.md`.
- **Everything, properly:** the AWS Learner Lab plan (`AWS_DEPLOYMENT.md`) is the
  "real" deployment — this Vercel+Render path is the fast, free, always-on
  portfolio demo.

---

## 9. What to say about this deployment in an interview

> "The frontend's on Vercel, the API on Render, and Elasticsearch on a managed
> host. It's a deliberately reduced footprint — Kafka, the local LLM, and SecBERT
> are disabled because they don't fit free-tier RAM, and the app degrades
> gracefully to them being off. So it's a live demo of the core detection +
> agentic pipeline, not the full streaming system. The honest limitations are no
> auth and simulated enforcement, which I'd close before calling it production."

That framing — knowing precisely what's on, off, and why — scores better than a
deployment you can't characterize.
