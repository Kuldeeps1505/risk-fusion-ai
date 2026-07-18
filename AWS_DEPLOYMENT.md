# RiskFusion AI — AWS Deployment Guide

> Target environment: **AWS Academy Learner Lab** ($199 credit, college / Skill Builder course)
> Region: **us-east-1** (Learner Lab is pinned here)
> Goal: Deploy RiskFusion AI on AWS, demonstrate real cloud-native services for the course,
> and turn three Phase 4 items (auth, genuine autonomous response, real cloud-domain data)
> from *simulated* into *genuine* — all inside the $199 credit.

---

## 0. Read This First — Learner Lab Reality Check

AWS Academy Learner Lab is **not** a normal AWS account. Plan around these facts or you will lose a weekend to confusion:

| Fact | Consequence for RiskFusion |
|---|---|
| **Session timer (~4h)** — everything **stops** when the lab session ends | No 24/7 public URL from the lab. Start the EC2 instance at the beginning of a work/demo session, stop it when done. **EBS data persists** across sessions, so your ES indices survive. |
| **Instances stop, they don't terminate** (usually) | Your configured stack is still there next session — just `docker compose up` again. |
| **IAM is locked to `LabRole`** — you cannot create IAM users/roles | Use `LabRole` for the EC2 instance profile. **App-level auth must be built in code (JWT), not Cognito.** |
| **Bedrock / Cognito / MSK typically blocked** | LLM playbooks stay on **Ollama (self-hosted)** or an **external API**; auth is **FastAPI JWT + RBAC**; streaming is **self-hosted Kafka (KRaft mode)**, not MSK. |
| **Region pinned to us-east-1** | Don't fight it. Build everything here. |
| **Credit is ~$199 and metered** | The auto-stop actually protects your budget. Biggest risk is leaving a large instance or a NAT Gateway running. |

**What IS reliably available in Learner Lab (and we use):** EC2, EBS, S3, VPC + Security Groups + NACLs, CloudTrail, CloudWatch (Logs/Metrics/Alarms), Lambda, ECR, CloudFormation, Systems Manager (SSM Parameter Store). That is more than enough for a serious, defensible deployment.

> **First 5 minutes of every lab session:** open the AWS console → confirm region is `us-east-1` → note the **credit remaining** shown in the Learner Lab banner. That number is your real budget meter (Learner Lab does not give you normal Billing/Budgets access).

---

## 1. Architecture

### 1.1 What runs where

```
                    ┌─────────────────────────────────────────────┐
   ALWAYS-ON  ───►  │  S3 (static site)  +  CloudFront (CDN + TLS) │   Frontend (React build)
   (cheap)          └───────────────────────┬─────────────────────┘   ~$1–3/mo, survives lab shutdown
                                             │  HTTPS  /api → backend
                                             ▼
                    ┌─────────────────────────────────────────────┐
   SESSION-ONLY ►   │            EC2  (t3.large, us-east-1)         │   Start on demo, stop after
   (start/stop)     │  docker compose:                             │
                    │   ├── FastAPI backend (Uvicorn)  :8000       │
                    │   ├── Elasticsearch 8.11 (512MB–1GB heap)    │
                    │   ├── Kafka (KRaft, no Zookeeper) :9092       │
                    │   ├── kafka_consumer (detection worker)      │
                    │   └── Ollama (optional; else fallback)       │
                    │  Instance profile: LabRole (boto3 → AWS)     │
                    └───────┬───────────────┬─────────────────────┘
                            │               │
              boto3 (real AWS actions)      │  reads
                            │               ▼
        ┌───────────────────┴────┐   ┌──────────────────────┐
        │  EC2 Security Group    │   │  CloudTrail → S3      │   Real cloud-domain events
        │  (GENUINE IP blocking) │   │  (real IAM/S3/EC2     │   ingested by the pipeline
        │  Lambda (optional      │   │   API activity)       │
        │  enforcement hook)     │   └──────────────────────┘
        └────────────────────────┘
                            │
                            ▼
                   CloudWatch Logs + Metrics + Alarms  (observability)
```

### 1.2 Service mapping — self-hosted → AWS-native

This table is also your **course narrative**: "here is every AWS service I used and why."

| RiskFusion component | Local (today) | AWS deployment | Skill Builder service |
|---|---|---|---|
| Frontend | Vite dev server | **S3 static hosting + CloudFront** | S3, CloudFront |
| Backend API | local uvicorn | **EC2** (Docker) | EC2, VPC, Security Groups |
| Event store | local Elasticsearch | ES on EC2 (or OpenSearch if unlocked) | EC2 / OpenSearch* |
| Streaming | local Kafka | **Kafka KRaft on EC2** (MSK if unlocked) | EC2 / MSK* |
| LLM playbooks | Ollama | Ollama on EC2 **or** external API (Bedrock if unlocked) | EC2 / Bedrock* |
| **Cloud-domain data** | mock CloudTrail generator | **REAL CloudTrail → S3** | CloudTrail, S3 |
| **Genuine IP block** | write to ES index (fake) | **Security Group / NACL rule via boto3** | EC2 API, IAM (LabRole) |
| Container images | local build | **ECR** | ECR |
| Config / secrets | `.env` | **SSM Parameter Store** | Systems Manager |
| Observability | print logs | **CloudWatch Logs + Metrics + Alarms** | CloudWatch |
| Infra provisioning | manual | **CloudFormation / Terraform** | CloudFormation |
| Enforcement hook | n/a | **Lambda** (optional, triggered by agent) | Lambda |

`*` = commonly blocked in Learner Lab; listed as the "if you get a standard account" upgrade path (Section 8).

---

## 2. Cost & Credit Management (the part that actually matters)

Your enemy is **idle 24/7 compute**, not the demo itself. Learner Lab's auto-stop is your friend.

### 2.1 Approximate cost (us-east-1, on-demand)

| Resource | If left ON 24/7 | With start/stop (~3h/day) |
|---|---|---|
| EC2 **t3.large** (2 vCPU, 8 GB) | ~$60/mo | ~$8/mo |
| EBS gp3 30 GB | ~$2.5/mo | ~$2.5/mo (persists even when stopped) |
| S3 + CloudFront (static frontend) | ~$1–3/mo | ~$1–3/mo |
| ECR (1–2 GB images) | ~$0.20/mo | ~$0.20/mo |
| CloudWatch (light) | free tier → ~$0–2/mo | ~$0–2/mo |
| Data transfer (demo) | ~$1/mo | ~$1/mo |
| **Total** | **~$67/mo** → $199 lasts ~3 mo | **~$15/mo** → $199 lasts **many months** |

> **t3.large is the sweet spot.** t3.xlarge (16 GB) is safer for RAM but may be blocked in Learner Lab and doubles cost. Start at t3.large with the RAM budget in Section 4; only size up if you hit OOM.

### 2.2 Non-negotiable cost rules

1. **STOP the EC2 instance when you finish** each session (Learner Lab stops it anyway, but don't rely on the timer if you upgrade to a standard account later).
2. **Never create a NAT Gateway** (~$32/mo just to exist). Put the EC2 in a **public subnet** with a public IP instead.
3. **No Elastic IP left unattached** (charged when not associated).
4. **One instance.** Do not run a cluster. Single-node ES, single-broker Kafka.
5. Watch the **credit-remaining number** in the Learner Lab banner every session.
6. **gp3 not gp2** for EBS (cheaper, faster baseline).

---

## 3. Prerequisites & One-Time Setup

1. **Local tooling:** Docker, AWS CLI v2, `bun`, Python 3.11.
2. **Lab credentials:** In Learner Lab, click **"AWS Details" → "AWS CLI"** to copy temporary credentials into `~/.aws/credentials` under a `[default]` profile. **These rotate every session** — you'll re-copy them each time (or script it).
3. **Confirm access:**
   ```bash
   aws sts get-caller-identity        # should show an assumed-role ARN with LabRole/voclabs
   aws ec2 describe-regions --region us-east-1 >/dev/null && echo "EC2 OK"
   ```
4. **Pick names** (used throughout): `riskfusion` prefix for every resource so cleanup is easy.

---

## 4. EC2 Instance Sizing & RAM Budget

t3.large has **8 GB**. Everything must fit. Here's the budget that works:

| Process | RAM cap | How to enforce |
|---|---|---|
| Elasticsearch | 1.0 GB heap (2 GB total) | `ES_JAVA_OPTS=-Xms512m -Xmx512m` (bump to 1g if stable) |
| Kafka (KRaft, no Zookeeper) | ~1.2 GB | `KAFKA_HEAP_OPTS=-Xmx768m -Xms512m` |
| FastAPI + workers | ~1.0 GB | 2 uvicorn workers max on t3.large |
| SecBERT inference | ~0.8 GB | embeddings are precomputed `.pkl`; or fall back to TF-IDF in cloud |
| kafka_consumer | ~0.5 GB | shares detection code |
| OS + Docker | ~1.0 GB | — |
| **Headroom** | ~1.0 GB | keep some free or the OOM killer strikes |

**Two RAM-saving decisions for cloud:**
- **Kafka in KRaft mode** (Kafka ≥ 3.3) drops Zookeeper entirely — saves ~500 MB and one container.
- **LLM playbooks:** do **not** run Ollama/Mistral on t3.large (needs ~5 GB). Options, in order of preference for Learner Lab:
  1. Keep the **fallback template** (you already have one) — zero RAM, deterministic, fine for a demo.
  2. Call an **external LLM API** from the backend (a hosted model) — no local RAM.
  3. If you later get a standard account, use **Amazon Bedrock** (Claude Haiku) — cheap per-token, cloud-native, best story.

---

## 5. Step-by-Step Deployment

### Phase A — Frontend (always-on, do this first)

The frontend is static and cheap, so host it **permanently** and independently of the lab session.

```bash
cd frontend
# Point the build at your backend URL (set once you have the EC2 public DNS / CloudFront)
echo "VITE_API_BASE_URL=https://<cloudfront-or-ec2-dns>/api" > .env.production
bun install && bun run build      # outputs dist/

# Create bucket + upload
aws s3 mb s3://riskfusion-frontend-<yourname> --region us-east-1
aws s3 sync dist/ s3://riskfusion-frontend-<yourname> --delete
```

Then create a **CloudFront distribution** with the S3 bucket as origin (OAC for private bucket), default root object `index.html`, and an error-page rule mapping 403/404 → `/index.html` (for SPA routing). CloudFront gives you **free TLS** and a stable `*.cloudfront.net` URL that stays up even when the lab is off.

> If S3 public-policy is blocked in your lab, use **CloudFront + Origin Access Control** (bucket stays private) — this is the recommended pattern anyway.
> Fallback for always-on: host the same `dist/` on **Vercel/Netlify free tier** and keep S3+CloudFront as the "AWS version" you show for the course.

### Phase B — Backend on EC2

1. **Launch instance:**
   - AMI: Amazon Linux 2023, type: **t3.large**, 30 GB gp3.
   - **IAM instance profile: `LabRole`** (this is how boto3 gets AWS permissions — no keys in code).
   - Security Group `riskfusion-sg`: inbound `22` (your IP only), `443`/`80` (CloudFront/your IP), `8000` (your IP for testing). **Do not open 9200/9092 to the world.**
2. **Install Docker:**
   ```bash
   sudo dnf update -y && sudo dnf install -y docker git
   sudo systemctl enable --now docker
   sudo usermod -aG docker ec2-user   # re-login after this
   # docker compose plugin:
   sudo curl -SL https://github.com/docker/compose/releases/latest/download/docker-compose-linux-x86_64 \
     -o /usr/libexec/docker/cli-plugins/docker-compose && sudo chmod +x /usr/libexec/docker/cli-plugins/docker-compose
   ```
3. **Get the code + config:**
   ```bash
   git clone <your-repo> && cd risk-fusion-ai-mvp
   # Pull secrets from SSM instead of committing .env:
   aws ssm get-parameter --name /riskfusion/env --with-decryption \
     --query Parameter.Value --output text > backend/.env
   ```
4. **Use a cloud compose file** (`docker-compose.aws.yml`) — same as your existing compose but: ES heap capped, Kafka in KRaft mode, no Ollama service, `restart: unless-stopped`.
5. **Launch:**
   ```bash
   docker compose -f docker-compose.aws.yml up -d
   curl localhost:8000/health
   ```
6. **Point the frontend at it:** put the backend behind CloudFront as a second origin at path `/api/*`, OR (simplest for a lab) expose the EC2 public DNS over HTTPS with a self-signed/Caddy cert and set `VITE_API_BASE_URL` to it.

### Phase C — Push images to ECR (course points + faster boot)

```bash
aws ecr create-repository --repository-name riskfusion-api
AWS_ACCOUNT=$(aws sts get-caller-identity --query Account --output text)
aws ecr get-login-password | docker login --username AWS --password-stdin \
  $AWS_ACCOUNT.dkr.ecr.us-east-1.amazonaws.com
docker build -t riskfusion-api ./backend
docker tag riskfusion-api $AWS_ACCOUNT.dkr.ecr.us-east-1.amazonaws.com/riskfusion-api:latest
docker push $AWS_ACCOUNT.dkr.ecr.us-east-1.amazonaws.com/riskfusion-api:latest
```
Now the compose file can `image:` from ECR instead of building on the tiny instance.

---

## 6. The Payoff — AWS Makes Three Things GENUINE

This is the section that upgrades the project from "hosted on AWS" to "uses AWS as a real security surface." Emphasize these in the course write-up.

### 6.1 GENUINE autonomous IP blocking (real enforcement)

Today the agent "blocks" an IP by writing to an ES index. On AWS, the same agent can **actually block it** by adding a deny rule to a Security Group or Network ACL via boto3 — and Learner Lab's `LabRole` permits EC2 networking calls.

```python
# backend/app/aws_enforcement.py  (new)
import boto3

def block_ip_security_group(ip: str, sg_id: str) -> dict:
    """GENUINE enforcement: revoke ingress from a malicious IP on the SG."""
    ec2 = boto3.client("ec2", region_name="us-east-1")
    # Example: add an explicit deny at the NACL level, or remove an allow at SG level.
    # NACLs support DENY rules (SGs are allow-only), so a NACL is the honest choice:
    nacl = boto3.client("ec2", region_name="us-east-1")
    return nacl.create_network_acl_entry(
        NetworkAclId=sg_id,           # pass a NACL id here
        RuleNumber=100, Protocol="-1",
        RuleAction="deny", Egress=False,
        CidrBlock=f"{ip}/32",
    )
```

Wire this behind the existing 3-tier framework: **Tier 1 autonomous** calls the real NACL deny; store the `RuleNumber` as the **undo command** (delete the entry) so reversibility stays intact. Now "block IP" is provable: run `aws ec2 describe-network-acls` and the deny rule is there. That is the difference between a demo and a SOAR.

> Keep `dry_run=True` as the default and require the kill-switch flip before real calls — exactly as you already designed. Genuine ≠ reckless.

### 6.2 REAL cloud-domain data (not mocked)

You already generate *mock* CloudTrail. In the lab, **CloudTrail is real and on by default** — every API call you make (create key, launch instance, S3 access) is a genuine event.

```bash
# Create a trail that delivers real events to S3, then ingest them:
aws cloudtrail create-trail --name riskfusion-trail \
  --s3-bucket-name riskfusion-cloudtrail-<yourname>
aws cloudtrail start-logging --name riskfusion-trail
```
Point a small ingestion worker (or a Lambda on S3 `PutObject`) at that bucket → normalize → your existing pipeline. Now the **cloud domain in your multi-domain story is real telemetry**, and you can *stage a real attack against your own lab account* (create an access key from an odd IP, mass-GET an S3 bucket) and watch RiskFusion detect and respond to it end-to-end. That demo is worth more than any slide.

### 6.3 App-level auth + RBAC (the Phase 4 security gap)

Cognito is usually blocked in Learner Lab, so build auth in the app — which is arguably a better learning outcome anyway:
- FastAPI dependency that validates a **JWT** (`python-jose`), users + hashed passwords (`passlib[bcrypt]`) stored in an ES index or SSM.
- **RBAC**: roles `analyst` (view, generate playbook) vs `admin` (flip kill switch, approve Tier-2, run autonomous). Enforce per-endpoint with a `require_role("admin")` dependency.
- Every agent action already logs to `agent-action-log` — now log the **authenticated identity** with it. That closes the audit story.

---

## 7. Security, IaC & Observability (do these — they're the MAANG signal)

- **Secrets in SSM Parameter Store**, never in the repo. Instance reads them via `LabRole` at boot.
- **Security Groups least-privilege**: SSH and 8000 restricted to *your* IP; only 80/443 via CloudFront reach the box. ES/Kafka ports never public.
- **Infrastructure as Code:** capture the EC2 + SG + S3 + CloudFront in a **CloudFormation template** (or Terraform). "The whole stack stands up from one `aws cloudformation deploy`" is a strong claim and makes teardown one command.
- **CloudWatch:**
  - Ship container logs with the **CloudWatch Logs agent** (or `awslogs` Docker log driver).
  - Custom metrics: events/sec, consumer lag, scoring p99, action success rate (push via boto3 `put_metric_data`).
  - **Alarms:** high consumer lag, instance CPU, and a crude cost guard (alarm if instance runs > N hours).
- **Teardown checklist** (run at end of a work block if not just stopping): `docker compose down`, stop EC2, confirm no unattached EIP, no NAT GW, delete unused ECR images.

---

## 8. Upgrade Path (if you get a standard AWS account later)

Keep this section for the course "future work" slide — it shows you know the managed-service landscape:

| Learner Lab (now) | Standard account (later) | Why upgrade |
|---|---|---|
| ES on EC2 | **Amazon OpenSearch Service** | managed, snapshots, scaling |
| Kafka KRaft on EC2 | **Amazon MSK Serverless** | managed brokers, real HA |
| App JWT auth | **Amazon Cognito** (OIDC + hosted UI) | managed identity, MFA |
| Ollama / template | **Amazon Bedrock** (Claude Haiku) | best playbook quality, cheap per-token |
| Single EC2 + compose | **ECS Fargate + ALB** | no server management, autoscaling |
| Start/stop by hand | **Auto Scaling + scheduled scaling** | true always-on, cost-controlled |
| Manual creds each session | **IAM roles + OIDC from GitHub Actions** | real CI/CD to ECR/ECS |

> Reality note: the full managed stack (OpenSearch + MSK + Fargate + ALB) runs well past $199/mo. It's the *architecture you'd describe in an interview*, deployed on Learner Lab in the affordable form above.

---

## 9. Session Runbook (tape this to your monitor)

**Start of session:**
1. Open Learner Lab → Start Lab → note credit remaining.
2. Copy fresh AWS CLI creds → `~/.aws/credentials`.
3. Start EC2 instance (console or `aws ec2 start-instances --instance-ids i-xxxx`).
4. SSH in → `docker compose -f docker-compose.aws.yml up -d` → `curl localhost:8000/health`.
5. Frontend (S3/CloudFront) is already live — just point it at the running backend.

**End of session:**
1. `docker compose down` (optional; stopping the instance is enough).
2. **Stop the EC2 instance.**
3. Confirm no EIP/NAT left running.
4. Note new credit remaining — track burn rate.

---

## 10. Deliverables Checklist (for the course submission)

- [ ] Architecture diagram (Section 1) exported as an image
- [ ] Service-mapping table (Section 1.2) in the report
- [ ] Live CloudFront frontend URL (always-on)
- [ ] Screen recording: staged CloudTrail attack → detection → **real NACL block** → undo
- [ ] CloudFormation/Terraform template in the repo
- [ ] CloudWatch dashboard screenshot (lag, throughput, action success)
- [ ] Auth + RBAC demo (analyst vs admin)
- [ ] Cost table with actual credit burn
- [ ] "Upgrade path" slide (Section 8) as future work

---

*Companion doc: `Phase4.md` — the full execution plan that this deployment is part of.*
