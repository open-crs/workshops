# AI for Cybersecurity — Workshop Track 2

> **Goal of this track:** use machine learning and LLMs to *do security work better* — specifically, to make the kind of vulnerability‑hunting pipeline you met in [Track 1 (OpenCRS)](https://github.com/open-crs) faster, smarter, and more scalable.
>
> **Level:** intermediate. Comfortable with Python; basic ML (train/test split, a classifier) helps but is taught inline.
> **Duration:** ~3–4 hours (5 exercises).
> **Hardware:** everything here runs on a **laptop CPU**. No GPU required. Where an LLM is used, you can plug in a hosted API *or* a small local model — the exercise works either way.

---

## 0. Framing: where does AI actually help security?

"AI for cybersecurity" is a crowded phrase. Cut through it with one question: **what is the security task, and what makes it hard for rules alone?**

| Security task | Why rules struggle | What ML/AI adds |
|---------------|--------------------|-----------------|
| Malware / binary triage | Attackers mutate samples endlessly | Generalise from features, not exact signatures |
| Crash triage after fuzzing | 10,000 crashes, mostly duplicates of a few bugs | Cluster & classify by root cause / CWE |
| Vulnerability detection in code | Patterns span many lines, many forms | Code models spot "smells" a grep can't |
| Log / network anomaly detection | "Normal" is huge and shifting | Learn a baseline, flag deviations |
| Phishing / spam | Content is adversarial and novel | Learn transferable signals |
| Patching & explanation | Writing fixes is slow, manual | LLMs draft fixes and explanations |
| Fuzzing guidance | Blind mutation wastes cycles | Learn which inputs are promising |

Throughout, we keep tying back to OpenCRS: its modules emit exactly the kind of data (binaries, crashes, weaknesses, source) that these models consume.

> **The golden rule of ML‑for‑security:** a model is only as trustworthy as its *evaluation*. Security data is adversarial and imbalanced, so accuracy lies. You will measure **precision/recall** and think about the cost of a false negative (a missed attack) vs a false positive (an analyst's wasted hour) in *every* exercise.

---

## 1. Setup

> **Platform:** this track is pure, CPU‑only Python, so it runs **natively on macOS (incl. Apple Silicon), Linux, or WSL2** — no VM needed. On macOS, if you don't have Python 3: `brew install python`. You *can* also run it inside the Track 1 Lima VM if you prefer one environment for everything.

```bash
python3 -m venv ~/ai4sec && source ~/ai4sec/bin/activate
pip install --upgrade pip
pip install scikit-learn pandas numpy matplotlib lief pyelftools requests joblib
# lief + pyelftools = read ELF binaries as feature vectors (ties to OpenCRS)
```

**For the LLM exercises** everything is written against one tiny `ask_llm(prompt) -> str` wrapper, so the backend is swappable with **two environment variables**. You have two kinds of choice:
- *Free hosted API (recommended for a workshop):* sign up, create an API key, done — no install, no GPU. OpenRouter, Groq, Google AI Studio and others all have free tiers and all speak the same **OpenAI‑compatible** protocol.
- *Local & private:* install [Ollama](https://ollama.com) (`ollama pull llama3.2`) — slower, but nothing leaves your machine.

#### Free backends you can get a key for in ~2 minutes

| `LLM_BACKEND` | Get a free API key at | Example free model (`LLM_MODEL`) | Notes |
|---|---|---|---|
| `openrouter` | https://openrouter.ai/keys | `meta-llama/llama-3.3-70b-instruct:free` | Aggregator; any model ending in **`:free`** is free. No card for free tier. |
| `groq` | https://console.groq.com/keys | `llama-3.3-70b-versatile` | Very fast; generous free rate limit. |
| `gemini` | https://aistudio.google.com/apikey | `gemini-2.0-flash` | Google AI Studio free tier. |
| `cerebras` | https://cloud.cerebras.ai | `llama-3.3-70b` | Fast free tier. |
| `ollama` | *(local — no key)* | `llama3.2` | Runs on your laptop. |

> Model IDs drift over time — if one 404s, open the provider's **models** page and pick a current free one. Others worth knowing: **Together AI**, **Hugging Face Inference API**, **Mistral La Plateforme** (all have free allowances and OpenAI‑compatible or documented endpoints).

#### `llm.py` — one wrapper, any backend

```python
# llm.py — OpenAI-compatible. Choose a backend with env vars (see table above).
import os, requests

PRESETS = {  # backend        base_url                                                  default model
    "openrouter": ("https://openrouter.ai/api/v1",                       "meta-llama/llama-3.3-70b-instruct:free"),
    "groq":       ("https://api.groq.com/openai/v1",                     "llama-3.3-70b-versatile"),
    "gemini":     ("https://generativelanguage.googleapis.com/v1beta/openai", "gemini-2.0-flash"),
    "cerebras":   ("https://api.cerebras.ai/v1",                         "llama-3.3-70b"),
    "ollama":     ("http://localhost:11434/v1",                          "llama3.2"),
}

BACKEND = os.environ.get("LLM_BACKEND", "ollama")
BASE_URL, DEFAULT_MODEL = PRESETS[BACKEND]
MODEL   = os.environ.get("LLM_MODEL", DEFAULT_MODEL)
API_KEY = os.environ.get("LLM_API_KEY", "ollama")   # Ollama ignores the key

def ask_llm(prompt: str, system: str = "You are a helpful security assistant.") -> str:
    r = requests.post(
        f"{BASE_URL}/chat/completions",
        headers={"Authorization": f"Bearer {API_KEY}", "Content-Type": "application/json"},
        json={"model": MODEL,
              "messages": [{"role": "system", "content": system},
                           {"role": "user", "content": prompt}],
              "temperature": 0.2},
        timeout=120,
    )
    r.raise_for_status()
    return r.json()["choices"][0]["message"]["content"]
```

Select a backend before running any LLM exercise:
```bash
# Example: OpenRouter free tier
export LLM_BACKEND=openrouter
export LLM_API_KEY=sk-or-...                                   # from openrouter.ai/keys
export LLM_MODEL=deepseek/deepseek-chat:free                   # optional override
# ...or Groq:   export LLM_BACKEND=groq   LLM_API_KEY=gsk_...
# ...or local:  export LLM_BACKEND=ollama   (no key needed)
python -c "from llm import ask_llm; print(ask_llm('Say OK if you can read this.'))"
```

> **Security caveat (this is itself a Track‑3 lesson):** a free hosted API means your prompt leaves your machine. Don't paste **real proprietary or sensitive** vulnerable code into a third‑party endpoint — for private targets use local **Ollama**. Sending sensitive data to an external model is exactly the *sensitive‑information disclosure* risk you'll study in Track 3. Also: free tiers are **rate‑limited**, so add a short retry/back‑off if you batch many calls.

---

## 2. The exercises — "build a thing"

Each exercise builds a small but complete tool. Deliverables are concrete.

---

### Exercise 1 — Build an ELF binary classifier
**What you'll build:** a model that reads an ELF file and predicts a label from *static features only* — the same "look at the binary without running it" idea as OpenCRS's static recon, but learned.
**Time:** 45 min

For a self‑contained workshop, build a **"risky vs. benign" classifier**: label OpenCRS vulnerable binaries (from Track 1's `dataset` / `opencrs_dataset`) as class `1`, and a sample of ordinary system binaries (`/usr/bin/*`) as class `0`. (The same pipeline is how real antivirus ML and packer detectors work.)

**Feature extraction** (no execution — safe):
```python
import lief, numpy as np

def features(path):
    b = lief.parse(path)
    sections = b.sections
    return np.array([
        len(sections),
        len(b.imported_functions),
        len(b.symbols),
        sum(s.size for s in sections),
        b.header.file_type.value,
        # entropy of each key section tells you about packing/encryption:
        _entropy(bytes(b.get_section(".text").content)) if b.has_section(".text") else 0.0,
        int(b.has_section(".note.ABI-tag")),
        # ... add 10+ more: section names present, mean section entropy, etc.
    ], dtype=float)

def _entropy(data):
    if not data: return 0.0
    counts = np.bincount(np.frombuffer(data, dtype=np.uint8), minlength=256)
    p = counts / counts.sum(); p = p[p > 0]
    return float(-(p * np.log2(p)).sum())
```

**Train & — crucially — evaluate honestly:**
```python
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, confusion_matrix

Xtr, Xte, ytr, yte = train_test_split(X, y, test_size=0.3, stratify=y, random_state=0)
clf = RandomForestClassifier(n_estimators=200, random_state=0).fit(Xtr, ytr)
print(classification_report(yte, clf.predict(Xte)))
print(confusion_matrix(yte, clf.predict(Xte)))
print(sorted(zip(clf.feature_importances_, FEATURE_NAMES), reverse=True))
```

**Deliverable:** the classification report + the **top 5 features** the model relied on. Discuss: are those features *security‑meaningful* or just artifacts of how you built the two sets? (This is the #1 failure mode of security ML — the model learns your collection process, not the threat.)

---

### Exercise 2 — Build a crash‑triage / CWE classifier
**What you'll build:** a tool that takes the crashes a fuzzer produces (Track 1, Exercise 4) and sorts them by likely **root cause (CWE)** — so a human reviews 5 bugs, not 5,000 crashes.
**Time:** 40 min

Fuzzers find *crashes*; most are duplicates of a handful of *bugs*. This is the real bottleneck OpenCRS's `vulnerability_analytics` stage addresses. Here you build the ML version.

**Signal sources per crash:** the crashing input bytes, the faulting instruction/signal (SIGSEGV vs SIGABRT), a shallow stack hash, register state. For the workshop, generate a labelled set from the `dataset` binaries (you *know* each program's CWE) by fuzzing each and recording crash features.

**Approach A — clustering (unsupervised, dedup):**
```python
from sklearn.cluster import DBSCAN
# feature vector per crash: [signal, stack_top_hash_bucket, input_len, n_distinct_bytes, ...]
labels = DBSCAN(eps=0.5, min_samples=2).fit_predict(crash_features)
# each cluster ≈ one underlying bug
```

**Approach B — supervised CWE prediction:** train a classifier mapping crash features → CWE label (from the `dataset` ground truth).

**Deliverable:** feed it a mixed pile of crashes and show it collapses to N clusters/classes. Report the **dedup ratio** (crashes in ÷ bugs out) and the CWE confusion matrix. One paragraph: which CWEs are confusable, and why?

---

### Exercise 3 — Build an LLM‑powered patch suggester
**What you'll build:** a tool that reads a vulnerable C function and proposes a fix + a one‑line explanation — automating the "patch" step of the CRS loop.
**Time:** 40 min

This is where LLMs shine: they've read a lot of C and know the idiom `strcpy → strncpy`, add a bounds check, etc.

```python
from llm import ask_llm

PROMPT = """You are a secure-coding assistant. Here is a C function with a
suspected memory-safety vulnerability. 
1. Name the CWE.
2. Explain the bug in one sentence.
3. Return a fixed version of the function that preserves behaviour.
Only change what's necessary.

```c
{code}
```"""

def suggest_patch(code: str) -> str:
    return ask_llm(PROMPT.format(code=code))

print(suggest_patch(open("vuln.c").read()))
```

Now **verify instead of trusting** — the essential discipline. Pipe the LLM's fix back through Track 1:
1. Compile the patched source (`gcc -m32 …`).
2. Re‑run `vulnerability_detection` fuzzing.
3. Assert the PoV no longer crashes **and** the program still produces correct output on valid input.

```
vuln.c → [LLM suggests patch] → patched.c → [compile] → [re-fuzz] → crash gone? ✓/✗
```

**Deliverable:** a before/after diff for 3 different vulnerable programs, each with the fuzzer's verdict. Count how often the LLM's first try (a) fixed the bug, (b) broke functionality, (c) missed. This number is the whole point: **LLM + automated verification > LLM alone.**

> **Safety reflection:** the same model that patches can also be asked to exploit. The difference is intent and oversight, not capability — note that for Track 3.

---

### Exercise 4 — Build a network anomaly detector
**What you'll build:** an unsupervised model that learns "normal" traffic and flags the odd flow — the workhorse of intrusion detection.
**Time:** 35 min · Pairs well with OpenCRS [`network_listener`](https://github.com/open-crs/network_listener)

Use flow records (from a public IDS dataset like NSL‑KDD/CIC‑IDS, *or* capture your own with `network_listener` while running Track 1 fuzzing against a networked target).

```python
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

Xn = StandardScaler().fit_transform(X_flows)          # per-flow features
iso = IsolationForest(contamination=0.02, random_state=0).fit(Xn)  # train on mostly-normal
scores = -iso.score_samples(Xn)                        # higher = more anomalous
```

**Deliverable:** an ROC curve (if you have labels) or the top‑20 most anomalous flows with your explanation of each. Then **attack your own detector**: can you craft traffic that's malicious but scores "normal"? (Low‑and‑slow, blending.) Write down what you found — it motivates Track 3.

---

### Exercise 5 — Build an ML‑guided fuzzing seed scheduler (capstone)
**What you'll build:** a wrapper that learns which seed inputs are "promising" and prioritises them — turning blind fuzzing into guided fuzzing.
**Time:** 50 min · **Capstone**

Plain AFL++ already uses coverage feedback; here you add a learned layer on top, to feel the whole "AI‑in‑the‑loop" pattern.

**Loop:**
1. Start with a seed pool; run each briefly; record features (length, byte‑entropy, structural markers) and reward = *new coverage* or *crash found*.
2. Train a lightweight regressor (reward ≈ f(features)).
3. Use it to rank/mutate the next batch (exploit high‑reward regions; keep some exploration — ε‑greedy).
4. Repeat; plot coverage‑over‑time vs. a random‑scheduling baseline.

```
seeds → run → [observe coverage/crashes] → train scorer
   ▲                                            │
   └──────── pick next seeds by score ◄─────────┘
```

**Deliverable:** one chart — *coverage (or time‑to‑first‑crash) vs. iterations* for **guided vs. random** on the same OpenCRS target. State honestly whether the model helped, and the compute cost of training it. (Sometimes "dumb and fast" wins — that's a real and useful finding.)

---

## 3. Cross‑cutting lessons to send people home with

1. **Evaluation is the product.** In security, a flashy accuracy number usually hides a broken test set. Always report precision/recall and reason about the cost of each error type.
2. **Keep a human (or a verifier) in the loop.** The strongest pattern you built — Exercise 3 — pairs an LLM *generator* with an automated *checker* (the fuzzer). Generation is cheap and fallible; verification is what makes it trustworthy.
3. **Data is adversarial.** Your dataset's quirks become the model's "knowledge" (Exercise 1). Attackers will exploit exactly that (Exercise 4's attack‑your‑own‑detector).
4. **AI augments the CRS, it doesn't replace it.** Every exercise plugged *into* the OpenCRS pipeline — triaging its crashes, patching its targets, guiding its fuzzer. That's the realistic shape of AI for security.

**Checklist — you can now:** turn binaries/crashes/code/traffic into features · train and *honestly evaluate* security classifiers · use an LLM to draft fixes and verify them automatically · build a learning loop around a fuzzer · reason about adversarial failure of your own models.

➡ **Next:** if attackers can fool *your* models (Exercise 4), what happens when the model *is* the asset worth attacking? That's **Track 3 — Cybersecurity for AI.**
