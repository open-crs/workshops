# OpenCRS Security Workshop

A hands‑on, three‑track workshop built around the [OpenCRS](https://github.com/open-crs) open‑source Cyber Reasoning System. Every track is **"build a thing"** — short concept blocks followed by exercises that produce something you can run and demo.

| # | Track | You'll build… | Prereqs |
|---|-------|---------------|---------|
| 1 | [**Cybersecurity**](cybersecurity/README.md) | A mini Cyber Reasoning System: compile a vulnerable binary, map its attack surface, fuzz it to a crash, auto‑generate an exploit, patch & re‑verify. | Linux, Docker, Python 3.10+, a little C |
| 2 | [**AI for Cybersecurity**](ai_for_cybersecurity/README.md) | ML/LLM tools that supercharge the pipeline: a binary classifier, a crash‑triage model, an LLM patch suggester (auto‑verified), an anomaly detector, an ML‑guided fuzzer. | Python, basic ML, CPU only |
| 3 | [**Cybersecurity for AI**](cybersecurity_for_ai/README.md) | Attacks *and* defenses against ML systems: adversarial examples, data‑poisoning backdoors, malicious model files, prompt injection, model extraction, and a full threat model. | Track 2, CPU only |

## The through‑line

```
 Track 1:  secure the BINARY   — find / exploit / patch C vulnerabilities (OpenCRS)
 Track 2:  AI serves SECURITY  — ML & LLMs triage, patch, and guide the CRS
 Track 3:  secure the AI       — the model & pipeline become the target
```

The same security mindset runs through all three: **enumerate inputs → find the weakness → prove it → patch it → re‑verify.** Track 1 applies it to a C binary; Track 3 applies the very same loop to models, data, and prompts — and Track 2's AI‑assisted patcher becomes Track 3's threat‑modeling target.

## How to run it

- **Order:** Track 1 → 2 → 3. Track 2 and 3 reuse artifacts from Track 1 (vulnerable binaries, crashes, the patch loop).
- **Pacing:** go at the room's speed — each track is a set of self‑contained exercises you can stop between. Run it all in one long session or split it across several; the exercises set the rhythm, not a clock.
- **Hardware:** Track 1 needs x86_64 Linux + Docker — on **macOS** use the included **Lima VM** recipe (Track 1 §2B; Apple Silicon runs it emulated). Tracks 2 & 3 are CPU‑only Python and run **natively on macOS/Linux/WSL2** — no GPU.
- **Safety:** all offensive work targets programs, models, and sandboxes **you build yourself**, in your own VM/container. The malicious‑model and prompt‑injection payloads are deliberately harmless.

## What each participant should leave with

A working mini‑CRS, a handful of small ML security tools that plug into it, and a written threat model for an AI system — plus the ability to reason about the security of *any* binary or AI system the same way.
