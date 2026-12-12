# Cybersecurity with OpenCRS — Workshop Track 1

> **Goal of this track:** understand how an automated vulnerability‑finding pipeline works by *building one, piece by piece*, on top of the [OpenCRS](https://github.com/open-crs) open‑source toolkit.
>
> **Level:** beginner → intermediate. Some C and Linux command line helps, but every exercise is scaffolded.
> **Duration:** ~3–4 hours (6 exercises). Each exercise is a self‑contained "build a thing".
> **Format:** read a short concept block, then build. Don't skip the building.

---

## 0. What is OpenCRS, and what is a Cyber Reasoning System?

A **Cyber Reasoning System (CRS)** is a program that does, *automatically and without a human in the loop*, the full chain that a security researcher does by hand:

```
find a bug  →  understand it  →  prove it's exploitable  →  fix it
```

The idea was popularised by DARPA's **Cyber Grand Challenge (2016)**, where autonomous systems attacked and defended each other's services with no human intervention. OpenCRS is an **open‑source** take on the same idea.

**OpenCRS in one sentence:** it detects, exploits, and patches vulnerabilities in **`i386` ELF executables** compiled from **C** codebases.

The scope is deliberately narrow (32‑bit x86 ELF binaries, C source, symbols present, no obfuscation). That narrowness is *a feature for a workshop*: it keeps every moving part observable and reproducible.

### The organization, module by module

OpenCRS is not one repo — it is a set of cooperating modules. Here is the whole organization and where each repo fits in the pipeline:

| Stage | Repository | What it does |
|-------|-----------|--------------|
| **Corpus** | [`dataset`](https://github.com/open-crs/dataset) | Compiles & manages vulnerable programs (NIST Juliet, NIST C Test Suite, a toy suite). Builds ELF binaries in a 32‑bit Docker container, filters by CWE, records them in `vulnerables.csv`. |
| **Corpus** | [`opencrs_dataset`](https://github.com/open-crs/opencrs_dataset) | Stores ~54k pre‑built vulnerable ELF executables. |
| **Corpus** | [`nist_c_test_suite`](https://github.com/open-crs/nist_c_test_suite) | Stores NIST's C test suite (the vulnerable set) for source‑code analyzers. |
| **1. Recon** | [`attack_surface_approximation`](https://github.com/open-crs/attack_surface_approximation) | Finds *how a program takes input* — the attack surface. |
| **2. Detect** | [`vulnerability_detection`](https://github.com/open-crs/vulnerability_detection) | Finds vulnerabilities by **fuzzing** (AFL++). Produces a *Proof of Vulnerability (PoV)*. |
| **3. Analyze** | [`vulnerability_analytics`](https://github.com/open-crs/vulnerability_analytics) | Analyzes a discovered vulnerability in detail (root‑cause / triage). |
| **4. Exploit** | [`automatic_exploit_generation`](https://github.com/open-crs/automatic_exploit_generation) | Turns a vulnerability into a working exploit (via Zeratool). |
| Support | [`zeratool_lib`](https://github.com/open-crs/zeratool_lib) | Python‑3 library for automatic exploit generation, forked from Zeratool. |
| Support | [`commons`](https://github.com/open-crs/commons) | Shared utilities, classes, enums, interfaces used by every module. |
| Infra | [`vagrant_infra`](https://github.com/open-crs/vagrant_infra) | Spins up VMs with the OpenCRS modules installed. |
| Infra | [`vm_tracers`](https://github.com/open-crs/vm_tracers) | Linux VM configs + tracers for syscalls and hardware usage. |
| Infra | [`network_listener`](https://github.com/open-crs/network_listener) | Captures network traffic across Docker containers. |
| Meta | [`awesome-binary-analysis`](https://github.com/open-crs/awesome-binary-analysis) | Curated list of binary‑analysis tools & research. |
| Meta | [`wiki`](https://github.com/open-crs/wiki) | Project info, roadmap, SOPs. |

### The OpenCRS pipeline (the mental model you must leave with)

```
          ┌─────────────┐
          │   dataset   │  compile a vulnerable C program → ELF
          └──────┬──────┘
                 │ target.elf
                 ▼
   ┌───────────────────────────┐
   │ attack_surface_approxim.  │  which inputs? (files/stdin/args/net/env)
   └──────────────┬────────────┘
                  │ input streams + valid arguments
                  ▼
   ┌───────────────────────────┐
   │  vulnerability_detection  │  fuzz with AFL++ → crash
   └──────────────┬────────────┘
                  │ Proof of Vulnerability (crashing input)
                  ▼
   ┌───────────────────────────┐
   │  vulnerability_analytics  │  root cause: which CWE? where?
   └──────────────┬────────────┘
                  │ weakness type (e.g. STACK_OUT_OF_BOUND_WRITE)
                  ▼
   ┌───────────────────────────┐
   │ automatic_exploit_generat.│  Zeratool → exploit payload
   └──────────────┬────────────┘
                  │ exploit / predicted outcome
                  ▼
             (patch & re‑verify)
```

---

## 1. Core concepts you'll use today

Skim this now; refer back during the exercises.

**ELF** — Executable and Linkable Format, the binary format on Linux. OpenCRS works only on ELF, x86.

**Memory‑corruption vulnerabilities** — bugs where a program writes/reads outside the memory it should. The classics:
- **Stack buffer overflow** — writing past a fixed‑size stack buffer (e.g. `gets()` into `char buf[16]`), overwriting the saved return address. Maps to CWE‑121 / `STACK_OUT_OF_BOUND_WRITE`.
- **Heap overflow**, **use‑after‑free**, **integer overflow leading to undersized allocation**, etc.

**CWE (Common Weakness Enumeration)** — a numbered catalogue of weakness *types* (e.g. CWE‑121 stack‑based buffer overflow, CWE‑134 uncontrolled format string). The `dataset` module filters test programs by CWE.

**Attack surface** — the set of ways untrusted input reaches the program: **files, command‑line arguments, stdin, network, environment variables**. The bigger the surface, the more to fuzz.

**Fuzzing** — throwing large volumes of mutated input at a program and watching for crashes. **AFL++** is a *coverage‑guided* fuzzer: it instruments the binary, favours inputs that reach new code, and evolves them. This is the only detection technique OpenCRS currently implements, across three modes: **FILES**, **STDIN**, **ARGUMENTS** (the last uses a small C adapter to turn fuzz bytes into `argv`).

**Proof of Vulnerability (PoV)** — a concrete input that makes the target crash. The *evidence* a bug exists.

**Symbolic execution** — instead of concrete bytes, treat input as mathematical symbols and let a solver compute inputs that reach a target state. It's how **Zeratool** reasons about reaching and controlling a crash. (Powerful but expensive; fuzzing and symbolic execution are complementary.)

**Exploit mitigations** — defenses the OS/compiler add:
- **NX / DEP** — stack/heap not executable (defeats classic shellcode‑on‑stack).
- **Stack canary** — a secret value before the return address; corruption is detected.
- **ASLR** — randomised memory layout.
- **PIE** — position‑independent executable, randomises the binary's own base.
OpenCRS's exploit generator takes the *mitigation* as an input, because it changes what exploit is even possible.

**Exploit** — an input that doesn't just crash the program but makes it *do something the attacker wants* (e.g. spawn a shell, or at minimum a reliable Denial of Service).

---

## 2. Setup (do this once, together)

OpenCRS targets **32‑bit x86 (i386) ELF** and leans on **x86 Docker images**, so you want an **x86_64 Linux** environment with **Docker** and **Python 3.10+**. Pick the path for your machine — they all end at the same Linux shell, where section **2C** finishes the install.

### 2A. Linux (native or WSL2)
```bash
sudo apt update
sudo apt install -y git build-essential gcc-multilib python3 python3-venv python3-pip docker.io
# gcc-multilib is required: OpenCRS builds 32-bit (i386) ELF
sudo usermod -aG docker "$USER"   # then log out/in (or `newgrp docker`)
```
Continue at **2C**.

### 2B. macOS — run a real Ubuntu VM with Lima
macOS can't produce i386 ELF binaries natively (and Apple Silicon isn't x86 at all), so the clean path is a **[Lima](https://lima-vm.io) VM** running x86_64 Ubuntu. *Everything in Track 1 then happens inside that VM* — that's what "actually using the VM" means: you get a Linux shell and work there.

> **Apple Silicon (M1–M4):** the x86_64 VM is **emulated** via QEMU — correct but slow. That's expected; give it more CPU/RAM and be patient during fuzzing. On **Intel Macs** it runs natively and fast.

**1) Install Lima (pulls in QEMU):**
```bash
brew install lima
```

**2) Write a VM config** — save as `opencrs.yaml`:
```yaml
# opencrs.yaml — x86_64 Ubuntu VM for the OpenCRS workshop
arch: "x86_64"           # force x86_64 so gcc-multilib / i386 ELF work
images:
  - location: "https://cloud-images.ubuntu.com/releases/22.04/release/ubuntu-22.04-server-cloudimg-amd64.img"
    arch: "x86_64"
cpus: 4
memory: "8GiB"
disk: "40GiB"
mounts:
  - location: "~/opencrs"        # shared folder: edit on macOS, build in the VM
    writable: true
provision:
  - mode: system
    script: |
      #!/bin/bash
      set -eux
      apt-get update
      apt-get install -y git build-essential gcc-multilib python3 python3-venv python3-pip docker.io
      usermod -aG docker "${LIMA_CIDATA_USER}"   # let the lima user drive Docker
```

**3) Create the shared folder, start the VM, and shell in:**
```bash
mkdir -p ~/opencrs
limactl start --name=opencrs ./opencrs.yaml   # first boot downloads + provisions Ubuntu
limactl shell opencrs                         # ← you are now INSIDE Ubuntu
```

**4) Confirm it's really x86_64 Linux with working Docker (run these in the VM):**
```bash
uname -m                         # → x86_64
grep ^NAME /etc/os-release       # → Ubuntu
docker run --rm hello-world      # if it errors, run `newgrp docker` (or exit & re-shell) and retry
```
The `~/opencrs` folder is shared both ways, so you can edit in your Mac editor and build in the VM. **Run the rest of Track 1 inside `limactl shell opencrs`.**

Lifecycle commands (run on macOS, not in the VM):
```bash
limactl list            # status of your VMs
limactl stop opencrs    # shut it down (state is kept)
limactl start opencrs   # bring it back
limactl delete opencrs  # remove it entirely
```

> **Lighter alternative (Docker only, no full VM):** `brew install colima && colima start --arch x86_64 --cpu 4 --memory 8` gives an x86_64 Docker engine on macOS. It can *run* OpenCRS's containers, but you'd still need a Linux‑like place for the Python modules — the Lima VM above is more faithful and self‑contained, so it's what we recommend for the workshop.

Continue at **2C**, inside the VM.

### 2C. Common steps (inside your Linux shell)
Install Poetry (OpenCRS's dependency manager):
```bash
pip install --user pipx && pipx install poetry
# or: curl -sSL https://install.python-poetry.org | python3 -
```

Clone the modules side by side in one directory (several expect `commons` as a sibling). On macOS + Lima, clone into the shared `~/opencrs` so both the Mac and the VM see them:
```bash
mkdir -p ~/opencrs && cd ~/opencrs
for repo in commons dataset attack_surface_approximation \
            vulnerability_detection automatic_exploit_generation \
            vulnerability_analytics zeratool_lib; do
  git clone https://github.com/open-crs/$repo.git
done
```

> **Security note (take it seriously):** several OpenCRS modules talk to the Docker daemon. Their READMEs mention `chmod 777 /var/run/docker.sock` as a shortcut — they *also* call it insecure. Giving anything write access to the Docker socket is effectively giving it root on the host. In a workshop VM that's acceptable; **never** do it on a machine you care about. Prefer running the module as a user in the `docker` group.

Each module is installed the same way:
```bash
cd <module> && poetry install && poetry run <module> --help
```

---

## 3. The exercises — "build a thing"

Each exercise has: **what you'll build**, **steps**, and a **deliverable** you can show.

---

### Exercise 1 — Build a corpus of vulnerable programs
**What you'll build:** a folder of real vulnerable ELF binaries that the rest of the pipeline will attack.
**Time:** 20 min · **Repo:** `dataset`

The `dataset` module compiles vulnerable C programs inside a 32‑bit Ubuntu 18.04 Docker container and records them in `vulnerables.csv`. Start with the tiny **toy** suite so builds are instant.

```bash
cd ~/opencrs/dataset
export PYTHON_KEYRING_BACKEND=keyring.backends.null.Keyring
poetry install --only main
# build the compiler container
docker build -t opencrs_compiler -f docker/Dockerfile.ubuntu18.04_32bit_compiler docker/

# build the toy test suite
poetry run dataset build --testsuite TOY_TEST_SUITE

# list what you produced
poetry run dataset get
```

You should see ~5 executables (`toy_test_suite_0` … `_4`) with their CWE and a path like `executables/toy_test_suite_0.elf`.

**Deliverable:** paste the output of `dataset get`. For each binary, note its **CWE** and write one sentence predicting *what kind of input* might break it.

> **Stretch:** build a CWE‑filtered slice of the NIST Juliet suite (`--testsuite JULIET_TEST_SUITE` with a CWE filter) and compare the count.

---

### Exercise 2 — Write and compile your *own* vulnerable program
**What you'll build:** a deliberately broken C program, compiled the OpenCRS way (32‑bit ELF), so you fully control the bug you'll later find automatically.
**Time:** 20 min

Create `vuln.c`:
```c
#include <stdio.h>
#include <string.h>

void handle(char *input) {
    char buf[16];            // tiny fixed buffer
    strcpy(buf, input);      // CWE-121: no bounds check → stack overflow
    printf("You said: %s\n", buf);
}

int main(int argc, char **argv) {
    if (argc < 2) { printf("usage: %s <text>\n", argv[0]); return 1; }
    handle(argv[1]);
    return 0;
}
```

Compile it as a 32‑bit ELF, first with mitigations **off** (so the bug is obvious), then **on**:
```bash
# mitigations OFF — easy mode
gcc -m32 -fno-stack-protector -z execstack -no-pie -o vuln_easy vuln.c

# mitigations ON — realistic mode
gcc -m32 -fstack-protector-all -pie -o vuln_hard vuln.c

file vuln_easy      # confirm: ELF 32-bit LSB, Intel 80386
```

Trigger it by hand to confirm the crash:
```bash
./vuln_easy AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA   # long string → Segmentation fault
```

**Deliverable:** the two binaries + a short note: *which mitigation stopped the easy crash from becoming a clean overwrite?* (Hint: run both under `dmesg | tail` or compare the crash.)

---

### Exercise 3 — Map the attack surface
**What you'll build:** an automated report of *how* your target takes input, without reading its source.
**Time:** 25 min · **Repo:** `attack_surface_approximation`

This module uses **Ghidra** for static analysis + heuristics (e.g. a `gets()` call ⇒ stdin is an input stream; `argc`/`argv` in `main` ⇒ arguments), and **QBDI** basic‑block coverage to fuzz which command‑line *arguments* are valid.

```bash
cd ~/opencrs/attack_surface_approximation
poetry install
# build the required images
docker build -t ghidra -f docker/Dockerfile.ghidra docker/
docker build -t qbdi_args_fuzzing -f docker/Dockerfile.qbdi docker/

# 1) detect input streams
poetry run attack_surface_approximation detect --elf ~/path/to/vuln_easy

# 2) generate an argument dictionary, then fuzz for valid arguments
poetry run attack_surface_approximation generate --heuristic man_parsing --output args.txt --top 100
poetry run attack_surface_approximation fuzz --elf /bin/ls --dictionary args.txt
```

**Deliverable:** the input‑stream table (Yes/No per stream) for *your* `vuln_easy` and for a real binary like `/bin/cat`. Explain why they differ.

> **Why this matters:** you can't fuzz an input you don't know exists. Recon narrows the fuzzer's job.

---

### Exercise 4 — Find the bug automatically (fuzzing → PoV)
**What you'll build:** a Proof of Vulnerability — a crashing input discovered *without* you telling the fuzzer where the bug is.
**Time:** 30 min · **Repo:** `vulnerability_detection`

```bash
cd ~/opencrs/vulnerability_detection
poetry install --only main
# build the AFL++ container with your UID/GID
docker build --build-arg UID=$(id -u) --build-arg GID=$(id -g) \
  -t aflplusplus -f docker/Dockerfile.aflplusplus docker/
cd argv_adapter && make && cd ..

# seed inputs
mkdir -p samples && echo "hi" > samples/seed

# our bug is in argv[1] → use the ARGUMENTS fuzzer
poetry run vulnerability_detection fuzz \
  --fuzzer ARGS_AFLPLUSPLUS --stream ARGUMENTS \
  --elf ~/path/to/vuln_easy --samples samples --arguments "%s"
```

Let it run until it reports crashes. The PoV is shown as a **hex dump** of the input that triggered the crash.

**Deliverable:** the PoV hex dump + how long AFL++ took to find the first crash. Then repeat against `vuln_hard` — does the stack canary change the result?

> **Compare the three modes:** try a version of your program that reads from `stdin` (`fgets(buf, 999, stdin)`) and fuzz it with `--fuzzer STDIN_AFLPLUSPLUS --stream STDIN`. Same bug, different surface.

---

### Exercise 5 — Weaponize it (automatic exploit generation)
**What you'll build:** an actual exploit (or a predicted outcome such as Denial of Service) generated from the vulnerability facts.
**Time:** 30 min · **Repo:** `automatic_exploit_generation`

The generator takes the **input stream**, the **mitigation**, and the **weakness** (CWE‑like) and recommends an *exploiter* (currently Zeratool), then runs it in Docker over gRPC.

```bash
cd ~/opencrs/automatic_exploit_generation
poetry install
docker build -t zeratool -f docker/Dockerfile.zeratool docker/
cd others/argv_adapter && make && cd ../..

# 1) which exploiter is suitable?
poetry run automatic_exploit_generation recommend \
  --elf ~/path/to/vuln_easy --stream ARGUMENTS \
  --mitigation NX --weakness STACK_OUT_OF_BOUND_WRITE

# 2) run it
poetry run automatic_exploit_generation exploit \
  --elf ~/path/to/vuln_easy --stream ARGUMENTS \
  --mitigation NX --weakness STACK_OUT_OF_BOUND_WRITE --exploiter ZERATOOL
```

The output reports a predicted outcome (e.g. `DENIAL_OF_SERVICE`) and payload bytes per input stream.

**Deliverable:** the recommended exploiter + the generated payload. In 3 sentences: why might the outcome be "only" DoS and not a shell, given the mitigations you compiled in?

---

### Exercise 6 — Close the loop: build a mini‑CRS
**What you'll build:** a single orchestration script that chains all four stages on one target and prints a verdict — your own tiny Cyber Reasoning System.
**Time:** 45 min · **Capstone**

Write `mini_crs.sh` (or Python) that, given one ELF path:
1. runs **attack_surface_approximation detect** → parse which streams exist;
2. runs **vulnerability_detection fuzz** on the detected stream → capture a PoV (or "no crash found");
3. if a PoV exists, infer the weakness (for the workshop you may hard‑map "crash in argv" → `STACK_OUT_OF_BOUND_WRITE`; in real life this is `vulnerability_analytics`' job — root‑cause analysis);
4. runs **automatic_exploit_generation** → record the outcome;
5. **proposes a patch** and re‑verifies: recompile the source with the fix (`strcpy`→`strncpy` / add bounds check / `-fstack-protector-all`), re‑run step 2, and assert *no crash*.

```
TARGET → [recon] → [fuzz] → PoV? ──no──► report "robust (within test budget)"
                               │yes
                               ▼
                           [analyze] → [exploit] → [patch] → [re-fuzz] → PoV gone? ✓
```

**Deliverable:** the script + a one‑page run report on two targets (`vuln_easy`, `vuln_hard`) showing the before/after. This is the thing to demo at the end of the workshop.

> **Discussion to close the track:** where does the automation break down? (stripped binaries, obfuscation, non‑x86, bugs that need deep state, mitigations that need an info‑leak first). This is exactly the frontier where **AI for cybersecurity** — Track 2 — comes in.

---

## 4. Going further

- Browse [`awesome-binary-analysis`](https://github.com/open-crs/awesome-binary-analysis) for tools beyond OpenCRS (angr, Ghidra, Triton, libFuzzer).
- Use [`network_listener`](https://github.com/open-crs/network_listener) + [`vm_tracers`](https://github.com/open-crs/vm_tracers) to observe a target's syscalls and traffic while it's being fuzzed — great for understanding *why* a crash happens.
- Scale up with [`opencrs_dataset`](https://github.com/open-crs/opencrs_dataset)'s 54k binaries and measure your mini‑CRS's hit rate.

**Checklist — you can now:** compile a vulnerable corpus · enumerate an attack surface · fuzz to a PoV · auto‑generate an exploit · patch and re‑verify · explain how mitigations change the game.
