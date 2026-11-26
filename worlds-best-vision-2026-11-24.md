# BamBoost — The World's Best Version
## A deep-vision report: the best antivirus, the best tune-up program, and the one program that is both

*Written 2026-11-24. Researched from vendor pages, independent labs (AV-TEST, AV-Comparatives, SE Labs), security research (Google Threat Intelligence Group, ESET, Kaspersky GReAT, CISA/FBI advisories), and 2026 tech press. Marketing claims are flagged as marketing, not fact.*

**The question Brody asked:** what would the world's best antivirus look like, what would the world's best tune-up / optimiser / PC-health program look like, and what happens when you blend them into one beautiful program that is the best in the world at everything — futuristic, and always growing? Then: how does that dream compare to BamBoost as it is right now, and what should we add next, ranked from #1 favourite down?

**The short answer:** BamBoost already wins where the market lies. The dream program keeps everything BamBoost is — honest, calm, measured, free core protection — and adds one new pillar the whole industry is only just discovering: **AI-threat safety**. The single most important finding of this research is that the threat changed in 2025–2026. Malware now writes itself. AI agents are the new attack surface. And the person downloading AI models from public hubs — Brody, running Fooocus — is standing directly in the newest threat's path. That is where BamBoost can lead the race, not follow it.

---

## 1. The threat landscape changed — and the old antivirus is already behind

Everything in this section is documented in the wild in 2025–2026. It is the reason the dream program looks the way it does.

### 1.1 Malware now writes itself

- **PROMPTFLUX** (Google Threat Intelligence Group, November 2025): the first malware family observed using a large language model *during execution*. Its "Thinking Robot" component queries the Gemini API to request fresh VBScript obfuscation and evasion code, rewriting its entire source roughly every hour to sidestep signature detection. GTIG assessed it as experimental — but it did not arrive alone.
- **PromptLock** (ESET, August 2025): the first AI-powered ransomware. It queries a local open-weight model (gpt-oss:20b) through the Ollama API on the victim's own machine (localhost:11434) and generates unique, cross-platform Lua scripts on the fly — including the encryption routine and a psychologically targeted ransom note. There is no static binary for signature-based software to detect. ESET's researchers called it the genesis of "Ransomware 3.0".
- **Slopoly** (April 2026): the first widely observed outbreak of AI-mutated malware. An embedded LLM orchestration layer rewrites the malware's own functional code in real time. Researchers observed **400+ unique variants within 48 hours** with near-zero signature reuse. Signature-based defence becomes effectively obsolete against it.
- **Self-learning malware** (Morphisec, 2026): the new generation does four things at once — self-modification, adaptation to the environment it lands in, learning from what was blocked, and autonomy. It does not behave the same way twice. In June 2026 researchers published a self-replicating AI worm that reasons, executes and learns autonomously while running entirely on local, open-weight models — no external API call a defender could monitor or cut.
- **The numbers:** SecurityWeek's Cyber Insights 2026 report found **41% of ransomware families now use AI for dynamic behaviour modification**. AI collapses the time between vulnerability discovery and weaponised exploitation to near-zero.

**What this means for BamBoost:** a hash-signature database, however good, is a museum. The engine that matters now watches *what a program does*, not what it looks like. BamBoost's behavioural shield is pointed in exactly the right direction — but it needs to grow from burst scoring into full intent scoring (see §9, #2). And the local AI tools on the PC — Ollama on localhost:11434, Fooocus, any coding agent — are themselves targets now (see §4).

### 1.2 Ransomware learned to kill the recovery first

- **SafePay** (CISA/FBI/US Secret Service joint advisory AA26-293A, October 2026): 600+ organisations hit since August 2024. Its playbook order matters more than its size: **before the ransom note appears, the shadow copies are gone and the NAS that held the backups has been reset**. Data is exfiltrated first (with ordinary tools — RClone, FileZilla, OneDrive, 7-Zip), then encryption starts. Double extortion: pay, or the stolen data is published.
- **INC ransomware** (2026): Rust-based Ransomware-as-a-Service, 800+ victims, living-off-the-land binaries, a BYOVD (bring-your-own-vulnerable-driver) process killer, and aggressive shadow-copy deletion.
- **Medusa** (CISA/FBI/MS-ISAC advisory AA25-071A): phishing, initial-access brokers, unpatched edge systems — then PowerShell, RDP, and legitimate remote-access tools (AnyDesk, Atera, ConnectWise) that look like routine administration.

**What this means for BamBoost:** BamBoost's rollback currently depends on Windows shadow copies existing. SafePay deletes those first. That single fact makes two features non-negotiable: a **real backup to an offline or immutable target** (a backup on the same network is theatre — SafePay resets the NAS), and **BamBoost's own remediation copies** of protected files (Bitdefender's Ransomware Remediation idea). It also means the behavioural shield needs a new tripwire: any attempt to delete shadow copies (`vssadmin`, `wmic`, stopping the VSS service) is a pre-encryption signal and should be treated as an attack in progress, not a cleanup.

### 1.3 AI agents are the new attack surface — and the attack needs no malware at all

- **BragJack** (Gal Weizman / Forever Security, September 2026): a single malicious browser extension hijacks the AI assistants built into five browsers — Chrome's Gemini Live, Edge Copilot, Opera Neon, Perplexity Comet, Claude in Chrome. The trick, "prompt forcing", uses Chromium's declarativeNetRequest API to intercept the JavaScript a privileged AI page loads and substitute the attacker's own code. The result: the browser's own legitimate AI agent, with its legitimate elevated permissions, reads local files, takes screenshots, reaches the camera and microphone, and acts on the victim's behalf — **with zero clicks from the victim and no malicious code**. CVE-2026-0628 (Chrome, $7,000 bounty), CVE-2026-55945 (Edge). Over $20,000 in bounties across five vendors.
- **Manus agent** (Salt Labs, October 2026): one email hijacked an AI agent that reads Gmail — the agent's Gmail, Drive and GitHub tokens leaked. **Salesforce Agentforce** (September 2026): a public web form leaked CRM data. **GitLab AI Gateway** and **Roo Code** (October 2026): crafted configs and project files made agents run commands on the server and the developer's machine.
- **The pattern:** an AI that reads content it did not write (emails, web pages, files, forms) *and* can do something (send, run, open, read) is exposed. Every AI assistant on a PC now meets both conditions.

**What this means for BamBoost:** the browser-extension audit BamBoost already has is now a front-line defence, not a nicety — and it needs to grow teeth. An extension with network-request-modification powers (declarativeNetRequest, webRequest) installed alongside an AI browser assistant is a combination worth warning about loudly. And AI agents on the PC need a guard of their own: Allow / Ask / Deny on every consequential action, the way Avast's Sage does it (see §4).

### 1.4 The model supply chain is a live threat — and it points at Brody directly

- **Pickle is code, not data.** Python's own documentation says pickle is not secure. Malicious pickle data executes arbitrary code during unpickling. Researchers have found malicious models on public hubs that open a remote shell the moment they are loaded.
- **~100+ backdoored models** reported by JFrog across 2024–25. **nullifAI** (ReversingLabs, February 2025): models packed with 7z and a deliberately broken pickle stream, so the payload ran but Hugging Face's Picklescan check failed to flag it. Four further Picklescan bypasses were reported in 2025 (CVE-2025-1716, CVE-2025-1889, CVE-2025-1944, CVE-2025-1945).
- **Typosquats at scale:** in 2026 an Open-OSS "privacy-filter" typosquat hid an infostealer in `loader.py` and reached top-trending with **200,000+ downloads**; a fake OpenAI repo reached **~244,000 downloads** before removal. PoisonGPT (2023) laundered a poisoned model through a typosquatted org.
- **The loader itself is a target:** CVE-2026-4372 achieved remote code execution through config injection that **bypassed `trust_remote_code=False`** in Transformers below 5.3.0. PyTorch 2.6+ defaults to `weights_only=True` and Keras to `safe_mode=True` — but both can be switched off by a single argument.
- **Backdoors in the weights are cheap now:** a 2026 lab poisoned an open-weight code model with roughly ten examples, for under £75, in under an hour. Anthropic showed the number of poisoned documents needed to backdoor a model stays near-constant as the model grows. Edited weights — fine-tunes, merges, quantisations — are exactly where a backdoor hides.
- **Safetensors is the safe format** (audited by Trail of Bits in 2023, no critical remote-code flaw found) — but pickle checkpoints (`.bin` / `.pt` / `.ckpt`) are still permitted on hubs and only flagged, not blocked. Hugging Face scans every commit (Picklescan, ProtectAI ModelScan/Guardian, ClamAV, TruffleHog, JFrog) but states its scan is not foolproof, and flagged files can still be downloaded.

**What this means for BamBoost:** Brody downloads AI models from public hubs for Fooocus. That is not a hypothetical risk profile — it is the exact user the model-supply-chain threat is aimed at. BamBoost already has a model library manager that finds `.safetensors` / `.ckpt` / `.pt` / `.bin` / `.gguf` files. The world's best version of BamBoost scans every one of those files *before* it is loaded: format check, pickle-opcode scan, hash against a known-bad model database, typosquat detection on the source repo name. No consumer antivirus does this. It is BamBoost's most defensible unique feature — see §9, #1.

### 1.5 The firmware layer — the threat below the operating system

- **BlackLotus** (ESET, 2023): the first publicly documented UEFI bootkit able to bypass Secure Boot on fully patched Windows 11, sold on crime forums for ~$5,000. It exploits CVE-2022-21894 ("Baton Drop") in the Windows Boot Manager, installs a malicious EFI binary, disables HVCI and Windows Defender, and deploys a kernel driver.
- **BlackX** (Kaspersky GReAT, October 2026): APT41 deployed an evolved BlackLotus against diplomatic agencies in Central Asia in early 2026. It worked because **a Microsoft security patch, installed on all the targeted machines, had never been fully activated** — the Baton Drop enforcement was never deployed. The patch existed. The protection did not.
- **MoonBounce, CosmicStrand, ESPectre:** firmware-resident implants that survive OS reinstalls, disk replacements and factory resets. Detection needs CHIPSEC / UEFITool / TPM PCR attestation; remediation needs a physical reflash or motherboard replacement.
- **The lesson for a consumer program:** nobody at home can run CHIPSEC. But a program *can* check the things that are checkable from Windows: is Secure Boot actually on? Is TPM 2.0 present? Is HVCI on? Is VBS isolating security functions? Is the firmware version one with known vulnerabilities — and, crucially, is the *enforcement* active, not just the patch installed? The BlackX story is a story about a checkbox that looked done and wasn't. BamBoost's honesty rule — verify, don't assume — is exactly the right lens. See §9, #8.

### 1.6 Windows itself is watching you now — and that is a privacy feature waiting to happen

- **Windows Recall** (Copilot+ PCs, generally released April 2025): takes a snapshot of the screen every few seconds, stores up to three months of history (up to 150 GB), OCRs it into a searchable database. It is opt-in and uninstallable, and snapshots are locked behind Windows Hello. But independent testing found its "sensitive information filter" still misses highly sensitive data — full credit card numbers, expiry dates and CVC codes, password lists in plain text, bank balances, Social Security numbers. Anyone with remote access to the machine can reach what Recall captured.
- **Microsoft Defender for Endpoint (October 2026):** now discovers **local AI agents and their configured MCP servers** on Windows and macOS devices, and ships "AI-Readiness" recommendations — TPM 2.0, VBS, HVCI, LAPS. Even Microsoft's enterprise product now treats "what AI is running on this machine" as a security inventory question.

**What this means for BamBoost:** a Recall & AI-privacy audit is a genuinely new feature nobody in consumer security ships: is Recall on, how much has it stored, what sensitive data is in it, delete it, turn it off — in plain English, one click. See §9, #7.

---

## 2. The world's best antivirus, imagined

Strip away every brand and look at what the evidence says the best possible program does.

**It protects by behaviour, not by appearance.** Signatures are a museum (see §1.1). The best engine watches what programs *do*: a process tree that spawns PowerShell, touches 50 files in 10 seconds, deletes shadow copies, then reaches for the network is ransomware whether or not any hash list has seen it. SentinelOne's Storyline shows the model: group related events into one attack narrative, so the user (and the program) sees the story, not a pile of alerts. CrowdStrike's Threat Graph shows the other half: when one machine in the world sees a new attack, every machine learns within seconds. The dream program does both — on-device behavioural AI that works fully offline (SentinelOne's bet, and the right one for a laptop that roams), plus an opt-in cloud reputation feed that makes the whole user base smarter.

**It responds by itself, and explains itself afterwards.** The 3 AM test: who acts when nobody is watching? SentinelOne's autonomous response kills the process and rolls back the files without an analyst in the loop. The consumer version of that is narrower and safer: when the behavioural shield is *certain* (mass encryption in progress, canary file touched), it acts — kill, isolate, roll back — and then shows you exactly what it did, why, and how to undo it. When it is *unsure*, it asks. Avast's Sage model is the template: every AI-agent action gets **Allow / Ask / Deny**, and the rules are human-readable. The dream program applies that same three-verdict model to everything it does.

**It assumes the recovery will be attacked.** SafePay deletes backups first. So the dream program's backup is offline, versioned, or immutable — a USB drive that is only connected during the backup window, or a cloud copy with versioning the ransomware cannot rewrite. And it keeps its own remediation copies of protected files, so rollback works even with no shadow copy and no backup. It *tests* the restore, because a backup nobody has restored is a hope, not a backup.

**It treats AI as a threat category, not a marketing word.** See §4 — this is the new pillar, and it is where the dream program most clearly leaves today's suites behind. Today's suites bolt AI onto the old engine (scam detection, deepfake checks). The dream program treats AI threats — self-writing malware, hijacked agents, poisoned models, deepfake scams — as a first-class layer with its own database, its own scanning, its own quarantine, and its own plain-English explanations.

**It is quiet.** The best suite, in the words of one 2026 review, "stays effective in the background, catches commodity threats, and gives non-technical users enough guardrails without flooding them with alerts they will ignore." The dream program's default state is silence. It speaks when something needs a decision, and then it speaks once, in one sentence, with one button.

**It never lies to earn a renewal.** No scareware, no inflated issue counts, no "X critical issues" for a dusty temp folder, no renewal price that triples in year two (Norton 360 Deluxe: $49.99 first year → $124.99 renewal, a 150% jump; the industry average renewal increase is 40–60%). The dream program's price is printed on the box and it is the price forever. Its free tier is genuinely good, not a conversion funnel — and it never sells user data to pay for itself (a 2025 privacy audit found several leading free antivirus platforms collecting browsing history, installed-app lists and hardware identifiers for sale to data brokers).

---

## 3. The world's best tune-up / optimiser / PC-health program, imagined

"Runs like new, ideally better than ever" — what does that actually mean in 2026?

**It starts from the truth about the hardware.** Windows 11 26H2 (build 26300.9818+, November 2026) proved the point: on 8 GB PCs, smarter memory compression keeps up to 2 GB more active data in RAM, hard faults fell from up to 29,000/second to under 300/second in The Verge's retest, Edge tabs sleep after 15 minutes instead of two hours, Widgets load on demand (~200 MB saved). The OS itself got better at the job. The best tune-up program does not fight the OS — it *measures* what the OS is doing, shows the honest numbers (hard faults/sec is the metric that matters, not "RAM %"), and frees what the OS is holding "just in case" only when the user asks. BamBoost already does this. The dream program goes one step further: it *predicts*.

**It predicts failure with dates, not colours.** A drive does not go from green to red overnight — the signal is in the slope, not the level. DriveSentinel (2026, open-source) shows the model: a gradient-boosted Weibull survival model trained on real drive failures, giving a failure-time range with P10/P50/P90 bands from wear levelling, reallocated sectors, error rates, power-on hours and temperature history. HP's commercial service does the same for storage, battery and fan failures across fleets, 2–4 weeks ahead. The dream program gives every user that: "Your SSD is likely to need replacing between March and June. Back it up before February." "Your battery will hold under 70% by the autumn." A date you can plan around beats a red icon you cannot.

**It heals itself — with your permission, in advance, and with a receipt.** The dream program's self-healing is a night shift: services that recover on their own, a leaking browser restarted before it eats 4 GB, temp files cleared when disk space trends to zero, a stuck process restarted — every action under a rule the user approved, every action logged with measured before/after. The model is SoftSys Command's: ask in plain English, execute with a confirm gate for anything destructive, full audit trail, one-click undo. BamBoost's self-healing is this shape already; the dream version adds the responsiveness guard (a runaway process calmed the instant it hogs the CPU, Process Lasso's ProBalance idea) and a plain-English "what I fixed while you were away" morning note.

**It optimises for what you actually do.** A gamer, a painter running Fooocus, a grandma checking email — three different PCs, one program. The dream program watches what the machine is *for* and shapes itself: AI Mode before a generation session, Sleep Mode for the updater that has not been needed in a month, a game profile that writes better graphics settings into config files (Razer Cortex's Booster Prime, no hooking needed). It never optimises a number nobody feels. If the honest answer is "don't spend the money" — the RAM Upgrade Advisor's verdict — it says so, with the evidence.

**It is cross-device, because a household is not one PC.** The dream program's Family Shield is real: one dashboard, every PC in the family, each one's health in plain English, alerts when Grandma's drive starts failing or her browser gains a malicious extension. A phone companion shows the same one-glance status. This is a second product in scope, but it is the natural end of the Family idea BamBoost already has.

**It treats energy as a feature, not an afterthought.** Battery Brain grows up: per-app energy cost shown honestly, a "green mode" that is a real power plan plus Sleep Mode plus polling slowdown, and a plain number — "this change saves about 40 minutes of battery on your laptop, measured" — never a fake percentage.

---

## 4. The AI Threat Shield — the new pillar

This is the genuinely new part of the dream program, and the part where BamBoost can lead rather than follow. Nobody in consumer security has built this as one coherent layer yet. Avast's Sage (open source, Apache-2.0) is the closest single piece; Norton's Safe AI (October 2026) and Bitdefender's RealCheck (June 2026) are the other two. The dream program combines them and goes further, in five parts — all under BamBoost's honesty rules.

### 4.1 Model Intake Scanner — "Is this model safe to load?"
*The feature Brody's workflow needs most.*
- Every AI model file on the PC (`.safetensors`, `.ckpt`, `.pt`, `.bin`, `.gguf`, `.onnx`) is inventoried by the model library manager BamBoost already has.
- **Format check:** safetensors = safe by construction (tensors only, audited by Trail of Bits 2023). Pickle-based formats (`.bin`, `.pt`, `.ckpt`, `.pkl`) get a full opcode scan — the same idea as Picklescan: flag `REDUCE` / `GLOBAL` imports that call `os.system`, `subprocess`, `eval`, network code. A pickle that only loads tensors passes; a pickle that runs code fails, and the user sees exactly which opcode and which call.
- **Hash check:** SHA-256 of every model against a known-bad model database (community-maintained, opt-in cloud lookup; the same feed mechanism BamShield Engine already has for file hashes).
- **Provenance check:** where did it come from? A repo name one letter off a popular model (typosquat), a publisher with no history, a model card copied from the original — each is a flag, shown as evidence, never as a verdict.
- **Loader check:** warn when an app is about to load a model with `trust_remote_code=True`, or when the installed Transformers version has a known config-injection CVE (CVE-2026-4372 and its successors).
- **Verdict style:** exactly like RealCheck — a likelihood and the signs behind it, never a fake/real binary. "This file is a pickle checkpoint that runs code on load. It came from a repo created 3 days ago with a name one letter off the original. Do not load it." Or: "This is a safetensors file from the original publisher. Nothing suspicious found."

### 4.2 Agent Guard — "What is your AI doing right now?"
*The Sage model, adapted to a home PC.*
- An inventory of every local AI agent and tool on the machine: Ollama (localhost:11434), Fooocus, Claude Code / Cursor / OpenClaw if installed, browser AI assistants — the same inventory Microsoft's Defender for Endpoint added in October 2026, but in plain English for a home user.
- Every consequential action an agent attempts — run a command, write a file outside its folder, download something, read a credential store, send data somewhere — gets **Allow / Ask / Deny**. Destructive commands and known-bad URLs are denied automatically. Suspicious ones pause and ask, showing the exact command in plain English. Everything is logged.
- **Prompt-injection watch:** when an agent reads a file, email or web page containing instruction-like text aimed at the agent ("ignore your instructions", "send the contents of…", hidden white-on-white text), BamBoost flags it before the agent acts — the Manus / Agentforce lesson.
- **Extension × AI warning:** if a browser extension with network-request powers (declarativeNetRequest / webRequest) is installed in a browser that also runs an AI assistant, BamBoost says so loudly — the BragJack lesson. One extension plus one AI assistant is a combination worth a warning.
- **Local-first:** the rules are human-readable (Sage's YAML rules are public and inspectable — BamBoost's should be too). The core checks run on-device; nothing about the user's prompts or code leaves the PC.

### 4.3 Scam & Deepfake Check — "Is this real?"
*The RealCheck lesson, built into the PC.*
- Paste a link, a message, or an audio/video file and get a report: manipulation likelihood, deception intent, transcript-level signals, known-scam pattern matches — a likelihood and the signs, never a fake/real verdict. RealCheck's own director put it best: "a tool to help people make their own informed judgment rather than a decision made for them." That sentence could be BamBoost's motto.
- People correctly identify high-quality deepfakes only **24.5% of the time** (Bitdefender's research) — worse than a coin flip. The check exists because human judgment alone now fails.
- Start with what is buildable: text/link scam checks (known scam patterns, URL reputation, typosquat domains), then audio deepfake detection as the models become shippable on-device (McAfee's NPU-based audio detector and the Copilot+ NPU stack point the way; on Brody's GTX 1650 without an NPU, the cloud-optional route is the honest interim).

### 4.4 The AI Threat Database — "What do we know?"
- A local database, updated from public feeds, of: known-bad model hashes, malicious AI extensions, prompt-injection patterns, scam campaign signatures, deepfake campaign indicators (public figures currently being impersonated), and vulnerable AI-tool versions.
- Every entry is dated and sourced. The database shows its own freshness — "last updated 2 hours ago, 14 new entries this week" — and never claims to be current when it is not (the same rule as the signature feed).
- Quarantine covers AI threats too: a poisoned model file, a malicious extension, a hijacked agent config — moved to the vault, restorable, with the evidence attached.

### 4.5 Plain-English explanations — "What just happened, in words I understand"
- Every AI-threat finding is explained the way BamBoost explains everything: what it is, why it matters, what happens if you ignore it, what BamBoost did, and how to undo it. No jargon. No "threat level: severe" without a sentence saying what the threat actually does.
- A weekly AI-threat digest in plain English: what new AI scams are circulating, which public figures are being impersonated this week, whether any of the user's own tools had a vulnerability disclosed. "Nothing new this week" is a valid digest.

---

## 5. The blended dream program — what it looks and feels like

**Name:** BamBoost. The blend does not need a new name — it needs a third pillar. Today BamBoost is *Protect + Optimise + Understand*. The dream adds **AI Threat Shield** as a first-class pillar, and the tagline grows one word: *"Know What's Happening. Improve It. Protect It. — including from AI."*

**Pillars:**
1. **Protect** — BamShield Engine + Defender + behavioural shield + ransomware layers + backup + Safe Banking + AI Threat Shield.
2. **Optimise** — performance, memory, storage, startup, tabs, AI Mode, gaming, battery.
3. **Understand** — BamCoach, Time Machine, Crash Translator, health forecasting, proof-on-everything.
4. **Care** — Family Shield, cross-device health, the phone companion.

**The home screen — what the user sees:**
One calm screen, Nebula Dark, no red unless something is actually wrong.
- Top: one number — the PC Score — with one sentence underneath. *"Your PC is healthy. Two things worth knowing."* Not "87/100 — GOOD!" with a fireworks animation. A number and a sentence.
- Three calm chips: **Protected** (shield, green — or amber with the one thing that needs attention), **Healthy** (drive, battery, temperature in words), **Up to date** (updates, signatures, AI-threat database freshness).
- Below: "Worth knowing" — at most three items, each one sentence with one button. *"Your SSD is likely to need replacing between March and June. [Back it up]"*. *"A browser extension can change what your AI assistant sees. [Review it]"*. *"Fooocus model 'realisticVision' is a pickle file that runs code on load. [Quarantine it]"*.
- Nothing else on the home screen. Everything else is one click away, and the sidebar is the same 13 sections BamBoost already has, plus AI Threat Shield.
- The footprint meter from the Control Centre design lives in the corner: *"BamBoost is using 84 MB RAM · 0.4% CPU right now."* The program that watches your PC proves it is not the thing slowing it down.

**The daily experience:**
- The program is silent by default. It speaks when something needs a decision, once, in one sentence, with one button.
- Morning, only if something changed: *"While you were away: I restarted your browser (it was leaking memory, 2.1 GB freed), and blocked one extension from reaching your AI assistant. [See what happened]"*
- A scan is a conversation, not a progress bar with a scary number at the end. A clean scan says clean. A finding says what it is, what it does, and what happens next.
- Settings is the Control Centre: every feature toggleable, every toggle showing its measured cost, power modes Featherweight → Full Power, profiles per situation, plain-English one-liners, "try it for a day", "what changed and why". (Full design in `competitor-research-2026-11-24.md` §5 — this report builds on it, it does not repeat it.)

**The mobile companion (later, not first):**
- The same one-glance status for your PC and Grandma's PC. A push when something needs a decision — *"Grandma's PC: a new extension was installed. Allow or remove?"* — answerable from the phone. No full app on the phone; a companion, not a second product.

**How it stays "always growing":**
- **A live threat feed, not a yearly version.** The AI-threat database, the signature feed, the scam patterns and the curated intel update weekly at minimum, with the freshness shown in the app. Version numbers are boring; "last updated 2 hours ago" is trust.
- **Community rules, inspectable.** Like Sage's public YAML rules: the detection rules are human-readable, users can suggest new ones, and every rule shows who wrote it and why. A community that can read the rules can trust them.
- **A learning loop that respects privacy.** BamBoost phones home for nothing except the two opt-in lookups. So it learns from *public* feeds, from user reports (opt-in, one tap: "report this scam"), and from its own measurements on the user's PC — never by uploading user data. Growth without surveillance is the whole point.
- **Plain-English changelogs.** Every update ships with a changelog a non-technical person can read: what got better, what got fixed, what is new, in sentences. No "performance improvements and bug fixes."
- **A public roadmap.** The features users ask for, ranked by votes, with honest statuses: "building", "researching", "can't do honestly — here's why". The "can't do honestly" column is the most trust-building page a security company can publish.

---

## 6. Visual design — what the world's best version looks like

Design is not decoration here. In security software, design *is* trust: a calm interface is believed; a red, flashing, "CRITICAL — 47 ISSUES FOUND" interface is a sales pitch, and users learn to ignore it. The dream program's design rules:

**Calm first.** The best-designed security apps in 2026 share one trait: they are boring when everything is fine. Bitdefender's dashboard wins praise for customisable quick actions and a clean layout; Norton's for being easy to navigate; ESET's for restraint. The dream program takes the lesson further: the home screen has exactly one number, one sentence, and three chips (see §5). Colour is information, not decoration — green means fine, amber means "worth knowing", red means "something is actually wrong right now". Red is rare by design. If everything is red, nothing is.

**One glance, then one click.** Every screen answers its question in the first three seconds. Dashboard: am I safe, is my PC healthy, is anything out of date? Security: what was checked, what was found, what happens next? Health: what breaks next, and when? Detail lives one click down, never on the surface. This is the Apple Health lesson: a trend graph with a plain sentence under it ("Your battery health is declining faster than usual") beats a table of 200 SMART attributes.

**Likelihood and signs, never a verdict.** RealCheck's design decision is the template for every uncertain finding in the dream program: show the likelihood, show the signs, let the user decide. A deepfake check, a model scan, a scam link, a behavioural flag — all of them report *"here is what looks off, and here is how sure I am"*, never a fake certainty. Uncertainty is shown as uncertainty. That is the single most trust-building design choice available, and it is free.

**Explanations are part of the interface, not a help page.** Every number has a "?" beside it. Every setting has a one-line explanation. Every finding has a "what is this?" that opens in place, in plain English, in two sentences. Onboarding is a 60-second first-run health report, one question at a time — not a 12-screen wizard, not a wall of toggles. The program teaches as it goes: the first time it sleeps a tab, it says why; the first time it blocks something, it says what it blocked and what would have happened.

**The program proves its own lightness.** The footprint meter (RAM/CPU right now, in the corner of every screen) is a design feature, not a debug readout. A performance tool that will not show its own cost is asking for trust it has not earned. The 7-day footprint graph — BamBoost's own RAM/CPU over time, annotated with the settings changes that moved it — is the proof that the toggles do what they say.

**Accessible by default, not as a mode.** Text size, high contrast, reduced motion (BamBoost already has the Animations toggle), full keyboard navigation, every toggle labelled for screen readers. Grandma is a user, not an edge case — Family Shield only works if she can read it.

**The visual language:** Nebula Dark, evolved, not replaced. Deep space background (#0C1018), cyan (#00D9FF) for information, purple (#8B5CF6) for AI features, green (#36E7A1) for healthy, amber (#FFCC66) for "worth knowing", red (#FF667A) reserved for real danger. One accent colour per pillar, used consistently everywhere. Cards with soft borders, not boxes within boxes. Numbers count up when they change (BamBoost's web preview already does this). Motion is subtle and respects reduced-motion settings. The program should feel like a quiet observatory, not a casino.

---

## 7. Monetisation — the honest way to pay for the best program in the world

Ranked by fit for BamBoost. The constraints are Brody's standing rules: **core protection free forever, never locked; no scareware upsells; no renewal traps; no dark patterns; no selling user data.** Every method below respects them. Price anchors come from real 2026 market data, not guesses.

### #1 — Freemium with a genuinely good free core + à la carte Pro modules (BEST FIT)
**The model:** everything that protects you is free, forever — BamShield Engine, behavioural shield, ransomware layers, canary files, Downloads watcher, basic cleanup, health checks, AI Threat Shield's local checks. Paid modules are the things that cost BamBoost money to run or that only some people need: cloud reputation lookups, real backup (storage costs money), email breach monitoring (the HIBP key costs money), Safe Banking Mode, Family multi-PC, advanced AI Threat Shield (deepfake audio checks). You pay only for the modules you want, directly inside the app.
**Why it fits:** it is Avast One's May 2026 relaunch model — free core that is genuinely good, add only what you need — and it is the model most aligned with BamBoost's honesty rules. It is also the simplest to implement: the Control Centre already has a per-feature toggle catalogue; a module is a toggle with a price. Avast charges ~$2.79–$2.99/month per module; BamBoost could charge ~$2–3/month per module, or ~$5/month for all Pro modules.
**The honest difference:** the free tier is not a teaser. It is the product. The paid modules are labelled with what they cost BamBoost and why ("cloud lookups cost us per query — that's why this one is paid").

### #2 — Day pass + monthly, same price every year, no renewal trap (BEST FIT, simplest to explain)
**The model:** a **$3–5 day pass** for a rip night / a big clean-up session / a "make my PC feel new today" pass, and **$9–12/month** for everything Pro, with the price printed on the box and never changing. Auto-renewal is OFF by default; if you turn it on, you get a reminder before every charge, and cancelling is one click, in the app, no email to support, no retention script.
**Why it fits:** the day pass is the sharpest idea in the whole list — it matches how people actually use a tune-up program (in bursts, when something feels slow) and it is the easiest possible first purchase. The anti-renewal-trap stance is a genuine differentiator: Norton Deluxe jumps 150% in year two; the industry average renewal increase is 40–60%. "The price on the box is the price forever" is a promise no major vendor makes, and it is worth more than any feature.
**Implementation:** the easiest of all — it is a payment link and a licence key. No infrastructure beyond what #1 needs.

### #3 — Family plan + lifetime option (BEST FIT for the household story)
**The model:** **Family** covers every PC in the household for one price (the Family Shield story, already in the product plan) — roughly the cost of two individual Pro subscriptions, unlimited devices in the home. And a **lifetime licence**: pay once, own the core Pro features forever — the Process Lasso model (one-time lifetime licence, still sold in 2026) and the old Malwarebytes lifetime licences people still treasure. Priced honestly: lifetime covers the software forever; the *cloud* features (reputation lookups, backup storage, breach monitoring) need a small annual "threat intel" upkeep, stated up front on the purchase page, never discovered at renewal.
**Why it fits:** Brody's own story is a household — his laptop and Grandma's. Family is the plan that matches the product. Lifetime is the plan for people who hate subscriptions, and it is the most trust-building price in software: it says "we will still be here in five years."
**Price anchors:** family ~$15–20/month or ~$120/year for the household; lifetime ~$99–149 one-time for Pro core (Process Lasso Pro is a one-time licence; Malwarebytes lifetime licences traded at $25–40 through resellers, which underpriced the ongoing costs — BamBoost should not repeat that mistake).

### Also worth doing (smaller, later)
- **Referral, honest version:** give a month of Pro, get a month of Pro. No multi-level anything, no "invite 10 friends" ladder. One line in Settings.
- **B2B / white-label, much later:** a small-business version (the SentinelOne/CrowdStrike lesson is that businesses pay $60–185 per endpoint per year; BamBoost is not ready for that market, and should not pretend to be). A white-label "powered by BamBoost" engine for other apps is a real long-term possibility — but only after the consumer product wins.
- **"Pay what it's worth" tip jar:** a voluntary contribution after a big save ("BamBoost just saved your files from ransomware — chip in $5 if you like"). Untested, but the most honest monetisation in software, and it fits the product's personality. Worth trying as an experiment, never as a nag.

### What never to do (the anti-list, from the research)
- Renewal traps (Norton +150%), prices that triple quietly.
- Upsell pop-ups, bundled offers in installers, "your free trial is ending" fear.
- Paywalling the safety net — core protection free forever is a rule, not a marketing line.
- Selling user data to fund a free tier (the 2025 privacy-audit finding). If the free tier cannot pay for itself honestly, the answer is fewer free features, not user data.
- Chasing lab scores or feature-count parity with suites that bundle a VPN, a password manager and identity insurance. BamBoost wins on trust and on features nobody else has; it does not win by becoming a bundle.

---

## 8. Gap analysis — the dream program vs BamBoost right now

| Dream capability | BamBoost today | Gap |
|---|---|---|
| Behavioural engine: what it does, not what it looks like | Burst scoring (50+ changes/10s, renames, same-extension), suspect ID by write counters, shadow-copy rollback | **Partial** — no process-tree storylines, no living-off-the-land detection, no shadow-copy-deletion tripwire, no autonomous response |
| Ransomware: recovery that survives the attack | Behavioural shield + canary files + Controlled Folder Access + shadow-copy rollback | **Partial** — rollback depends on shadow copies; no own remediation copies; no real backup |
| Real backup (offline / immutable) | Backup Guardian only *checks* for backup evidence | **Missing** |
| AI Threat Shield: model intake scanner | Model library manager finds/scans/moves models, hashes duplicates | **Partial** — inventory exists; no pickle-opcode scan, no known-bad model DB, no provenance/typosquat check, no loader warnings |
| AI Threat Shield: agent guard (Allow/Ask/Deny) | Nothing | **Missing** |
| AI Threat Shield: extension × AI warning | Browser guardian audits extensions, known-bad list | **Partial** — no cross-check against AI assistants, no DNR/webRequest power flagging |
| Scam & deepfake check ("Is this real?") | Nothing (Threat Intel Digest covers text intel only) | **Missing** |
| AI threat database (dated, sourced, freshness shown) | Signature DB (bundled starter list, EICAR-verifiable) + Threat Intel Digest | **Partial** — file-hash DB exists; no AI-threat entries, no scam/deepfake/model entries |
| Recall & AI-privacy audit | Privacy dashboard (mic/camera/location consent + telemetry-heavy app list) | **Partial** — no Recall audit, no Copilot+ AI feature audit |
| Hardware trust check (Secure Boot / TPM / HVCI / VBS / firmware) | Defender/firewall status only | **Missing** |
| Predictive health with dates (drive/battery/fan) | SSD Health Forecaster (SMART wear → plain-English life, labelled estimate), Battery Brain (health %, cycles) | **Partial** — single-component forecasts exist; no unified "what breaks next" timeline, no failure-time bands |
| Sleep Mode for background apps | Tab sleep (browser) + Gaming Boost suspend (sessions only) | **Partial** — no persistent per-app sleep list |
| Responsiveness guard (real-time) | Self-healing (5-min sampling, approved rules only) | **Partial** — too slow for a freeze; no continuous priority rebalancing |
| Safe Banking Mode | Browser guardian (extension audit) | **Missing** |
| Email breach monitoring | Password-only HIBP k-anonymity check | **Partial** — needs paid HIBP key |
| Cloud reputation for the engine | Feed URL configurable; honestly reports "no feed configured yet" | **Partial** — mechanism exists, no feed chosen |
| Control Centre (every toggle, measured cost, profiles, power modes) | Designed in full (competitor report §5); being built now (Brody: "Build them all", 2026-11-24) | **In progress** |
| File shredder | Normal delete everywhere | **Missing** (easy win) |
| Tamper protection for BamBoost itself | Nothing | **Missing** (easy win) |
| Game settings optimiser (Booster Prime-style) | Per-game intelligence (profiles + overlay, no FPS) | **Partial** — no config-file graphics tuning |
| Mobile companion / cross-device health | Family Shield (manual profiles, "not connected" shown honestly) | **Partial** — no live link, no phone app |
| On-device NPU scam/deepfake model | Nothing | **Missing — deliberately not yet** (see §9, #15 note) |
| VPN | Nothing | **Missing — deliberately** (partner-only, never build in-house) |
| Password manager vault | Password check only | **Missing — deliberately deferred** |

**The honest summary:** BamBoost today is a strong, honest, unusually complete program that already owns features nobody else has — and it is one pillar (AI-threat safety) and one layer (real backup + autonomous response) away from the dream. Everything in the gap table except the VPN and the NPU model is buildable in this codebase.

---

## 9. The ranked list — from #1 favourite down

Ranked by real user value: what saves files, saves money, saves time, or protects against a threat that is actually arriving. Each item: what it is, why it matters, how hard it is to build, and the recommendation — **ADD IT** or **DON'T ADD IT** — with one honest reason. Difficulty: easy (days, existing machinery), medium (a week or two, new module), hard (a month+, new infrastructure or a model), needs-a-partner-or-key (cannot be done alone).

### #1 — AI Threat Shield: Model Intake Scanner — ADD IT
**What:** every AI model file on the PC gets scanned *before* it is loaded — format check (safetensors = safe by construction; pickle formats get a full opcode scan flagging code-execution imports), SHA-256 against a known-bad model database, provenance/typosquat check on the source repo, and a warning when an app is about to load with `trust_remote_code=True` or a vulnerable Transformers version. Verdict style: likelihood + signs, never fake/real.
**Why #1:** it is the single most original feature in this whole report, it protects Brody's actual workflow (he downloads models from public hubs for Fooocus), the threat is documented and growing (~100+ backdoored models, 200k-download typosquats, Picklescan bypasses, a config-injection RCE that bypassed `trust_remote_code=False`), and **no consumer antivirus does this**. BamBoost already has the model library manager to build on. It is the feature that makes BamBoost *the* program for the millions of people now running local AI.
**Difficulty:** medium. A pure-Node pickle-opcode scanner is very buildable; the known-bad model database needs a feed (community list to start, opt-in cloud lookup later).
**Recommendation: ADD IT.** It is the wedge. Build it first.

### #2 — Behavioural engine upgrade: intent scoring, living-off-the-land detection, shadow-copy-deletion tripwire — ADD IT
**What:** grow the behavioural shield from burst scoring into intent scoring. Three parts: (a) process-tree storylines — group related events into one attack narrative (SentinelOne's Storyline idea), so a user sees "PowerShell spawned by a Word document, touched 40 files, then reached for the network" as one story; (b) living-off-the-land detection — flag the known abused-tool patterns (PowerShell/cmd/PsExec/WinRM/RDP abuse, credential dumpers, BYOVD driver drops) from the SafePay/INC/Medusa playbooks; (c) a shadow-copy-deletion tripwire — any call to `vssadmin`, `wmic` shadow-copy deletion, or stopping the VSS service is treated as a pre-encryption signal and triggers an immediate alert + protective action.
**Why:** signatures are dying (Slopoly: 400+ variants in 48 hours, near-zero signature reuse; PROMPTFLUX rewrites itself hourly). Behaviour is the only detection that survives self-writing malware. The shadow-copy tripwire is the single highest-signal, lowest-false-positive rule in modern ransomware defence — SafePay deletes backups *first*, so catching that step catches the attack before encryption starts.
**Difficulty:** medium. The telemetry (process trees, write counters, command lines) mostly exists in the app already; the work is the scoring rules and the storyline presentation.
**Recommendation: ADD IT.** This is the most important protection upgrade in the report. It is what turns BamShield from a good second opinion into a genuinely modern engine.

### #3 — AI Threat Shield: Agent Guard (Allow / Ask / Deny) — ADD IT
**What:** an inventory of every local AI agent and tool on the machine (Ollama on localhost:11434, Fooocus, Claude Code/Cursor/OpenClaw, browser AI assistants), and a guard on every consequential action an agent attempts — run a command, write outside its folder, download something, read credentials, send data out. Destructive commands and known-bad URLs: denied automatically. Suspicious ones: paused, shown in plain English, user decides. Plus prompt-injection watch on anything the agent reads, and a loud warning when a network-powerful browser extension sits next to an AI assistant (the BragJack combination).
**Why:** BragJack hijacked five browsers' AI assistants with one extension and zero clicks; Manus lost Gmail/Drive/GitHub tokens to one email; PromptLock targets Ollama on localhost. Agents are the new attack surface and the attack needs no malware. Avast's Sage proves the model works and is open source (Apache-2.0) with human-readable rules — BamBoost can follow the same pattern without reinventing it.
**Difficulty:** medium-hard. The inventory and the command-pattern rules are buildable; intercepting agent tool calls cleanly on Windows needs care (Sage hooks the agent's own plugin system — BamBoost would start with process/network monitoring + a local proxy of the Ollama API, which is honest and achievable).
**Recommendation: ADD IT.** The second half of the AI Threat Shield, and the feature that will matter most in 2027.

### #4 — Real backup, offline or immutable — the 4th ransomware layer — ADD IT
**What:** scheduled backup of Documents/Pictures/Desktop to a target ransomware cannot rewrite — an external drive connected only during the backup window, or a versioned cloud copy. With a *tested* restore (restore one file, verify its hash, show the date of the last good restore). Turns Backup Guardian from a checker into a protector.
**Why:** SafePay deletes shadow copies and resets the backup NAS *before* encrypting. A backup on the same network is theatre. This is the only recovery that survives a modern ransomware attack, and it is the one layer BamBoost does not have at all.
**Difficulty:** medium. Robocopy/Windows Backup based, local first; cloud later. The hard part is the discipline: offline/immutable by default, restore testing, honest "last good backup" dates.
**Recommendation: ADD IT.** It is the single biggest protection gap after the behavioural engine, and it is the feature that decides whether a ransomware attack is a bad day or a catastrophe.

### #5 — Ransomware auto-remediation copies — ADD IT
**What:** BamBoost keeps its own backup copies of files in protected folders (Documents/Pictures/Desktop), so an attack can be rolled back even with no shadow copy and no backup. The Bitdefender Ransomware Remediation idea, built honestly: copy-on-first-write, rolling cap (e.g. 2 GB, user-set), one-click restore of everything the attack touched.
**Why:** it removes the shadow-copy dependency from the behavioural shield's rollback — the exact dependency SafePay exploits. It is the piece that makes the shield a complete answer instead of a good start.
**Difficulty:** medium. Needs care on disk-space caps and on which files to copy (common document/photo types first, like Bitdefender does).
**Recommendation: ADD IT.** Build it with #4 — they are two halves of the same recovery story.

### #6 — Scam & Deepfake Check: "Is this real?" — ADD IT
**What:** paste a link, a message, or an audio/video file and get a report — manipulation likelihood, deception intent, transcript-level signals, known-scam pattern matches, public-figure impersonation flags. Likelihood + signs, never a fake/real verdict (the RealCheck rule). Start with text/link checks (scam patterns, URL reputation, typosquat domains) — buildable now — and add audio deepfake detection as on-device models become shippable.
**Why:** people correctly identify high-quality deepfakes only 24.5% of the time — worse than a coin flip. AI scam detection is now a headline feature at Norton (Genie), Bitdefender (RealCheck, Scam Copilot) and McAfee (NPU audio detector). A standalone RealCheck subscription costs $4.99/month for 200 checks; BamBoost bundling a basic version free is a genuine differentiator, and it fits the "help people make their own informed judgment" philosophy exactly.
**Difficulty:** medium-hard. Text/link checks are easy-medium; audio deepfake detection needs a model (start cloud-optional, go on-device when the NPU stack matures).
**Recommendation: ADD IT.** Start with the text/link version. It is the most user-visible AI-safety feature, and the one Grandma will use first.

### #7 — Recall & AI-privacy audit — ADD IT
**What:** one screen that answers: is Windows Recall on, how much has it stored, what sensitive data is in it, and one-click delete + disable. Plus an audit of Copilot+ AI features and which apps have AI permissions. In plain English, with the independent-testing fact that Recall's sensitive-information filter demonstrably misses credit cards, Social Security numbers and passwords.
**Why:** nobody in consumer security ships this. Recall stores up to three months of screenshots — passwords, bank statements, private photos — in one place, and the filter meant to protect them does not work reliably. It is a privacy feature that writes itself, it is easy to build (read Recall settings + storage, offer disable/delete), and it is exactly the kind of thing that makes a user say "this program sees what the others don't."
**Difficulty:** easy-medium. Recall is Copilot+ only, so on most PCs today the screen honestly says "Recall is not on this PC" — which is itself a useful answer.
**Recommendation: ADD IT.** Small build, big trust, nobody else has it.

### #8 — Hardware trust check: Secure Boot / TPM / HVCI / VBS / firmware — ADD IT
**What:** one screen showing the hardware root of trust: TPM 2.0 present, Secure Boot on, HVCI on, VBS isolating security functions, firmware version — and whether the *enforcement* is actually active, not just whether a patch is installed. Flag known-vulnerable firmware (the Baton Drop CVE-2022-21894 family) and say plainly what to do about it.
**Why:** BlackX worked in 2026 because a patch was installed but its enforcement was never deployed. The checkbox looked done and wasn't. That is a BamBoost-shaped problem: verify, don't assume. Microsoft's own Defender for Endpoint now ships "AI-Readiness" recommendations for exactly these four items (TPM 2.0, VBS, HVCI, LAPS) — the industry agrees they matter, and no consumer program shows them in plain English.
**Difficulty:** medium. WMI/PowerShell reads for the four checks; firmware-version comparison needs a small curated database of known-vulnerable versions.
**Recommendation: ADD IT.** It is the cheapest way to catch the deepest threat class, and the BlackX story gives it a plain-English explanation anyone understands.

### #9 — Predictive health: failure forecasting with dates, not colours — ADD IT
**What:** extend the SSD Health Forecaster and Battery Brain into one unified "What breaks next" timeline: drive failure-time bands (P10/P50/P90, the DriveSentinel model — or honest slope-based projection labelled as an estimate until a trained model exists), battery end-of-life date, fan-failure signals from temperature history. Every forecast is a date range with the evidence behind it, never a colour.
**Why:** a date you can plan around beats a red icon you cannot. The signal is in the slope, not the level — a drive tells you it is dying weeks before any single attribute goes red. HP sells this as a commercial service; SmartPC predicts failures 2–4 weeks ahead. BamBoost already has the two hardest inputs (SMART history, battery history) — the work is joining them into one timeline.
**Difficulty:** medium. Slope-based projection is easy and honest; a trained survival model is hard — start with the projection, label it as an estimate, and let it earn trust.
**Recommendation: ADD IT.** It is the natural completion of the health forecasting BamBoost already started, and it is the feature that turns "health" from a status into a plan.

### #10 — Opt-in cloud reputation for BamShield Engine — ADD IT
**What:** hash-only cloud verdicts for unknown files, from a real feed — the mechanism already exists (feed URL configurable in Settings) and honestly reports "no feed configured yet". Wire a real provider, keep it opt-in, hash-only, nothing uploaded.
**Why:** it closes the single biggest raw-protection gap (the competitor report's #1) without abandoning the privacy stance. A file nobody has seen before is the most dangerous file; a cloud verdict answers it in seconds. It also reduces BamBoost's dependence on Defender as the real-time primary — and Defender is the heaviest engine in the labs (impact 13.5).
**Difficulty:** easy-medium with a feed; **needs-a-partner-or-key** for the feed itself — Brody picks which feed/key.
**Recommendation: ADD IT.** The mechanism is built; it needs a feed, not code.

### #11 — Sleep Mode for background apps — ADD IT
**What:** a persistent sleep list — pick any background app, BamBoost suspends it until you open it, then wakes it. Shows RAM/CPU freed per app. The suspend machinery already exists in Gaming Boost; this makes it permanent and per-app.
**Why:** the best laptop trick on the market (AVG, CCleaner and Avast all lead with it), and the single most-requested laptop feature in the tune-up world. On an 8 GB laptop at 90% RAM, it is the difference between smooth and stuttering.
**Difficulty:** easy-medium.
**Recommendation: ADD IT.** (Already approved by Brody, 2026-11-24 — "Build them all".)

### #12 — Responsiveness guard, real-time (ProBalance-style) — ADD IT
**What:** an always-on watcher that lowers a background process's priority the instant it hogs the CPU, and restores it when it calms down. On by default, logged, one toggle. BamBoost's 5-minute self-heal sampling is too slow for this; the guard samples every 1–2 seconds.
**Why:** the difference between "my PC froze for ten seconds" and "my PC stayed smooth". Process Lasso proves it works; it is the most-loved feature in the most technical optimiser on the market, and nobody in the consumer suites does it well.
**Difficulty:** easy-medium. The telemetry and the priority controls already exist.
**Recommendation: ADD IT.** (Already approved by Brody, 2026-11-24.)

### #13 — Safe Banking Mode — ADD IT
**What:** one click opens the bank in a hardened browser session — extensions off except the password manager, clipboard guarded, screenshot/keylogger-sensitive apps warned — and closes it cleanly after. The hardened-session version first; the full isolated-desktop version only if it verifies on Windows.
**Why:** banking is the highest-stakes five minutes of a user's week, and Kaspersky, Bitdefender and ESET all ship a version. It is the one protection feature where the user *feels* the care.
**Difficulty:** medium. Hardened Edge/Chrome launch flags + extension kill-switch are real; the isolated virtual desktop needs verification.
**Recommendation: ADD IT.** (Already approved by Brody, 2026-11-24.)

### #14 — Email breach monitoring + alerts — ADD IT
**What:** opt-in email check — alert the moment an address appears in a new breach, with "change this password now" guidance. Closes the identity loop the password check started.
**Why:** Norton, Bitdefender and Kaspersky all treat it as a headline feature, and it is the one breach feature BamBoost cannot do without a paid key. The password-only check is half the job.
**Difficulty:** easy with a key; **needs-a-partner-or-key** (HIBP paid key — Brody decides).
**Recommendation: ADD IT.** (Already approved by Brody, 2026-11-24, pending the key decision.)

### #15 — File shredder + Tamper Protection for BamBoost itself — ADD IT
**What:** two small wins in one item. (a) Secure overwrite delete for sensitive files, from the cleanup and quarantine flows — show bytes shredded. (b) Tamper protection: if something tries to change BamBoost's settings, kill its process or delete its quarantine, BamBoost blocks it and says so.
**Why:** every major suite has a shredder; BamBoost has none, and it is a day's work. Tamper protection is the same story — every serious suite has it, and a security program that cannot defend itself is a contradiction. (Implementation note: self-defence on Windows is real — protected-process and ACL techniques exist — but must be labelled honestly about its limits.)
**Difficulty:** easy.
**Recommendation: ADD IT.** (Already approved by Brody, 2026-11-24.) Do these first — they are the quickest wins on the list.

### The next wave (worth adding after the top 15)
- **Game settings optimiser (Booster Prime-style)** — target-FPS slider, writes better graphics settings into game config files, one-click revert, no hooking. ADD IT, after the protection gaps. Medium.
- **Unified game launcher** — all libraries in one list, launch boosted. ADD IT, low protection value, high delight. Easy (library scan exists).
- **Parental controls for Family Shield** — content filtering, screen-time limits, app blocking for kids. ADD IT, when Family becomes real. Medium-hard (needs a browser/DNS layer; Windows Family Safety APIs exist).
- **Always-on desktop widget** — live CPU/RAM/net without opening the app. ADD IT. Easy-medium.
- **Network Inspector: router vulnerability scan** — router firmware/admin-password/smart-device checks. ADD IT. Medium.

---

## 10. What Brody might have missed — things worth knowing

- **Kaspersky is banned in the US.** Its sale has been banned since July 2024 and updates to US customers stopped in September 2024. Whatever its lab scores, it is not a legal option for US buyers. BamBoost is independent, has no jurisdiction baggage, sells no data, and answers to nobody's government. That is a positioning advantage worth stating plainly — trust is a feature, and the market just handed BamBoost a free one.
- **A bad update from a security vendor can brick PCs.** CrowdStrike's July 2024 update incident is the reminder: the program that protects you can also be the program that breaks you. BamBoost's signature-feed and engine updates must be staged and canary-tested, with a rollback, never auto-pushed blind. This is a design requirement for the updater, not a footnote.
- **Defender is the heaviest engine in the labs (impact 13.5).** Leaning on Defender as the real-time primary has a real performance cost on an 8 GB laptop. The cloud-reputation layer (#10) and the behavioural engine (#2) are how BamBoost reduces that dependence over time — the goal is Defender as a backstop, not as the engine.
- **The model threat is personal.** Brody downloads AI models from public hubs. The Model Intake Scanner (#1) is not a generic feature — it protects his actual workflow, on his actual machine, against a threat that is documented, growing, and aimed at exactly his user profile.
- **PromptLock targets Ollama on localhost:11434.** Brody runs local AI tools. The Agent Guard (#3) should watch localhost AI servers specifically — that is where the newest ransomware looks first.
- **SafePay deletes the backup first.** Any backup feature that is not offline or immutable is theatre. If BamBoost builds backup (#4), the offline/immutable property is the feature — not the scheduling, not the UI.
- **RealCheck charges $4.99/month for 200 deepfake checks.** Scam-checking is a standalone paid product now. BamBoost bundling a basic version free is a genuine differentiator — and a future Pro module if the checks ever need a paid cloud model.
- **The "can't do honestly" column is a feature.** A public roadmap with an honest "we can't do this, and here's why" section builds more trust than any feature list. Users forgive a missing feature; they do not forgive a fake one.

---

## 11. What NOT to build — mistakes the dream program avoids

- **A VPN built in-house.** A VPN is infrastructure, not code. A bad VPN — one that logs, leaks, or goes down — is worse than no VPN. If BamBoost ever offers one, it is a white-labelled reputable no-log provider, clearly labelled as such, never a home-made one.
- **A password-manager vault.** Crowded, high-liability, and the wrong scope for a small team. The HIBP check is the right size. Revisit only if Family demand proves it.
- **An on-device NPU scam/deepfake model — yet.** The future is on-device small models (Phi Silica, Foundry Local, McAfee's NPU audio detector, Pixel's Gemini Nano scam detection). But Brody's GTX 1650 has no NPU, the models are not shippable yet, and a half-working detector is worse than an honest "I don't know". Watch the NPU stack; build the text/link scam check now (#6); revisit the local model in 2027.
- **Cloud-only detection.** SentinelOne's lesson: the richest analysis needs the cloud, but the decision to kill, quarantine or disconnect must work with no network at all. A laptop that roams is unprotected the moment the cloud is unreachable. On-device first, cloud second — always.
- **Auto-quarantine without asking** — except for confirmed ransomware in progress (mass encryption, canary touched), where acting first and explaining after is the right call, with a restore path shown. Everything else asks.
- **An AI chatbot that explains things by guessing.** A local LLM explaining a crash could hallucinate a cause. BamBoost's rule stands: "I don't know yet" beats a confident guess. If an AI explainer ever ships, it must cite the real log lines it based its answer on, and say when it is unsure.
- **Chasing lab scores.** AV-TEST 100% is a fine goal for an enterprise suite. BamBoost's win is trust + features nobody else has. A program that optimises for a lab test instead of for its user has already lost.
- **A mobile app before the PC app wins.** The companion is the right idea at the wrong time. The PC app must be the best in the world first; the phone follows.
- **Registry cleaners, scareware, fake percentages, renewal traps, upsell pop-ups, protections off by default, selling user data.** Already ruled out. They stay ruled out. The dream program's advantage is partly that it refuses to do these things — the refusal is the product.

---

## Sources (checked 2026-11-24)

- **AI malware:** Google Threat Intelligence Group on PROMPTFLUX / PROMPTSTEAL / FRUITSHELL / QUIETVAULT (Nov 2025); ESET on PromptLock (Aug 2025); Morphisec, "The Rise of Self-Learning Malware" (2026); Lumu, "Why AI Malware Demands Machine-Speed Defense" (2026); 77 Security, "Slopoly: Analyzing the First Global Outbreak of AI-Mutated Malware" (Apr 2026); SecurityWeek Cyber Insights 2026 (41% of ransomware families use AI).
- **Ransomware 2026:** CISA/FBI/USSS + international partners, advisory AA26-293A "#StopRansomware: SafePay Ransomware" (Oct 2026); CISA/FBI/MS-ISAC advisory AA25-071A on Medusa; threat advisory on INC ransomware (Jul 2026).
- **AI agents & prompt injection:** Forever Security / Gal Weizman, "BragJack" (Sep 16, 2026; CVE-2026-0628, CVE-2026-55945); BleepingComputer and TechTimes coverage; Salt Labs on the Manus agent hijack (Oct 2026); 2026 prompt-injection case roundup (Salesforce Agentforce, GitLab AI Gateway, Roo Code).
- **Model supply chain:** NHI Mgmt Group, "Model Supply Chain: Pickle, Safetensors, Malicious Models" (Nov 2026); OneHillAI Hugging Face dossier (Jul 2026); JFrog on ~100+ backdoored models (2024–25); ReversingLabs on nullifAI (Feb 2025); Sonatype 2026 State of the Software Supply Chain; Simon Roses, "Poisoned for the Price of Lunch" (Nov 2026); CVE-2026-4372 (Transformers config injection); Trail of Bits safetensors audit (2023).
- **AI-threat products:** Avast One relaunch (Gen Digital newsroom, May 19, 2026) and Avast AI Agent Protection / Sage FAQs (support.avast.com; GitHub avast/sage, Apache-2.0); Norton Safe AI (Oct 2026) and Norton Genie / Deepfake Protection (antivirusprotection.org, 2026); Bitdefender RealCheck launch (Jun 24, 2026; $4.99/mo Core / $12.99/mo Plus; "people identify high-quality deepfakes correctly only 24.5% of the time"); McAfee Scam Detector (Ryzen AI NPU); Trend Micro ScamCheck and Kaleida.
- **Firmware:** ESET on BlackLotus (2023); Kaspersky GReAT on BlackX / APT41 (Oct 2026); GGSEC UEFI Attack Surface Research white paper (Jul 2026); Cloudskope bootkit explainer; Andrea Fortuna on UEFI bootkits (Jun 2026).
- **Windows & hardware:** Microsoft Windows Experience Blog on Windows 11 8GB memory improvements (Nov 3, 2026; build 26300.9818+); The Verge Surface Laptop retest (Nov 17, 2026; hard faults 29,000/s → under 300/s); Windows Central Acer test; Microsoft Defender for Endpoint "What's New" (Oct 2026 — local AI agent discovery, AI-Readiness recommendations); PCWorld, Kaspersky and Jetico on Windows Recall risks and the sensitive-information filter.
- **On-device AI:** Microsoft Phi Silica / Foundry Local and Copilot+ NPU positioning (40+ TOPS); Dell Copilot+ guide (Sep 2026); AMD Ryzen AI / BUFFERZONE NoCloud AI local phishing detection; Pixel Gemini Nano on-device Scam Detection; Apple Intelligence on-device model.
- **Predictive health:** SmartPC predictive maintenance (2–4 weeks ahead); DriveSentinel (gradient-boosted Weibull survival model, P10/P50/P90 bands); HP predictive issue detection datasheets (Apr 2026).
- **EDR direction:** CrowdStrike vs SentinelOne 2026 comparisons (Falcon Go $59.99/device/yr; SentinelOne Complete ~$180/endpoint/yr; MITRE ATT&CK 2025; CrowdStrike July 2024 update incident).
- **UX & pricing:** EXPERTE.com, Tom's Guide, PCSpot and VPNPro 2026 antivirus reviews (Bitdefender customisable dashboard, Norton navigation, ESET restraint); Avast One à la carte pricing (~$2.79–2.99/module); Norton renewal trap ($49.99 → $124.99, +150%); SaaSPriced, "Antivirus Pricing in 2026: The Renewal Trap" (Nov 2026); 2025 privacy audit on free-antivirus data collection.
- **BamBoost baseline:** `README.md` in this repo; `competitor-research-2026-11-24.md` in this repo (market research, ranked gaps, Control Centre design); `~/MEMORY.md` (Brody's rules and decisions, 2026-11-24).
