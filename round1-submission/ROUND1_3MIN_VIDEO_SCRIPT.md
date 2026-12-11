# Bharat Trust Log — 3-Minute Round 1 Video & Audio Demonstration Script

**Total Duration:** 3:00 (180 seconds) · **Target Pace:** ~135–145 words/min (clear, confident, zero rushing)  
**Visuals Needed:** `FINAL_SUBMISSION_FROM_OFFICIAL_TEMPLATE.pdf` (Slides 1–8) + your 4 PNG diagrams in `round1-submission/diagrams/`  
**Recording Tip:** Record in 1080p using OBS / Loom / Windows Clipchamp with a quiet mic. Keep Slide PDF full-screen and switch slides smoothly at each timestamp.

---

## Scene 1: The Hook & Problem Statement (0:00 – 0:40 | 40 sec)
* **[VISUAL]:** Start on **Slide 1** (0:00–0:08), then transition to **Slide 2** (`Problem Statement` + `slide2-insider-threat-gap.png`, zooming briefly on the 5 attack vectors).
* **[AUDIO / VOICEOVER]:**
  > "Imagine a land registry record saying you own two acres of land. Today, the only place that truth lives is inside a government department's own database. If a malicious insider or a compromised server changes `2 acres` to `5 acres`—or silently deletes an inconvenient RTI reply—how would a citizen ever prove it happened?
  >
  > We are Team Merge Conflict, presenting **Bharat Trust Log** for Track Glass Wall, GW-4.
  >
  > Even adding a QR code doesn't solve this if the QR asks the department's own server *'Is this valid?'*—because a hacked server will lie. And dumping records onto a blockchain leaks personal data and lacks lightweight offline verification."

---

## Scene 2: Our Solution Style — Certificate Transparency (0:40 – 1:25 | 45 sec)
* **[VISUAL]:** Switch to **Slide 3** (`Proposed Solution` + `slide3-end-to-end-flow.png`). Trace left-to-right across Steps 1–5, then highlight the red **Independent Security Monitor** box at the bottom.
* **[AUDIO / VOICEOVER]:**
  > "Our solution applies **Certificate Transparency**—the exact RFC 6962 and 9162 standard that secures HTTPS across the global internet—to Indian government records.
  >
  > When a department issues a record, we don't just save it in SQL. First, we deterministically canonicalize it, add a 256-bit random salt so **zero personal information** ever hits the public log, hash it with SHA-256, and sign it with the department's **Ed25519** key.
  >
  > Next, we commit that hash to an **append-only Merkle Tree** and publish an Ed25519-signed checkpoint—a Signed Tree Head.
  >
  > Most importantly, we run an **Independent Security Monitor** as a separate process with its own isolated checkpoint store. Even if an attacker owns the department's database, they cannot silently rewrite history that the Monitor has already witnessed."

---

## Scene 3: Technical Architecture & How We Solve Insider Attacks (1:25 – 2:15 | 50 sec)
* **[VISUAL]:** Show **Slide 4** (`Technical Approach` + `slide4-system-and-merkle-architecture.png`) for 20s, then switch to **Slide 5** (`Key Features & USP` + `slide5-tamper-and-splitview-usp.png`) for 30s.
* **[AUDIO / VOICEOVER]:**
  > "Our architecture separates the Private PII Vault from the Public Hash Log using FastAPI, PostgreSQL, and Next.js, with domain-separated `0x00` leaf and `0x01` node hashing to prevent tree-forging.
  >
  > In our live prototype, we demonstrate five guarantees:
  > First, **Tamper & Deletion Detection**: if an insider mutates `2 acres` to `5 acres` directly in SQL, the Monitor's re-hash immediately mismatches the witnessed Merkle leaf and raises a cryptographic alert.
  > Second, **Split-View Detection**: if a rogue log serves two different histories to two citizens, **Consistency Proofs** between checkpoints fail mathematically.
  > Third, **Linked Corrections**: corrections never overwrite Version 1; Version 2 links to Version 1's leaf hash, so scanning an old QR warns that it was superseded.
  > Fourth, **Offline Verification**: citizens can verify a `.btlproof.json` bundle locally against a cached checkpoint—while we honestly state it cannot detect post-checkpoint revocations until reconnected."

---

## Scene 4: Feasibility, Impact & Closing (2:15 – 3:00 | 45 sec)
* **[VISUAL]:** Briefly show **Slide 6** (`Feasibility & Viability`, 15s), **Slide 7** (`Impact & Benefits`, 15s), and end on **Slide 8** (`Roadmap & References`, 15s).
* **[AUDIO / VOICEOVER]:**
  > "Because we use standard Ed25519 and SHA-256 with persisted Merkle nodes, verifying a record among **100,000 simulated entries** takes just **17 hashes**—well under the 2-second bonus target—with zero blockchain gas or custom crypto overhead.
  >
  > For citizens, banks, and RTI applicants—where over 4.13 lakh appeals remain pending—this turns blind trust into mathematical proof, with plain-language verdicts in English, Hindi, and Marathi.
  >
  > By Round 2, we will deliver the full working platform, an interactive **Insider Attack Simulator**, and the 100,000-record benchmark.
  >
  > Bharat Trust Log: *Trust Every Record. Verify Every Change.* Thank you."
