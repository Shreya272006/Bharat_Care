# Round 1 Judge Q&A Prep & Pre-Submission Checklist

## Tough Technical Questions Judges Will Ask (And Crisp Answers)

**Q1: Why not just put government record hashes on Ethereum or Polygon?**
> A public blockchain exposes metadata and transaction graphs, introduces gas/consensus latency, and still doesn't give citizens an offline, lightweight, RFC 6962-compliant inclusion proof against a signed checkpoint. Certificate Transparency (used to secure every HTTPS browser globally) gives $O(\log N)$ inclusion & consistency proofs, zero gas fees, sub-5ms verification, and strict PII isolation out of the box.

**Q2: If the government controls both the database and the transparency log server, couldn't they just rewrite the whole Merkle tree and resign a new checkpoint?**
> Yes—if *nobody* outside that server ever observed prior checkpoints! That is why **Independent Monitoring** is our primary USP. Our Monitor runs as a separate process with its **own isolated store**, persisting witnessed Signed Tree Heads (`STH`) externally. If the server rewrites history or deletes a row, its new Merkle root fails the **Consistency Proof** against the Monitor's stored `STH(M)`, producing non-repudiable cryptographic evidence of tampering.

**Q3: Doesn't publishing record hashes leak citizen data (e.g., someone brute-forcing Aadhaar numbers or land parcel numbers)?**
> Ordinary hashing of low-entropy fields is vulnerable to dictionary attacks. We mitigate this by storing full PII only in the access-controlled **Department Private Vault**, and injecting a **256-bit random salt (`privacy_salt`)** inside the document before computing the leaf commitment. The public log only sees the salted hash + non-PII metadata (`department_id`, `record_type`, `version_status`).

**Q4: What does offline verification actually prove—and what can it NOT prove?**
> Verifying a `.btlproof.json` or printed QR offline against a **cached trusted checkpoint (`STH`)** proves: (1) the document wasn't altered since hashing, (2) the department's Ed25519 key signed it, and (3) it was genuinely included in the Merkle tree at that checkpoint's `tree_size` and `timestamp`. It **cannot** prove the record wasn't later corrected (`v2`) or revoked after that checkpoint, nor does it prove global log consistency against split-view attacks until the client syncs newer checkpoints online.

**Q5: Can your system prove the issuing officer didn't lie when creating Version 1?**
> No, and we explicitly state that distinction in our Citizen Portal. Cryptography proves **integrity, provenance (signer identity), and append-only historical inclusion**—not real-world factual truthfulness at initial entry. However, it ensures that once issued, no one can silently erase or rewrite that record without leaving a permanent, auditable correction chain.

**Q6: How will you hit the 100,000-record verification < 2 seconds bonus?**
> A Merkle inclusion proof for $100,000$ leaves requires at most $\lceil \log_2(100,000) \rceil = 17$ SHA-256 hashes plus 1 Ed25519 signature check. By persisting interior `merkle_nodes` (or subtree frontier hashes) in PostgreSQL instead of recomputing the whole tree on read, proof generation and verification are strictly $O(\log N)$—taking milliseconds rather than seconds.

---

## Your Action Checklist Before `12 Dec 2026, 10:00 PM IST`

1. **Finalize Team Roster on Unstop (`AK / SK (2/4)`):** Confirm whether you are staying as 2 members (`Kulkarni Aditya Sameer` & `Kale Shreya Suresh`) or adding 1–2 teammates before the **Dec 12, 10:00 PM** lock.
2. **Export the 4 Crisp Diagrams:** Open `docs/presentation/diagrams/diagram-studio.html` in Chrome/Edge and click **Download PNG (2x)** on each of the 4 diagrams.
3. **Populate the Official 8-Slide `.pptx` Template Only:**
   - Keep the official template's light canvas, logos, and exact 8 headings (`Idea Submission Template`, `Problem Statement`, `Proposed Solution`, `Technical Approach`, `Key Features & USP`, `Feasibility & Viability`, `Impact & Benefits`, `Roadmap & References`).
   - Paste the concise copy from `docs/presentation/round1-ppt-content.md` and insert the 4 PNG diagrams into Slides 2, 3, 4, and 5.
   - Check spelling, alignment, zero text overflow, and export to **PDF** (verify every slide renders cleanly in a PDF viewer—PDF preserves fonts & layout across judges' laptops!).
4. **Submit Early:** Upload on Unstop by **12 Dec, 6:00 PM IST** (avoiding last-minute portal traffic before 10:00 PM).
5. **Confirm Next Step Here:** Once your PPT is wrapped up (or if you want me to review screenshots of your filled slides), tell me **"Start Milestone 1 & 2"** and we will build the exact repo structure, DB migrations, and start the RFC 6962 Cryptographic Engine right away so you dominate Round 2 (`20–25 Dec`).
