param(
    [Parameter(Mandatory=$true)]
    [string]$OfficialTemplatePath,
    [string]$OutputDir = ""
)

$ErrorActionPreference = "Stop"
if ([string]::IsNullOrWhiteSpace($OutputDir)) { $OutputDir = Split-Path -Parent $MyInvocation.MyCommand.Path }

$ResolvedTemplate = (Resolve-Path $OfficialTemplatePath).Path
$DiagramsDir = Join-Path $PSScriptRoot "diagrams"
$OutPptx = Join-Path $OutputDir "FINAL_SUBMISSION_FROM_OFFICIAL_TEMPLATE.pptx"
$OutPdf  = Join-Path $OutputDir "FINAL_SUBMISSION_FROM_OFFICIAL_TEMPLATE.pdf"

Copy-Item -Force $ResolvedTemplate $OutPptx

$ppt = New-Object -ComObject PowerPoint.Application
$ppt.Visible = [Microsoft.Office.Core.MsoTriState]::msoTrue
$pres = $ppt.Presentations.Open($OutPptx)

$sw = $pres.PageSetup.SlideWidth
$sh = $pres.PageSetup.SlideHeight
$sx = $sw / 960.0
$sy = $sh / 540.0

function Add-BodyBox {
    param($Slide, [float]$Left, [float]$Top, [float]$Width, [float]$Height, [string]$Text, [float]$FontSize = 12)
    $shape = $Slide.Shapes.AddTextbox(1, ($Left * $sx), ($Top * $sy), ($Width * $sx), ($Height * $sy))
    $tf = $shape.TextFrame
    $tf.AutoSize = 0
    $tf.WordWrap = -1
    $shape.Width = ($Width * $sx)
    $shape.Height = ($Height * $sy)
    $tf.TextRange.Text = $Text
    $tf.TextRange.Font.Name = "Segoe UI"
    $tf.TextRange.Font.Size = [Math]::Round($FontSize * $sx, 1)
    $tf.TextRange.Font.Color.RGB = 0x2A170F # #0F172A in BGR
}

function Add-Diagram {
    param($Slide, [string]$PngName, [float]$Left, [float]$Top, [float]$Width)
    $pngPath = Join-Path $DiagramsDir $PngName
    if (Test-Path $pngPath) {
        $pic = $Slide.Shapes.AddPicture($pngPath, 0, -1, ($Left * $sx), ($Top * $sy), ($Width * $sx), -1)
        $pic.LockAspectRatio = -1
    }
}

# Slide 1: Populate existing placeholders or add clean overlay text
$s1 = $pres.Slides.Item(1)
foreach ($sh in $s1.Shapes) {
    if ($sh.HasTextFrame -and $sh.TextFrame.HasText) {
        $t = $sh.TextFrame.TextRange.Text
        if ($t -match "Team Name") { $sh.TextFrame.TextRange.Text = "Team Name: Merge Conflict (Kulkarni Aditya Sameer & Kale Shreya Suresh)" }
        elseif ($t -match "Track & PS Code") { $sh.TextFrame.TextRange.Text = "Track & PS Code: Glass Wall (GovTech) | GW-4" }
        elseif ($t -match "Problem Statement Title") { $sh.TextFrame.TextRange.Text = "Bharat Trust Log: A National Transparency Log for Government Records" }
        elseif ($t -match "College / City") { $sh.TextFrame.TextRange.Text = "Government College of Engineering and Research, Avasari Khurd, Pune" }
    }
}

# Slide 2: Problem Statement
$s2Text = @"
CORE PROBLEM: Citizens blindly trust the issuing department's own database.
- Millions of land records, certificates, licences, tenders & RTI replies issued yearly (4.13 lakh pending RTI appeals/complaints - Satark Nagrik Sangathan 2024-25).
- Insider / Compromised-Server Threats: Silent alteration (2 -> 5 acres), deleting RTI replies, backdating, forged-key issuance & split-view equivocation.
- Why Naive Fixes Fail: DB audit logs can be rewritten by the DBA; QR codes trusting dept APIs still lie if hacked; standalone blockchains leak metadata & lack offline checkpoint proofs.
"@
Add-BodyBox $pres.Slides.Item(2) 40 120 355 340 $s2Text 11.5
Add-Diagram $pres.Slides.Item(2) "slide2-insider-threat-gap.png" 415 140 505

# Slide 3: Proposed Solution
$s3Text = @"
BHARAT TRUST LOG — "Trust Every Record. Verify Every Change." (RFC 6962 / 9162 Certificate Transparency)
1. Sign & Blind-Commit: Canonical JSON + 256-bit privacy salt + SHA-256 + Ed25519. Zero PII in the public log.
2. Append-Only Merkle Log + STH: Every issue, correction (v1 -> v2), or revocation commits to a Merkle tree with signed checkpoints.
3. Independent Monitor: Separate process with isolated checkpoint store catches tampering, deletions & split-view forks.
4. Online & Offline Verification: QR / upload / ID online, or offline .btlproof.json against a trusted checkpoint.
"@
Add-BodyBox $pres.Slides.Item(3) 40 114 880 102 $s3Text 10.5
Add-Diagram $pres.Slides.Item(3) "slide3-end-to-end-flow.png" 125 220 710

# Slide 4: Technical Approach
$s4Text = @"
- Canonicalization & Hashing: Deterministic sorted-key JSON + domain-separated SHA-256 (0x00 leaf / 0x01 interior node).
- Separated Ed25519 Signing: Department Issuer Keys vs. Log Operator STH Keys (supports rotation & revocation).
- Stack: Python 3.12 + FastAPI + PostgreSQL (Private PII Vault vs Public Hash Log) + Next.js (TS) + WebCrypto offline verifier.
- Honest Limits: Proves integrity, inclusion & signer provenance at checkpoint time—not factual truth of initial input.
"@
Add-BodyBox $pres.Slides.Item(4) 40 114 880 95 $s4Text 10.5
Add-Diagram $pres.Slides.Item(4) "slide4-system-and-merkle-architecture.png" 135 212 690

# Slide 5: Key Features & USP
$s5Text = @"
1. Independent Security Monitor + Live Insider Attack Simulator (Primary USP)
2. Split-View (Equivocation) Detection via Consistency Proofs across STHs
3. Immutable v1 -> v2 -> Revoked Chain (No Silent Overwrites)
4. Client-Side Offline Verification with Honest Scope Guardrails
5. Issuer Key Rotation & Revocation preserving pre-compromise records
"@
Add-BodyBox $pres.Slides.Item(5) 40 114 880 100 $s5Text 10.5
Add-Diagram $pres.Slides.Item(5) "slide5-tamper-and-splitview-usp.png" 125 218 710

# Slide 6: Feasibility & Viability
$s6Text = @"
PROTOTYPE FEASIBILITY (READY FOR ROUND 2: DEC 20-25)
- Zero custom crypto or blockchain overhead: uses Python cryptography (Ed25519, SHA-256), PostgreSQL, FastAPI & Next.js.
- Persisted merkle_nodes yield O(log2 N) proofs (17 hashes for 100,000 records), targeting < 2s verification (sub-10ms expected).
- Synthetic multi-department data (Land, Municipal, RTI, Education) + isolated SQLite-backed Monitor.

PROTOTYPE SCOPE vs. PRODUCTION GOVERNMENT DEPLOYMENT
- Prototype: Mock departments, dev Ed25519 keys, simulated SQL attacks, single-node Monitor.
- Production Needs: HSM/KMS key custody, multi-org witness gossip (NIC/CAG/Civil Society), DPDP Act privacy audits.
"@
Add-BodyBox $pres.Slides.Item(6) 45 120 870 350 $s6Text 12.5

# Slide 7: Impact & Benefits
$s7Text = @"
- CITIZEN TRUST & ACCESSIBILITY: Anyone (citizens, banks, courts) can verify land records, certificates & RTI replies via QR or offline proof packages without blindly trusting live servers.
- INSTITUTIONAL ACCOUNTABILITY: Prevents silent deletion of RTI replies (4.13L pending appeals/complaints context), tender backdating, and hidden record edits.
- SHARED NATIONAL INFRASTRUCTURE: One multi-department verification fabric with strict zero-PII public log design.
- INCLUSIVE CIVIC UX: Plain-language verification verdicts in English, Hindi, and Marathi.
"@
Add-BodyBox $pres.Slides.Item(7) 45 120 870 350 $s7Text 13

# Slide 8: Roadmap & References
$s8Text = @"
ROADMAP & ROUND 2 LIVE DEMO (Issue -> Verify -> Tamper -> Detect -> Correct -> Offline)
- Dec 13-18: Pure Python Crypto Engine (RFC 6962/9162 Merkle, Ed25519, JCS) + PostgreSQL schema + FastAPI + Pytest.
- Dec 19-23: Dept Portal, Citizen/QR Verifier, Independent Monitor + Attack Lab, Offline Verifier, 100k benchmark (< 2s).
- Dec 24-25: Docker deployment, 4-min demo video, adversarial test suite & Round 2 submission.
- Jan 30-31 (Grand Finale): Split-view gossip, key lifecycle, Hindi/Marathi UX, cross-state checkpoint anchoring.

TECHNICAL REFERENCES
1. RFC 6962 — Certificate Transparency (datatracker.ietf.org/doc/html/rfc6962)
2. RFC 9162 — Certificate Transparency v2.0 (datatracker.ietf.org/doc/html/rfc9162)
3. W3C Verifiable Credentials Data Model (w3.org/TR/vc-data-model/)
4. Satark Nagrik Sangathan (2024-25) — Report Card on RTI Pendency (4.13 lakh pending appeals/complaints)
"@
Add-BodyBox $pres.Slides.Item(8) 45 118 870 355 $s8Text 12

$pres.Save()
$pres.SaveAs($OutPdf, 32) # 32 = ppSaveAsPDF
$pres.Close()
$ppt.Quit()

Write-Host "Generated:" $OutPptx "and" $OutPdf


