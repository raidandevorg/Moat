# Covert and side channels: literature review (Phase 7 item 1)

Written 2026-10-27 for llmguard Phase 7. Scope: published work on covert channels, side channels
and transient-execution issues that matter for a local model runner and the agents around it,
plus the vendor mitigation guidance. This is a defensive review. It describes threats at the
level of "what leaks, to whom, and what stops it", cites the source for each claim, and leaves
the mechanics to the papers. Sources are numbered; [n] refers to section 7.

## 1. Summary

- **Network observers can learn about streamed replies.** Three independent groups have shown
  that the size and timing of streamed tokens reveal the topic of a conversation, and sometimes
  the text, even through TLS [12][13][14]. This is the best-evidenced risk in this review and
  the one Phase 7's output pacing addresses.
- **GPU memory left behind by one process can be read by another** on some GPUs, and an LLM
  chat was the published demonstration [10][11]. A shared GPU is the local version of this risk.
- **CPU transient-execution issues** (Spectre, Meltdown, MDS, L1TF, Downfall, Retbleed,
  Inception) are well established [3]-[9]. They need code running on the same machine. Vendors
  ship mitigations, and the OS reports whether they are on [17]-[22]. Phase 7 audits that report.
- **Covert channels between cooperating parties** (here: a model, or an agent's tool calls,
  signalling to an outside receiver) are an old problem with an old answer: you cannot remove
  them all, so you bound their capacity [1][2]. Steganographic collusion between AI agents is
  now studied directly [15]. Phase 4's bit budget and Phase 7's stricter limits bound capacity.
- **What this review did not find:** published evidence that a model, through its normal
  output, can itself trigger a CPU transient-execution leak. The runner is ordinary software,
  so the realistic route is a runner or tool-execution compromise that then runs code. Phase 7
  follows PLAN.md and plans as if the report is true; that route is what the Keep (Phase 3)
  and these mitigations defend.

## 2. Threat classes, at a high level

| Class | What leaks | Who can observe | Needs | Evidence |
|---|---|---|---|---|
| Streaming size/timing | Topic, sometimes words, of replies | Anyone on the network path | Only passive traffic capture | [12][13][14] |
| Inference-efficiency timing | Content, via speculative decoding / caching | Network observer or another API user | Timing of many requests | [13][16] |
| GPU residual memory | Data of another GPU process | A process on the same GPU | Code on the same machine | [10][11] |
| GPU contention | Coarse activity of another process | A process on the same GPU | Code on the same machine | [23] |
| CPU transient execution | Memory of the kernel or other processes/VMs | Code on the same CPU / core | Code on the same machine | [3]-[9] |
| Covert signalling by an agent | Anything the agent can read | A receiver it can reach | Outbound tool calls or visible output | [1][2][15] |

Physical channels (power, thermal, acoustic) stay out of scope, as PLAN.md section 4 says.

## 3. Findings by area

### 3.1 Streamed replies (network)

- Weiss et al. showed that streaming one token per packet exposes token lengths, and that a
  model trained on those lengths can rebuild a large share of replies; vendors changed their
  streaming after disclosure. The paper lists padding, grouping tokens and batching replies as
  mitigations [12].
- Carlini and Nasr showed that efficient inference (for example speculative decoding) makes
  the time per token depend on the content, so an observer of encrypted traffic can tell
  topics or specific messages apart [13].
- Microsoft's Whisper Leak work (November 2025) classified prompt topics from packet sizes and
  timing across 28 hosted models, with high accuracy [14].

Relevance here: llmguard's proxy serves plain HTTP on loopback by default, so the observer is
anyone who can watch that traffic: other local software, or the LAN if the proxy is bound
there. Fix order: keep the proxy on loopback (Phase 1), then pace replies (Phase 7 item 4).

### 3.2 Caching and shared serving

Shared prompt or KV caches make a request faster when someone else sent a similar prompt,
which lets one user learn about another's prompts [16]. A single-user local runner has one
user, so the risk appears only when several people or agents share one runner. Advice: one
runner per trust level (section 5).

### 3.3 GPUs

- LeftoverLocals (CVE-2023-4969): on affected Apple, AMD, Qualcomm and Imagination GPUs, GPU
  local memory was not cleared between kernels from different processes; the demonstration
  recovered an LLM chat. Fixes vary: Apple fixed M3/A17, Imagination shipped a driver fix, and
  AMD added an operating mode that an administrator must turn on [10][11].
- GPU contention side channels between processes were shown practical in 2018 [23].
- Isolation that exists today: NVIDIA MIG partitions memory and compute on supported datacenter
  GPUs [24]; consumer GPUs (such as an RTX 2060) have no hardware partitioning, so the
  only isolation is not sharing the GPU. Phase 3's `gpu.*` findings already report sharing.

### 3.4 CPUs: transient execution

The core papers: Spectre [3], Meltdown [4], Foreshadow/L1TF [5], the MDS family (RIDL,
ZombieLoad, Fallout) [6][7], Retbleed [8], Downfall [9] and, on AMD, Inception [25]. Common
points from the papers and vendor guidance:

- The attacker needs code on the same machine, and for several issues on the same physical
  core (SMT siblings) [6][7][19].
- Mitigations are a mix of microcode (from firmware or the OS), kernel changes and, for some
  issues, turning SMT off or scheduling only trusted work on sibling threads [19][20].
- The OS reports the status: Linux per issue in `/sys/devices/system/cpu/vulnerabilities`
  [18], Windows through the data Microsoft's `Get-SpeculationControlSettings` reads, with the
  registry `FeatureSettingsOverride` values able to turn the defaults off [17][21].
- Hyper-V's core scheduler keeps a VM's virtual processors on whole cores, so a guest does not
  share a core with another guest [22].

### 3.5 Covert channels from agents

Lampson framed the "confinement problem": a program that is given secrets and can send any
signal at all can leak them [1]. The TCSEC covert-channel guide's practical answer is to
estimate each channel's bandwidth and reduce it below a threshold, and to audit what cannot be
removed [2]. Motwani et al. studied steganographic collusion between language-model agents and
found that monitoring by paraphrase or overseers helps but does not remove the channel [15].
For llmguard this means: canaries make leaked data detectable, paraphrasing (Phase 5
leftovers) cuts the wording channel, the bit budget caps bytes, and Phase 7 adds caps on timing
(pace), call count (rate) and duration (timing rule).

## 4. Vendor mitigation guidance (what to do on this machine)

1. **Keep mitigations on.** Windows: no `FeatureSettingsOverride` that disables them;
   Microsoft documents Override=0 / Mask=3 as "enabled" for the original issues [17][21].
   Linux: no `mitigations=off` or per-issue `=off` boot parameters [20].
2. **Install microcode.** BIOS/UEFI updates from the board or PC maker, and the OS microcode
   packages; Intel and AMD publish affected-processor lists [26][27].
3. **SMT.** For a machine that runs untrusted code next to secrets, the Linux docs describe
   SMT off or core scheduling as the full mitigation for the MDS/L1TF class [19][28].
4. **GPU.** Apply driver updates for LeftoverLocals where affected; on AMD, the clearing mode
   is opt-in [11]. Do not share the runner's GPU with sensitive work.
5. **Check the result** with the OS's own tool (`Get-SpeculationControlSettings`, or the Linux
   sysfs table); `llmguard audit` now reports both read-only (section 6).

## 5. Isolation guidance (Phase 7 item 3)

See `deploy/ISOLATION-sidechannels.md`. In short: run the runner in its own VM tier (the WSL2
runner VM from Phase 3, or a VM/container with pinned cores), give it whole cores and its own
GPU where you can, and never run it next to secrets on shared SMT siblings.

## 6. What llmguard can and cannot defend

**Can (and does, after Phase 7):**
- Report, read-only, whether OS and CPU mitigations are on (`sidechannel.*` in `audit`).
- Reduce the timing information in streamed replies through the proxy (`--pace-ms`,
  `--pace-first-ms`), and show the reduction (`channelmeter`).
- Bound what an untrusted agent can signal through tool calls: a lower byte budget, a call-rate
  limit, and approval for commands whose duration could carry a signal.
- Report GPU sharing (Phase 3 `gpu.*`) and where the runner runs (`host.wsl`).
- Detect leaks of planted values (canaries) whatever the channel, once they reach a place
  llmguard watches.

**Cannot:**
- Fix CPU or GPU hardware issues. Only microcode, drivers, the OS and isolation choices do;
  llmguard reports and never changes those settings.
- Stop a process that already runs code on the same machine from using a transient-execution
  or GPU leak. The Keep (Phase 3) makes that harder to reach; it does not make it impossible.
- Hide token *sizes* in the proxy's stream: pacing hides gaps, not line lengths. Padding would
  change the bytes clients parse and is not implemented.
- Hide timing when generation is slower than the pace (the proxy log counts those "late" lines).
- Remove every covert channel. Following [2], the goal is low, measured capacity plus audit.
- Defend hosted APIs or the network beyond this machine.

## 7. Sources

1. B. W. Lampson, "A Note on the Confinement Problem", Communications of the ACM 16(10), 1973.
2. National Computer Security Center, "A Guide to Understanding Covert Channel Analysis of
   Trusted Systems", NCSC-TG-030, 1993.
3. P. Kocher et al., "Spectre Attacks: Exploiting Speculative Execution", IEEE S&P 2019.
   https://spectreattack.com/
4. M. Lipp et al., "Meltdown: Reading Kernel Memory from User Space", USENIX Security 2018.
   https://meltdownattack.com/
5. J. Van Bulck et al., "Foreshadow", USENIX Security 2018. https://foreshadowattack.eu/
6. S. van Schaik et al., "RIDL: Rogue In-Flight Data Load", IEEE S&P 2019. https://mdsattacks.com/
7. M. Schwarz et al., "ZombieLoad: Cross-Privilege-Boundary Data Sampling", ACM CCS 2019.
   https://zombieloadattack.com/
8. J. Wikner and K. Razavi, "RETBLEED", USENIX Security 2022. https://comsec.ethz.ch/retbleed
9. D. Moghimi, "Downfall: Exploiting Speculative Data Gathering", USENIX Security 2023.
   https://downfall.page/
10. T. Sorensen and H. Khlaaf (Trail of Bits), "LeftoverLocals" (CVE-2023-4969), January 2024;
    CERT/CC VU#446598. https://kb.cert.org/vuls/id/446598
11. AMD, "GPU Memory Leaks", security bulletin AMD-SB-6010.
    https://www.amd.com/en/resources/product-security/bulletin/amd-sb-6010.html
12. R. Weiss, D. Ayzenshteyn, G. Amit, Y. Mirsky, "What Was Your Prompt? A Remote Keylogging
    Attack on AI Assistants", USENIX Security 2024. https://arxiv.org/abs/2403.09751
13. N. Carlini and M. Nasr, "Remote Timing Attacks on Efficient Language Model Inference",
    arXiv:2410.17175, 2024. https://arxiv.org/abs/2410.17175
14. Microsoft, "Whisper Leak: a novel side-channel attack on remote language models", Microsoft
    Security blog, 7 November 2025.
    https://www.microsoft.com/en-us/security/blog/2025/11/07/whisper-leak-a-novel-side-channel-cyberattack-on-remote-language-models/
15. S. R. Motwani et al., "Secret Collusion among AI Agents: Multi-Agent Deception via
    Steganography", NeurIPS 2024. https://arxiv.org/abs/2402.07510
16. C. Gu et al., "Auditing Prompt Caching in Language Model APIs", 2025.
    https://arxiv.org/abs/2502.07776
17. Microsoft, "KB4073119: Windows client guidance for IT Pros to protect against
    speculative execution side-channel vulnerabilities".
    https://support.microsoft.com/help/4073119
18. Linux kernel, sysfs ABI `/sys/devices/system/cpu/vulnerabilities`
    (Documentation/ABI/testing/sysfs-devices-system-cpu).
19. Linux kernel, "Hardware vulnerabilities" admin guide (MDS, L1TF and others).
    https://docs.kernel.org/admin-guide/hw-vuln/index.html
20. Linux kernel, kernel parameters (`mitigations=`, `nosmt` and the per-issue switches).
    https://docs.kernel.org/admin-guide/kernel-parameters.html
21. Microsoft, "KB4074629: Understanding the output of Get-SpeculationControlSettings
    PowerShell script". https://support.microsoft.com/help/4074629
22. Microsoft, "Manage Hyper-V hypervisor scheduler types".
    https://learn.microsoft.com/windows-server/virtualization/hyper-v/manage/manage-hyper-v-scheduler-types
23. H. Naghibijouybari et al., "Rendered Insecure: GPU Side Channel Attacks are Practical",
    ACM CCS 2018.
24. NVIDIA, "Multi-Instance GPU User Guide". https://docs.nvidia.com/datacenter/tesla/mig-user-guide/
25. D. Trujillo, J. Wikner, K. Razavi, "Inception: Exposing New Attack Surfaces with Training
    in Transient Execution", USENIX Security 2023.
26. Intel, "Software Security Guidance".
    https://www.intel.com/content/www/us/en/developer/topic-technology/software-security-guidance/overview.html
27. AMD, "Product Security". https://www.amd.com/en/resources/product-security.html
28. Linux kernel, "Core Scheduling". https://docs.kernel.org/admin-guide/hw-vuln/core-scheduling.html

Checked on 2026-10-27 by web search: [10]-[14] (titles, authors, venues and main results).
The others are standard references cited from the author's knowledge; re-check the exact URLs
before quoting them outside this repo.
