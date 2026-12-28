---
name: bunny-offhand
description: Use when Bunny explicitly dispatches agents without live steering.
version: 0.1.0
metadata:
  hermes:
    tags: [bug-bounty, orchestration, dispatch]
---

# Bunny — Offhand Mode (Explicit Only)

Load `bunny` for shared scope, account, rate, and evidence boundaries. **Only the coordinator loads this mode skill.** Use it only when Ryushe explicitly chooses offhand or dispatch-and-collect; never choose it as the default or as a silent fallback from collaborative mode.

Select distinct surface leases and send ordinary workers bounded packets with the task goal, selected policy chain, account/browser ownership, evidence destination, their own **Scratch:** directory (`<scratchpad>/<worker-name>/`, never the shared scratchpad root), and stop condition. Packets still include `bunny`'s named policy load list and standing ownership question; those live in the packet because offhand workers do not load this skill or `bunny-collaborative`. The load list is `bunny`'s **Load first** block without a mode skill, with its Duplicates, Read first, What we know, Lead switch, and Chains lines (format: `bunny`'s dispatch reference, *Worker packet*). Its **Scripts to start with** line matters more here, because you can't send a script later: add the ones a likely sign on that page would call for, and say what the sign is. Keep the line on how to give a verdict, so each worker ends the leads it tried. **Do not instruct workers to load a Bunny mode skill or follow a checkpoint/steering protocol.** They work independently within the packet and return a final bounded result: the skills they loaded, observations, evidence pointers, interpretation, blockers, and possible next discriminators. Workers run an in-scope discriminator for any signal they find before returning; `possible next discriminators` lists only those a named prerequisite blocks. The coordinator does not pretend to watch or redirect work while it runs; inspect actual run status if an expected result is missing, since an `idle` terminal alone is not completion. Do not use a new offhand worker as a workaround to skip an open fetcher-family steward. If the remaining work is another discriminator on the same fetch implementation, send a successive packet on that steward's lease (same family, predecessor cited) rather than minting a greenfield worker.

An interactive worker launched for a model override remains final-result-only in offhand mode: do not send collaborative steers, and confirm its exit before releasing its lease.

On return, the coordinator reconciles scope, rate, leases, and evidence, then decides to continue with another packet, verify a credible candidate independently, broaden to a distinct observed surface, pivot, or record a blocker. A returned signal without a discriminating Attempt requires a `continue` packet before `broaden` or `pivot`. A return that names a new situation (defense, sanitizer, framework, block) gets its matching reference on the next packet's Read first line. Report only observed facts and verified findings; no agent's negative or motivational claim is proof. Shared account, safety, attempt-recording, and reporting owners still govern ordinary workers.
