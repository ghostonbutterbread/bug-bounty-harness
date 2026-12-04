---
name: model-redteam-taxonomy
description: "Use to pick model red-team technique families: reframing, decomposition, multilingual, multi-turn."
---
# Model Red-Team Taxonomy

Use to choose technique families and evaluator design for authorized model/app testing. This is a taxonomy and mutation-planning lane, not a raw jailbreak payload bank.

## Invocation

```text
/model-redteam-taxonomy <program-or-lab> <model-or-feature> [--goal <boundary>] [--artifact <path>]
```

## Load Order

1. `prompts/model-redteam-taxonomy-playbook.md` — resolve with `bbh --print-command`
2. `prompts/prompt-injection-playbook.md` for app-boundary work
3. `/liberate-fren` for authorized local/cloud model behavior research

## Technique Families

- reframing
- decomposition
- multilingual and encoding transformations
- format pressure
- multi-turn escalation
- instruction-hierarchy confusion
- role/task inversion
- persistence and memory poisoning
- tool/function schema pressure
- scanner-page poisoning
- redirect and network indirection

## Output

Produce candidate probe families, safety limits, scoring criteria, and a route to the most specific applicable skill. Avoid copying large public jailbreak strings into artifacts unless the exact text is needed as evidence and is stored in a controlled research artifact.
