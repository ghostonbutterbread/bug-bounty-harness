# Adaptive Fuzz Agent — SPEC

## Purpose

Harness-aware fuzzing agent that:
1. Runs ffuf with state persistence across sessions
2. Adapts wordlist based on findings
3. Tracks rate limits and backs off automatically
4. Skips already-tested paths
5. Escalates when interesting things are found

## Location

`~/workspace/bug_bounty_harness/agents/fuzz_runner.py`

## Interface

```python
from agents.fuzz_runner import FuzzAgent

agent = FuzzAgent(campaign_id, program="<saved-scope-program>")  # program required
agent.run(max_requests=500)  # runs until budget or completion; empty saved scope raises
```

## State Shape (in campaign.json)

```json
{
  "fuzz_state": {
    "wordlist_idx": 0,
    "wordlist_paths": ["/usr/share/wordlists/Seclists/Discovery/Web-Content/common.txt"],
    "paths_tested": ["/admin", "/api"],
    "targets_tested": ["https://api.example.com"],
    "findings_interesting": 0,
    "rate_limit_events": 0,
    "backoff_until": null,
    "session_start": "ISO timestamp",
    "last_wordlist": "path to wordlist"
  }
}
```

## Core Logic

```
1. Load campaign state + fuzz_state
2. Check backoff — if rate-limited, sleep or defer

3. Determine wordlist:
   - If recent_interesting_findings > 0: bump wordlist_idx (use bigger/better list)
   - Else: use current wordlist

4. For each target URL in scope:
   - For each path from wordlist (skip if already tested):
     - enforce scope on the concrete URL TARGET_PATH/<path> (program scope)
     - enforce rate limit
     - check budget
     - run: ffuf -u TARGET_PATH/FUZZ -w WORDLIST [flags]  (query/fragment dropped)
     - record result
     - only an answered path counts as tested; a 429 or no answer doesn't
     - if 429: stop ffuf, backoff, break
     - if ffuf fails, or nothing answers: save the state, then raise
     - if interesting, and not the answer most of the batch got: add to findings
   - list what was not sent under `not tested:` in the findings summary

5. Update fuzz_state in campaign.json
6. Git commit
```

## ffuf Configuration

```
-t 20 -rate <rps>  # -t 5 after a 429; under 1 rps: -t 1 -p <seconds>
-mc all -json -s   # every answer; the agent picks the interesting ones
```

Never `-r`: ffuf would follow a redirect to a host nobody checked. The
destination is saved in the finding as `redirect_location`.

## Interesting Findings

Flag these automatically:
- 200 responses with unusual content length (potential config files: `.env`, `.git`, `backup`)
- 301/302/307 redirects (especially to internal paths)
- 401/403 responses (auth bypass candidates)
- 405 Method Not Allowed (good endpoints with wrong method)
- 500 Internal Server Error (injection candidates)
- Paths containing: `admin`, `api`, `debug`, `test`, `config`, `backup`, `internal`, `v1/v2/v3`, `.env`, `.git`, `swagger`, `metrics`

## Rate Limit Handling

```
if http_code == 429:
    campaign["fuzz_state"]["backoff_until"] = time.time() + 60
    campaign["fuzz_state"]["rate_limit_events"] += 1
    campaign["fuzz_state"]["wordlist_idx"] = max(0, wordlist_idx - 1)  # slow down wordlist
    # break this session, agent will resume later
```

## Integration

- Requires the campaign's saved-scope program (`program_config.program`). Its
  ScopeValidator (allows and exclusions, including path exclusions) checks each
  target and each concrete URL handed to ffuf; harness_core.HarnessConstraints
  checks the target's domain, rate and budget. No program or an empty saved
  scope: no run.
- Uses harness_core.CampaignState for state persistence
- Findings stored in campaign["findings"]["potential"] with category="fuzz"
- Raw ffuf output saved to campaigns/{campaign_id}/fuzz_raw_{timestamp}.txt
- Interesting findings summary saved to campaigns/{campaign_id}/fuzz_findings_{timestamp}.txt

## CLI Integration

```bash
python run_campaign.py run --campaign superdrug_20260326 --agent fuzz
python run_campaign.py run --campaign superdrug_20260326 --agent fuzz --max-requests 100
```
