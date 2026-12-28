from pathlib import Path

from agents.skill_text import norm as _skn
import json
import unittest

ROOT = Path(__file__).resolve().parents[1]
SKILLS = ROOT / "skills"
ROUTER = SKILLS / "bunny" / "SKILL.md"
COLLABORATIVE = SKILLS / "bunny-collaborative" / "SKILL.md"
OFFHAND = SKILLS / "bunny-offhand" / "SKILL.md"
MULTI = SKILLS / "bunny-multi" / "SKILL.md"
GOALS = SKILLS / "bug-goals" / "SKILL.md"


class BunnySkillTests(unittest.TestCase):
    def test_collaborative_browser_tiers_and_passive_team_grants(self):
        text = _skn(COLLABORATIVE.read_text(encoding="utf-8"))
        dispatch = _skn((SKILLS / "bunny" / "references" / "dispatch.md").read_text(encoding="utf-8"))
        self.assertLess(text.index("same-principal separate browsers"),
                        text.index("two approved accounts"))
        self.assertLess(text.index("two approved accounts"),
                        text.index("one persistent team browser"))
        for phrase in ("Bunny owns provisioning", "team-status", "team-grant",
                       "team-return", "not proof that a quiet worker is done",
                       "no routine re-provisioning"):
            self.assertIn(phrase, text)
        for phrase in ("private reference", "teambrowser", "exact worker/run",
                       "no raw CDP URL", "worker does not call the provisioner"):
            self.assertIn(phrase, dispatch)

    def test_default_route_and_explicit_offhand(self):
        router = _skn(ROUTER.read_text(encoding="utf-8"))
        self.assertIn("name: bunny\n", ROUTER.read_text(encoding="utf-8"))  # raw: the newline terminates the field
        self.assertIn("opt-in", router)
        self.assertIn("Keep hunter-loop", router)
        self.assertIn("Default: collaborative", router)
        self.assertIn("load bunny-collaborative before dispatch", router)
        self.assertIn("coordinator and each collaborative worker must load", router)
        self.assertIn("Explicit: offhand", router)
        self.assertIn("load bunny-offhand in the coordinator", router)
        self.assertIn("not a Bunny mode skill", router)
        self.assertIn("Do not silently fall back", router)
        self.assertIn("mode change occurs at an evidence checkpoint", router)

    def test_shared_account_and_evidence_guards(self):
        router = _skn(ROUTER.read_text(encoding="utf-8"))
        self.assertIn("not as a universal start gate", router)
        self.assertIn("A logout is a diagnostic event", router)
        self.assertIn("Independently verify credible candidates", router)
        self.assertIn("aggregate", router)
        self.assertIn("do not automatically submit externally", router)

    def test_all_modes_route_worker_artifacts_to_program_storage(self):
        router = _skn(ROUTER.read_text(encoding="utf-8"))
        for phrase in (
            "program-specific artifact destination",
            "bulky run outputs",
            "Shared ledgers and URL inventories",
            "restricted node-local",
            "lease-recorded",
        ):
            self.assertIn(phrase, router)

    def test_mode_and_model_arguments_are_composable_and_worker_scoped(self):
        router = _skn(ROUTER.read_text(encoding="utf-8"))
        collaborative = _skn(COLLABORATIVE.read_text(encoding="utf-8"))
        for phrase in (
            "Bunny multi model <provider>:<model-id>",
            "Bunny model <model-id>",
            "mode words are not model IDs",
            "coordinator keeps its own model",
            "same authenticated provider as the parent",
            "verify the effective model and provider before live work",
            "never borrow the parent's credential or endpoint",
            "Do not change global configuration",
            "do not silently spawn on the wrong model",
        ):
            self.assertIn(phrase, router)
        self.assertIn("ordinary subagent tools", collaborative)
        self.assertIn("--model", router)
        self.assertIn("--provider", router)
        self.assertIn("interactive worker route in bunny", collaborative)
        self.assertIn("successive bounded segments", collaborative)
        self.assertIn("do not use approval-bypassing one-shot", collaborative)
        self.assertIn("real PTY", router)
        self.assertIn("Approvals: manual", router)
        self.assertIn("Approvals: smart", router)
        self.assertIn("without YOLO bypass active", router)
        self.assertIn("same owned PTY", collaborative)
        self.assertIn("not delegatetask steer/stop", collaborative)
        self.assertIn("pending approval", collaborative)
        self.assertIn("final-result-only", _skn(OFFHAND.read_text(encoding="utf-8")))

    def test_omp_worker_model_route_is_explicit_and_run_scoped(self):
        router = _skn(ROUTER.read_text(encoding="utf-8"))
        reference = SKILLS / "bunny" / "references" / "omp-worker-routing.md"
        self.assertIn("(references/omp-worker-routing.md)", router)
        text = _skn(reference.read_text(encoding="utf-8"))
        for phrase in (
            "operator-controlled", "--config", "modelRoles", "task.perCallModel",
            "bunny-recon", "provider-qualified", "effective model and provider",
            "agentModelOverrides", "rechecked", "Do not change global configuration",
            "existing process", "approval", "confirmed exit",
            "frontmatter", "parent's active route", "tools.approvalMode: yolo",
            "non-bypassed parent task-approval", "headless",
        ):
            self.assertIn(phrase, text)

        for phrase in (
            "collaborative mode", "offhand", "ordinary scoped worker",
            "do not launch collaborative role files", "Grok coordinator preset",
            "do not use OMP's headless task children for live testing",
            "v18.16.0", "task/executor.ts", "task/structured-subagent.ts",
        ):
            self.assertIn(phrase, text)

    def test_multi_program_is_depth_first_with_bounded_workers(self):
        router = _skn(ROUTER.read_text(encoding="utf-8"))
        collaborative = _skn(COLLABORATIVE.read_text(encoding="utf-8"))
        multi = _skn(MULTI.read_text(encoding="utf-8"))
        goals = _skn(GOALS.read_text(encoding="utf-8"))
        registry = _skn((ROOT / "SKILL_REGISTRY.md").read_text(encoding="utf-8"))
        self.assertIn("multi is a parameter", router)
        self.assertIn("coordinator loads bunny-multi before dispatch", collaborative)
        self.assertIn("Ordinary workers load this collaborative skill, not bunny-multi", collaborative)
        self.assertIn("Without multi, use the ordinary single-program contract", collaborative)
        self.assertIn("name: bunny-multi\n", MULTI.read_text(encoding="utf-8"))  # raw: the newline terminates the field
        self.assertNotIn("/goal bunny multi", goals)
        self.assertNotIn("run-local coordinator key", router)
        for phrase in (
            "only in the coordinator",
            "not a new Bunny mode, a /goal requirement",
            "Several domains within one program are still one program",
            "run-local coordinator key",
            "not in any program's Shared data",
            "all active worker/run IDs",
            "not a timer, deadline, or reason to move on",
            "close a program only on evidence-backed grounds",
            "three active subagents total",
            "interactive CLI workers count",
            "including multiple workers in one program",
            "free a slot only after confirming that worker has stopped",
            "reporters all count",
            "Verify each candidate independently in its own program",
            "call it separately for each named program",
            "does not validate a comma-separated list",
            "Bunny remains the sole coordinator",
            "without /goal, this goal helper is not a prerequisite",
        ):
            self.assertIn(phrase, multi)
        self.assertIn("| bunny-multi |", registry)

    def test_collaborative_worker_roles_and_load(self):
        text = _skn(COLLABORATIVE.read_text(encoding="utf-8"))
        self.assertIn("name: bunny-collaborative\n", COLLABORATIVE.read_text(encoding="utf-8"))  # raw: the newline terminates the field
        self.assertIn("Both the coordinator and every collaborative worker load", text)
        self.assertIn("Load bunny-collaborative before acting", text)
        self.assertIn("ordinary subagent tools", text)
        for role in ("hunter", "recon", "verifier", "reporter"):
            name = f"bunny-{role}"
            self.assertIn(name, text)
            raw_body = (SKILLS / "bunny" / "agents" / f"{name}.md").read_text(encoding="utf-8")
            # raw: the frontmatter block is line-structured
            self.assertTrue(raw_body.startswith(f"---\nname: {name}\n"))
            self.assertIn("load bunny-collaborative", _skn(raw_body))

    def test_checkpoint_and_negative_challenge(self):
        text = _skn(COLLABORATIVE.read_text(encoding="utf-8"))
        hunter = _skn((SKILLS / "bunny" / "agents" / "bunny-hunter.md").read_text(encoding="utf-8"))
        for phrase in (
            "send the coordinator a bounded checkpoint",
            "observed result versus interpretation",
            "successive bounded segments",
            "periodic stall check is a backstop",
            "3–5 coordinator feedback turns",
            "Hey, there’s a vulnerability here. Find it.",
            "Research the observed technology",
            "creative in-scope tricks",
            "Stop the challenge early on direct disproof",
            "never a factual finding",
        ):
            self.assertIn(phrase, text)
        self.assertIn("requested checkpoints, not only at final completion", hunter)
        self.assertIn("motivational search stance, not evidence", hunter)

    def test_workers_own_scoped_store_writes_and_parent_reconciles(self):
        text = _skn(COLLABORATIVE.read_text(encoding="utf-8"))
        for phrase in (
            "resolved program, family, and lane", "exact Attempt stream ID",
            "Worker-owned writes", "attempt:<attempt-run-id>:<attemptid>",
            "read-back", "no Coverage assessment was justified",
            "do not transcribe", "parent", "open sibling",
        ):
            self.assertIn(phrase, text)
        self.assertIn("worker writes", _skn(GOALS.read_text(encoding="utf-8")))

    def test_offhand_requires_no_worker_mode(self):
        text = _skn(OFFHAND.read_text(encoding="utf-8"))
        self.assertIn("name: bunny-offhand\n", OFFHAND.read_text(encoding="utf-8"))  # raw: the newline terminates the field
        self.assertIn("Only the coordinator loads this mode skill", text)
        self.assertIn("Do not instruct workers to load a Bunny mode skill", text)
        self.assertIn("final bounded result", text)
        self.assertIn("never choose it as the default", text)
        self.assertIn("named policy load list and standing ownership question", text)

    def test_named_policy_loads_and_ownership_question(self):
        router = _skn(ROUTER.read_text(encoding="utf-8"))
        collaborative = _skn(COLLABORATIVE.read_text(encoding="utf-8"))
        dispatch = _skn((SKILLS / "bunny" / "references" / "dispatch.md")
                        .read_text(encoding="utf-8"))
        for phrase in (
            "Named policy loads",
            "by name",
            "context, never authorization",
            "Standing ownership question",
            "whose item or account that action touches",
            "account-testing-policy",
            "Do not paraphrase that policy as etiquette",
            "do not re-scope onto third-party surfaces",
        ):
            self.assertIn(phrase, router)
        for phrase in (
            "Ownership check before engagement",
            "this action touches",
            "even if the packet omitted that skill",
            "Packet language does not override a loaded policy",
        ):
            self.assertIn(phrase, collaborative)
        self.assertIn(
            "named load list and standing ownership question from bunny shared boundaries",
            dispatch,
        )

    def test_packets_load_the_assigned_class_set(self):
        import json

        router = _skn(ROUTER.read_text(encoding="utf-8"))
        dispatch = _skn((SKILLS / "bunny" / "references" / "dispatch.md").read_text(encoding="utf-8"))
        collaborative = _skn(COLLABORATIVE.read_text(encoding="utf-8"))
        offhand = _skn(OFFHAND.read_text(encoding="utf-8"))
        self.assertNotIn("any specialists that pertain", router)
        for phrase in ("Load first", "agents/class-skills.json", "the lane the surface already shows",
                       "not a menu", "What we know", "Lead switch", "Chains", "impact-escalation",
                       "first checkpoint or report", "compares that list with the packet",
                       "(references/dispatch.md) Worker packet"):
            self.assertIn(phrase, router)
        for phrase in ("## Worker packet", "injection-testing-policy, xss, dom-xss", "Load when you hit",
                       "captcha-policy", "never in Load first", "bbh --root", "MapStore query for the leased surface",
                       "none recorded", "Chaining across classes is expected, not off-scope",
                       "Off-goal discoveries still route", "steers a missing load",
                       "shows the same comparison per subagent"):
            self.assertIn(phrase, dispatch)
        self.assertIn("Load first list with the policy chain and each assigned class's set", collaborative)
        self.assertIn("names the skills it loaded in its first checkpoint", collaborative)
        self.assertIn("Load first block without a mode skill", offhand)
        self.assertIn("the skills they loaded", offhand)
        table = json.loads((ROOT / "agents" / "class-skills.json").read_text(encoding="utf-8"))["classes"]
        self.assertEqual(table["xss"]["technique"], ["xss"])
        self.assertIn("dom-xss", table["xss"]["lanes"])
        self.assertEqual(table["xss"]["escalation"], ["impact-escalation", "xss-escalation"])
        self.assertEqual(table["ssrf"]["escalation"], ["impact-escalation", "ssrf-impact-escalation"])

    def test_coordinator_chooses_surfaces_by_impact_and_passes_the_duplicate_depth(self):
        router = _skn(ROUTER.read_text(encoding="utf-8"))
        dispatch_raw = (SKILLS / "bunny" / "references" / "dispatch.md").read_text(encoding="utf-8")
        dispatch = _skn(dispatch_raw)
        collaborative = _skn(COLLABORATIVE.read_text(encoding="utf-8"))
        offhand = _skn(OFFHAND.read_text(encoding="utf-8"))
        for phrase in ("Load impact-fit-policy too", "Choosing surfaces.",
                       "bbh agents/duplicate_intel.py pull <program> --if-older-than 7",
                       "duplicate-intelligence.md", "don't hold up the hunt",
                       "Crowded never takes a surface off the list",
                       "each hunter packet's Duplicates line"):
            self.assertIn(_skn(phrase), router)
        for phrase in ("Duplicates: how deep to start here", "marked as a guess",
                       "Count the bugs, not the reports", "Unknown means go wide first, then deep",
                       "The line only sets the depth", "an easy find still gets logged"):
            self.assertIn(_skn(phrase), dispatch)
        # the example packet workers get copied from carries the line too
        example = dispatch_raw.split("```text", 1)[1].split("```", 1)[0]
        self.assertIn("\nDuplicates: ", example)
        self.assertIn("Start at:", example)
        for phrase in ("Steer the depth:", "point the worker at the next control",
                       "send it straight to the reporter", "The goal stays open",
                       "say how easy it was", "impact first, then lower duplicate risk"):
            self.assertIn(_skn(phrase), collaborative)
        self.assertIn("its Duplicates, Read first", offhand)

    def test_bunny_looks_up_the_scripts_that_fit_and_hands_them_out(self):
        lookup = "bbh --class <class> --program <program>"
        router = _skn(ROUTER.read_text(encoding="utf-8"))
        dispatch_raw = (SKILLS / "bunny" / "references" / "dispatch.md").read_text(encoding="utf-8")
        for phrase in ("Hand out scripts with the packet", lookup, "Scripts to start with",
                       "--quick", "Hunters still write their own records"):
            self.assertIn(_skn(phrase), router)
        # the example packet workers get copied from names each script with its whole command
        example = dispatch_raw.split("```text", 1)[1].split("```", 1)[0]
        self.assertIn("\nScripts to start with: ", example)
        self.assertIn("--job niche-xss", example)
        self.assertIn("bbh --class xss --program acme", example)
        self.assertIn("\nScript results: ", example)
        self.assertNotIn("Ask me for", example)
        for role in ("bunny-hunter", "bunny-recon"):
            text = _skn((ROOT / "agents" / f"{role}.md").read_text(encoding="utf-8"))
            self.assertIn("Scripts to start with", text)
            self.assertIn(_skn(lookup), text)
        self.assertIn("Scripts to start with", _skn(COLLABORATIVE.read_text(encoding="utf-8")))
        self.assertIn("Scripts to start with", _skn(OFFHAND.read_text(encoding="utf-8")))

    def test_bunny_skill_keeps_no_list_of_scripts_of_its_own(self):
        jobs = json.loads((ROOT / "agents" / "legwork.json").read_text(encoding="utf-8"))["jobs"]
        router = ROUTER.read_text(encoding="utf-8")
        self.assertEqual([name for name in jobs if name in router], [])

    def test_fetcher_family_steward_keeps_one_hunter_per_family(self):
        collaborative = _skn(COLLABORATIVE.read_text(encoding="utf-8"))
        dispatch = _skn((SKILLS / "bunny" / "references" / "dispatch.md")
                        .read_text(encoding="utf-8"))
        offhand = _skn(OFFHAND.read_text(encoding="utf-8"))
        reference = _skn((SKILLS / "bunny-collaborative" / "references" /
                          "fetcher-family.md").read_text(encoding="utf-8"))
        for phrase in (
            "Fetcher-family stewardship",
            "at most one steward per open family",
            "(references/fetcher-family.md)",
            "Do not mint one hunter per catalog row",
            "not a reason to mint a new hunter",
            "successive bounded segment of the same steward",
            "compaction successor that inherits the family lease",
            "Real parallel capacity is not a second hunter",
            "If the next work is URL-fetch",
            "webhook / oembed / upload-from-url",
        ):
            self.assertIn(phrase, collaborative)
        for phrase in (
            "same executing service",
            "Lenses are not new families",
            "Steer, don't respawn",
            "Do not spawn a hunter to resolve the label",
            "continue this family at discriminator D",
            "quiet terminal is not a new family",
            "not a testing-importance gate",
            "not a reason to skip an in-scope discriminator",
            "inherits the family lease",
            "not process-ended",
        ):
            self.assertIn(phrase, reference)
        for phrase in (
            "Fetcher-family spawn gate",
            "family→steward map",
            "compaction successor",
            "do not spawn",
            "successive bounded segment",
            "continue this family at discriminator D",
            "greenfield",
            "an ended process does not clear it",
            "inherits the family lease",
            "confirmed exit",
            "not process-ended",
            "Compaction rotation does not spawn while the steward is live",
        ):
            self.assertIn(phrase, dispatch)
        self.assertNotIn("spawn only a successive bounded segment", dispatch)
        self.assertIn("workaround to skip an open fetcher-family", offhand)
        self.assertIn("successive packet on that steward's lease", offhand)
        self.assertNotIn("hunt-orchestration-policy", reference)

    def assert_fetcher_family_route_resolves(self, skill_dir):
        text = _skn((skill_dir / "SKILL.md").read_text(encoding="utf-8"))
        self.assertEqual(text.count("(references/fetcher-family.md)"), 2)
        self.assertTrue(
            (skill_dir / "references" / "fetcher-family.md").is_file(),
            "Fetcher-family reference missing",
        )

    def test_coordinator_gifts_references_at_dispatch_and_on_checkpoints(self):
        router = _skn(ROUTER.read_text(encoding="utf-8"))
        dispatch = _skn((SKILLS / "bunny" / "references" / "dispatch.md").read_text(encoding="utf-8"))
        collaborative = _skn(COLLABORATIVE.read_text(encoding="utf-8"))
        offhand = _skn(OFFHAND.read_text(encoding="utf-8"))
        # dispatch: a Read first line hands over references that already fit the surface
        for phrase in ("Read first", "situation rows", "the signal that earned it", "none yet",
                       "Read first reference the packet cites", "compares that list with Load first and Read first",
                       "Read first: xss/references/technique-packs/sanitizer-library.md", "in that skill's own directory"):
            self.assertIn(phrase, dispatch)
        self.assertIn("gifts", router)
        # the coordinator holds the situation rows it gifts from: it loads the class skill itself
        self.assertIn("loads each assigned class skill itself, once", router)
        self.assertIn("a sibling relay that reports a new situation", router)
        self.assertIn("which the coordinator loads itself before the first packet", dispatch)
        self.assertIn("gifted references it read in its first checkpoint or report", router)
        # collaborative: workers checkpoint situations; the coordinator gifts on the checkpoint and checks the next one
        for phrase in ("reads its Read first references", "Checkpoint an observation as soon as a situation",
                       "Gift on the checkpoint", "Read now:", "at most two per steer",
                       "Record gifts per worker in the campaign record",
                       "re-steered before more live work on that path",
                       "carries them on its packet's Read first line",
                       "including one you relay from a sibling worker",
                       "the class skill you loaded before dispatch"):
            self.assertIn(_skn(phrase), collaborative)
        self.assertIn("Read first, What we know, Lead switch, and Chains lines", offhand)
        self.assertIn("next packet's Read first line", offhand)

    def test_fetcher_family_reference_link_guard_rejects_a_broken_projection(self):
        import tempfile
        import shutil

        self.assert_fetcher_family_route_resolves(SKILLS / "bunny-collaborative")
        with tempfile.TemporaryDirectory() as directory:
            projection = Path(directory) / "bunny-collaborative"
            shutil.copytree(SKILLS / "bunny-collaborative", projection)
            self.assert_fetcher_family_route_resolves(projection)
            router = projection / "SKILL.md"
            original = _skn(router.read_text(encoding="utf-8"))
            replaced = original.replace("(references/fetcher-family.md)", "", 1)
            self.assertEqual(original.count("(references/fetcher-family.md)") - 1,
                             replaced.count("(references/fetcher-family.md)"))
            router.write_text(replaced)
            with self.assertRaises(AssertionError):
                self.assert_fetcher_family_route_resolves(projection)
            router.write_text(original, encoding="utf-8")
            (projection / "references" / "fetcher-family.md").unlink()
            with self.assertRaises(AssertionError):
                self.assert_fetcher_family_route_resolves(projection)

    def test_grok_coordinator_preset_is_explicit_and_keeps_worker_alias(self):
        router = _skn(ROUTER.read_text(encoding="utf-8"))
        for phrase in (
            "bunny grok w/ glm <objective>",
            "Grok 4.6 high as coordinator",
            "GLM-5.3-Flash max as workers",
            "bunny model grok <objective>",
            "retains the worker-model meaning",
            "Outside the explicit Grok coordinator preset",
            "does not resolve the multi + offhand conflict",
        ):
            self.assertIn(phrase, router)
        reference = SKILLS / "bunny" / "references" / "grok-coordinator.md"
        self.assertIn("(references/grok-coordinator.md)", router)
        self.assertTrue(reference.is_file())

    def test_grok_transport_and_mixed_worker_route_contract(self):
        text = _skn((SKILLS / "bunny" / "references" / "grok-coordinator.md")
                    .read_text(encoding="utf-8"))
        for phrase in (
            "bunny grok with glm <objective>",
            "bunny multi grok w/ glm <objective>",
            "grok-4.6 / high",
            "glm-5.3-flash / max",
            "not an invented model ID",
            "hermes auth status xai-oauth",
            "hermes auth status xai",
            "Hermes xAI auth is not Grok",
            "try the other eligible",
            "read-only model call",
            "not a second campaign coordinator",
            "--provider xai-oauth --model grok-4.6 --reasoning high",
            "--provider zai --model glm-5.3-flash --reasoning max",
            "model/provider/effort override",
            "cannot enforce this mixed route",
            "do not mutate global delegation settings",
            "Do not silently reduce max",
            "No headless approval bypass",
            "confirmed process exit",
        ):
            self.assertIn(phrase, text)

    def assert_grok_route_resolves(self, skill_dir):
        router = _skn((skill_dir / "SKILL.md").read_text(encoding="utf-8"))
        self.assertIn("(references/grok-coordinator.md)", router)
        self.assertTrue(
            (skill_dir / "references" / "grok-coordinator.md").is_file(),
            "Grok routing reference missing",
        )

    def test_grok_reference_link_guard_rejects_a_broken_projection(self):
        import tempfile
        import shutil

        self.assert_grok_route_resolves(SKILLS / "bunny")
        with tempfile.TemporaryDirectory() as directory:
            projection = Path(directory) / "bunny"
            shutil.copytree(SKILLS / "bunny", projection)
            self.assert_grok_route_resolves(projection)
            router = projection / "SKILL.md"
            original = _skn(router.read_text(encoding="utf-8"))
            router.write_text(original.replace("(references/grok-coordinator.md)", ""))
            with self.assertRaises(AssertionError):
                self.assert_grok_route_resolves(projection)
            router.write_text(original, encoding="utf-8")
            (projection / "references" / "grok-coordinator.md").unlink()
            with self.assertRaises(AssertionError):
                self.assert_grok_route_resolves(projection)

    def test_registered(self):
        registry = _skn((ROOT / "SKILL_REGISTRY.md").read_text(encoding="utf-8"))
        for name in ("bunny", "bunny-collaborative", "bunny-multi", "bunny-offhand"):
            self.assertIn(f"| {name} |", registry)
            self.assertIn(f"skills/{name}/SKILL.md", registry)


if __name__ == "__main__":
    unittest.main()
