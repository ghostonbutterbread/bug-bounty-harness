# Extending or correcting a program docs topic

`program_docs.py write` renders the whole document from its flags. The YAML
front-matter lists are canonical, and the `## Links` section is regenerated from
them on every write, so each source and MapStore ref appears twice by design.
Never hand-edit a topic: a patch that changes one copy leaves the two out of
step, and the next write discards it anyway.

To extend or correct a topic:

1. `bbh agents/program_docs.py show --program <program> --family <family> --lane <lane> --topic <topic>`
   and note every current value.
2. Rerun `write --overwrite` with the full updated `## Model` body and **every**
   field, existing values plus new ones. A flag you leave out is dropped from the
   rewritten document:

   ```bash
   bbh agents/program_docs.py write --program <program> --family <family> --lane <lane> \
     --topic <topic> --overwrite \
     --title "<title>" --status <status> \
     --body-file <updated-model.md> \
     --tag "<every tag>" --alias "<every alias>" \
     --surface "<every surface>" --technology "<every technology>" \
     --source "<every source>" --mapstore-ref "<every MapStore ref>" \
     --recognition "<every recognition signal>" \
     --question "<each security question>" --question "<...>"
   ```

   `--tags` works as an alias of `--tag`. List values may be repeated flags or
   comma-separated; `--question` is repeated, one per question.
3. Run `show` again and confirm that nothing from step 1 was lost.
