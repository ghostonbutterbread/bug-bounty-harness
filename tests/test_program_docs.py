from pathlib import Path

import pytest

from agents.program_docs import main, search


def args(root: Path, *extra: str) -> list[str]:
    return [*extra, "--program", "poster", "--family", "web_bounty", "--lane", "web", "--root", str(root)]


def test_init_creates_docs_readme(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(args(tmp_path, "init")) == 0
    root = tmp_path / "web_bounty" / "poster" / "web" / "docs"
    assert root.exists()
    assert (root / "README.md").exists()
    assert "Do not read this directory broadly" in (root / "README.md").read_text(encoding="utf-8")
    assert str(root) in capsys.readouterr().out


def test_write_creates_structured_cross_linked_doc(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    body = tmp_path / "body.md"
    body.write_text("The export flow creates an asynchronous job scoped to a workspace.\n", encoding="utf-8")

    assert main(args(
        tmp_path,
        "write",
        "--topic", "integrations/poster-sdk-export-flow",
        "--title", "Poster SDK export integration",
        "--body-file", str(body),
        "--source", "https://docs.poster.example/sdk",
        "--tag", "sdk,export",
        "--alias", "poster-client",
        "--surface", "auth",
        "--technology", "poster-sdk",
        "--mapstore-ref", "recon/maps/_app/poster-sdk/index.md",
        "--recognition", "@imtbl/passport, relayerUrl/v1/transactions",
        "--question", "Does the server bind the submission to the evaluated transaction, account, and session?",
    )) == 0

    path = tmp_path / "web_bounty" / "poster" / "web" / "docs" / "integrations" / "poster-sdk-export-flow.md"
    content = path.read_text(encoding="utf-8")
    assert "topic: integrations/poster-sdk-export-flow" in content
    assert "  - sdk" in content
    assert "  - poster-client" in content
    assert "  - poster-sdk" in content
    assert "https://docs.poster.example/sdk" in content
    assert "recon/maps/_app/poster-sdk/index.md" in content
    assert "@imtbl/passport" in content
    assert "Does the server bind the submission" in content
    assert "## Recognition signals" in content
    assert "MapStore pointer: docs/integrations/poster-sdk-export-flow.md" in capsys.readouterr().out


def test_write_rejects_accidental_overwrite(tmp_path: Path) -> None:
    command = args(
        tmp_path, "write", "--topic", "sdk/poster", "--title", "Poster", "--body", "Observed model.", "--tag", "sdk"
    )
    assert main(command) == 0
    with pytest.raises(FileExistsError):
        main(command)


def test_search_uses_concrete_terms_and_skips_readme(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(args(
        tmp_path,
        "write",
        "--topic", "integrations/poster-sdk",
        "--title", "Poster SDK",
        "--body", "The SDK submits export jobs with workspace authorization.",
        "--status", "partially-verified",
        "--tag", "sdk,export",
        "--alias", "poster-client",
        "--surface", "auth",
        "--technology", "poster-sdk",
    )) == 0
    root = tmp_path / "web_bounty" / "poster" / "web" / "docs"
    rows = search(root, "sdk workspace")
    assert len(rows) == 1
    assert rows[0]["topic"] == "integrations/poster-sdk"

    assert main(args(tmp_path, "search", "--query", "sdk workspace")) == 0
    output = capsys.readouterr().out
    assert "integrations/poster-sdk | partially-verified | tags=sdk,export | Poster SDK" in output

    assert main(args(tmp_path, "search", "--tag", "sdk", "--surface", "auth", "--technology", "poster-sdk")) == 0
    assert "integrations/poster-sdk | partially-verified | tags=sdk,export | Poster SDK" in capsys.readouterr().out


def test_topic_rejects_traversal(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        main(args(tmp_path, "write", "--topic", "../escape", "--title", "No", "--body", "No.", "--tag", "sdk"))


def test_write_accepts_tags_alias_like_map_store(tmp_path: Path) -> None:
    # map_store.py write takes --tags; copying that flag failed with "--tag is required".
    assert main(args(tmp_path, "write", "--topic", "sdk/alias", "--title", "Alias", "--body", "Observed.",
                     "--tags", "sdk,api", "--tag", "export")) == 0
    content = (tmp_path / "web_bounty" / "poster" / "web" / "docs" / "sdk" / "alias.md").read_text(encoding="utf-8")
    assert "  - sdk\n  - api\n  - export\n" in content


def test_docs_skill_names_the_supported_extension_path() -> None:
    from agents.skill_text import norm

    skills = Path(__file__).resolve().parents[1] / "skills" / "docs"
    text = norm((skills / "SKILL.md").read_text(encoding="utf-8"))
    assert "Never hand-edit a topic; to extend or correct one, follow references/extending-a-topic.md" in text
    ref = norm((skills / "references" / "extending-a-topic.md").read_text(encoding="utf-8"))
    assert "front-matter lists are canonical" in ref
    assert "A flag you leave out is dropped" in ref
    # every front-matter field and body list the writer renders must be in the recipe
    for flag in ("--title", "--status", "--tag", "--alias", "--surface", "--technology", "--source",
                 "--mapstore-ref", "--recognition", "--question", "--overwrite", "--body-file"):
        assert flag in ref, flag
