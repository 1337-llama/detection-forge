from pathlib import Path

REPO = Path(__file__).resolve().parents[2]


def test_layout_directories_exist():  # AC-1
    for d in ["rules", "tests/cases", "tests/benign", "fixtures", "pipelines", "forge",
              "agent", "coverage", "docs/adr"]:
        assert (REPO / d).is_dir(), d


def test_codeowners_covers_protected_paths():  # AC-13
    text = (REPO / ".github" / "CODEOWNERS").read_text()
    owned = {line.split()[0] for line in text.splitlines() if line.strip() and not line.startswith("#")}
    for path in ["/.github/", "/.github/CODEOWNERS", "/forge/", "/pipelines/", "/tests/benign/", "/rules/"]:
        assert path in owned, path
