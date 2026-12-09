import subprocess


def test_forge_console_script_has_lint():  # AC-2
    out = subprocess.run(["forge", "--help"], capture_output=True, text=True, check=True).stdout
    assert "lint" in out
