"""Local deployment contract: normal builds cannot change investigator uploads."""
from pathlib import Path
import re
import subprocess

ROOT = Path(__file__).resolve().parents[1]


def test_builds_separate_investigator_from_landing() -> None:
    deploy = ROOT / 'build/frontend/investigator-deploy'
    subprocess.run(['npm', '--prefix', 'web', 'run', 'build:investigator'], cwd=ROOT, check=True, capture_output=True)
    before = {p.relative_to(deploy): p.read_bytes() for p in deploy.rglob('*') if p.is_file()}
    assert 'landing.html' not in {str(p) for p in before}
    assert not any(str(p).startswith(('fonts/', 'media/', 'assets/landing-')) for p in before)
    assert set(str(p) for p in before if not str(p).startswith('assets/')) == {'index.html', 'favicon.svg'}
    html = (deploy / 'index.html').read_text()
    assert '/config.js' in html
    for asset in re.findall(r'(?:src|href)="(/assets/[^\"]+)"', html):
        assert (deploy / asset.lstrip('/')).is_file()
    subprocess.run(['npm', '--prefix', 'web', 'run', 'build'], cwd=ROOT, check=True, capture_output=True)
    assert before == {p.relative_to(deploy): p.read_bytes() for p in deploy.rglob('*') if p.is_file()}


def test_terraform_uploads_only_current_investigator_assets() -> None:
    tf = (ROOT / 'infra/investigator.tf').read_text()
    assert '${path.module}/../build/frontend/investigator-deploy' in tf
    assert '../web/dist' not in tf
    assert 'fileset(local.investigator_ui_dist, "**")' in tf
    assert 'investigator_ui_retained' not in tf
    assert 'setsubtract' not in tf
    assert 'moved {' not in tf
    assert 'removed {' not in tf
