"""1.0.4: weekly upkeep — newest kernels, upstream AmneziaWG, Python packages — reported in one issue."""
import importlib.util
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = (ROOT / '.github/workflows/upkeep.yml').read_text()


def test_the_installer_and_the_weekly_check_prepare_the_module_the_same_way():
    prepare = (ROOT / 'scripts/prepare-awg31.sh').read_text()
    check = (ROOT / 'tests/kmod/build-check.sh').read_text()
    assert 'bash "$ROOT/scripts/kmod-source.sh" "$work/module" "/lib/modules/$kernel/build" "$KERNEL_COMMIT"' in prepare
    assert 'bash "$ROOT/scripts/kmod-source.sh" "$work/m" "$kdir" "$KERNEL_COMMIT"' in check
    assert '. "$ROOT/scripts/module-pins.sh"' in check           # the pin is read, not copied
    update = (ROOT / 'scripts/module-update.sh').read_text()   # 1.1: and module-update builds the same way
    assert 'bash "$HERE/kmod-source.sh" "$work/m" "/lib/modules/$running/build" "$KERNEL_COMMIT"' in update
    source = (ROOT / 'scripts/kmod-source.sh').read_text()
    assert source.index('git -C "$dir" checkout -q --detach "$commit"') < source.index("sed -i 's/^#define timer_container_of")


def test_kmod_source_refuses_a_bad_commit(tmp_path):
    reply = subprocess.run(['bash', ROOT / 'scripts/kmod-source.sh', tmp_path / 'm', tmp_path, 'main'],
                           capture_output=True, text=True)
    assert reply.returncode != 0 and 'not a commit' in reply.stderr


def test_the_weekly_workflow_covers_every_supported_system_and_reports_in_one_issue():
    assert "cron: '41 5 * * 1'" in WORKFLOW and 'workflow_dispatch' in WORKFLOW
    for image in ('ubuntu:24.04', 'ubuntu:26.04', 'rockylinux/rockylinux:9', 'rockylinux/rockylinux:10'):
        assert f'image: {image}' in WORKFLOW
    assert 'linux-headers-generic-hwe-24.04' in WORKFLOW                  # the HWE kernels of 24.04 too
    assert 'bash tests/kmod/build-check.sh "$kdir"' in WORKFLOW and 'exit $failed' in WORKFLOW
    assert 'bash tests/upkeep/upstream.sh' in WORKFLOW and 'python tests/upkeep/python-outdated.py' in WORKFLOW
    assert "title='Еженедельная проверка'" in WORKFLOW and 'gh issue close' in WORKFLOW and 'issues: write' in WORKFLOW
    # Pushes while developing the checks run them, but open no issue.
    assert "if: always() && github.event_name != 'push'" in WORKFLOW


def test_python_pins_are_read_from_the_lock():
    spec = importlib.util.spec_from_file_location('outdated104', ROOT / 'tests/upkeep/python-outdated.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    pins = module.pins()
    assert {'fastapi', 'uvicorn', 'python-multipart', 'itsdangerous', 'qrcode'} <= set(pins)
    assert module.key('0.167.0') > module.key('0.165.2') and module.key('1.0') > module.key('0.99.9')
