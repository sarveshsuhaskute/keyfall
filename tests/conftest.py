"""Shared fixtures. Each scenario is recorded once per test session and then reused."""

import os
import shutil
import tempfile
from concurrent.futures import ThreadPoolExecutor

import pytest

# Tests use their own folder, so they never touch the user's runs or lab secrets.
_HOME = tempfile.mkdtemp(prefix="keyfall-tests-")
os.environ["KEYFALL_HOME"] = _HOME

from keyfall import runner  # noqa: E402

CONFIGS = {
    "chat_weak": ("lockchat", "group_life", ()),
    "chat_rekey": ("lockchat", "group_life", ("rekey_on_remove",)),
    "chat_forward": ("lockchat", "group_life", ("forward_keys",)),
    "chat_fresh": ("lockchat", "group_life", ("fresh_dh",)),
    "chat_passphrase": ("lockchat", "group_life", ("passphrase_backup",)),
    "chat_two": ("lockchat", "two_removals", ()),
    "share_weak": ("lockshare", "project_folder", ()),
    "share_rotate": ("lockshare", "project_folder", ("rotate_on_revoke",)),
    "share_once": ("lockshare", "project_folder", ("one_time_file_keys", "split_recovery")),
    "ratchet": ("ratchet", "two_friends", ()),
    "age": ("agefiles", "three_files", ()),
    "noise_n": ("noise", "readings", ()),
    "noise_xx": ("noise", "readings", ("forward_secret_handshake",)),
    "chat_padded": ("lockchat", "group_life", ("pad_messages",)),
}


@pytest.fixture(scope="session")
def runs():
    with ThreadPoolExecutor(4) as pool:
        ids = list(pool.map(lambda c: runner.cached_scenario(*c), CONFIGS.values()))
    return dict(zip(CONFIGS, ids))


def pytest_sessionfinish():
    shutil.rmtree(_HOME, ignore_errors=True)
