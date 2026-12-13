"""Offline recovery contracts using only synthetic files and disposable databases."""

import base64
import io
import json
import stat
import tarfile
from contextlib import closing

import pytest

from eam_server import backup, notify
from eam_server.config import NOTIFY_CONFIG_FILENAME, Settings, load_keys
from eam_server.db import _connect

PASSPHRASE = "synthetic recovery test passphrase"


def test_optional_notification_and_tls_configuration_round_trip(env, tmp_path):
    settings, keys, _ = env
    cfg = notify.save(settings, {
        "enabled": True,
        "server": "https://notify.example.invalid",
        "channel": "synthetic-private-channel",
    })
    settings.endpoint_cert_path.write_bytes(b"synthetic certificate contents")
    settings.endpoint_key_path.write_bytes(b"synthetic endpoint key contents")
    expected = {name: (settings.data_dir / name).read_bytes() for name in backup.OPTIONAL_CONFIG_FILES}
    out = tmp_path / "snapshot.eamb"
    manifest = backup.create(settings, keys.db_key, out, PASSPHRASE)
    assert set(expected) <= set(manifest["files"])
    assert cfg["channel"].encode() not in out.read_bytes()
    assert backup.verify(out, PASSPHRASE) == manifest

    restored = Settings(data_dir=tmp_path / "restored")
    backup.restore(restored, out, PASSPHRASE)
    for name, contents in expected.items():
        path = restored.data_dir / name
        assert path.read_bytes() == contents
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    # Loading the restored configuration does not perform delivery.
    assert notify.load(restored) == cfg


def test_format_one_without_optional_configuration_still_restores(env, tmp_path):
    settings, keys, _ = env
    out = tmp_path / "snapshot.eamb"
    manifest = backup.create(settings, keys.db_key, out, PASSPHRASE)
    assert manifest["format"] == 1
    assert not set(backup.OPTIONAL_CONFIG_FILES) & set(manifest["files"])
    restored = Settings(data_dir=tmp_path / "restored")
    backup.restore(restored, out, PASSPHRASE)
    assert not restored.notify_path.exists()
    assert load_keys(restored).kek == keys.kek


@pytest.mark.parametrize("include_kek", [True, False])
def test_environment_key_is_authoritative_even_with_a_local_file(env, tmp_path, monkeypatch, include_kek):
    settings, keys, _ = env
    active_key = base64.b64encode(keys.kek).decode()
    monkeypatch.setenv("EAM_KEK", active_key)
    # A leftover local file must not override the runtime key in a backup.
    settings.kek_path.write_bytes(base64.b64encode(b"\x99" * 32) + b"\n")
    assert load_keys(settings).kek == keys.kek
    out = tmp_path / "snapshot.eamb"
    manifest = backup.create(settings, keys.db_key, out, PASSPHRASE, include_kek=include_kek)
    assert ("kek.key" in manifest["files"]) == include_kek
    assert ("warning" in manifest) != include_kek
    assert backup.verify(out, PASSPHRASE)["files"] == manifest["files"]

    monkeypatch.delenv("EAM_KEK")
    restored = Settings(data_dir=tmp_path / "restored")
    backup.restore(restored, out, PASSPHRASE)
    if not include_kek:
        assert not restored.kek_path.exists()
        # Provision the separately held original key, not the obsolete local key.
        monkeypatch.setenv("EAM_KEK", active_key)
    recovered = load_keys(restored)
    assert recovered.kek == keys.kek
    with closing(_connect(restored.db_path, recovered.db_key)) as conn:
        assert conn.execute("SELECT count(*) FROM user").fetchone()[0] == 0


def test_no_kek_keeps_existing_on_disk_key_semantics(env, tmp_path):
    settings, keys, _ = env
    out = tmp_path / "snapshot.eamb"
    manifest = backup.create(settings, keys.db_key, out, PASSPHRASE, include_kek=False)
    assert "kek.key" in manifest["files"]
    assert "warning" not in manifest


def test_nonempty_target_is_refused_without_relying_on_keys_file(env, tmp_path):
    settings, keys, _ = env
    out = tmp_path / "snapshot.eamb"
    backup.create(settings, keys.db_key, out, PASSPHRASE)
    target = tmp_path / "restored"
    target.mkdir()
    sentinel = target / "operator-notes.txt"
    sentinel.write_bytes(b"keep this existing content")
    with pytest.raises(backup.BackupError, match="already contains"):
        backup.restore(Settings(data_dir=target), out, PASSPHRASE)
    assert sentinel.read_bytes() == b"keep this existing content"
    assert list(target.iterdir()) == [sentinel]


def test_wrong_passphrase_does_not_create_restore_target(env, tmp_path):
    settings, keys, _ = env
    out = tmp_path / "snapshot.eamb"
    backup.create(settings, keys.db_key, out, PASSPHRASE)
    target = tmp_path / "restored"
    with pytest.raises(backup.BackupError, match="wrong passphrase"):
        backup.restore(Settings(data_dir=target), out, "different synthetic passphrase")
    assert not target.exists()


@pytest.mark.parametrize("operation", ["verify", "restore"])
def test_incomplete_inventory_is_rejected_before_restore_writes(tmp_path, monkeypatch, operation):
    # Isolate archive preflight from encryption: simulate an interrupted archive producer
    # that listed an optional configuration file but did not include its content.
    def open_incomplete(*_args):
        buf = io.BytesIO()
        manifest = {"format": backup.MANIFEST_VERSION, "created_at": "2026-01-01T00:00:00+00:00", "tables": {},
                    "files": [*backup.REQUIRED_FILES, NOTIFY_CONFIG_FILENAME]}
        contents = {name: b"synthetic contents" for name in backup.REQUIRED_FILES}
        contents[backup.MANIFEST_NAME] = json.dumps(manifest).encode()
        with tarfile.open(fileobj=buf, mode="w") as tar:
            for name, data in contents.items():
                member = tarfile.TarInfo(name)
                member.size = len(data)
                tar.addfile(member, io.BytesIO(data))
        buf.seek(0)
        return tarfile.open(fileobj=buf, mode="r:"), buf

    monkeypatch.setattr(backup, "_open_tar", open_incomplete)
    target = tmp_path / "restored"
    with pytest.raises(backup.BackupError, match="incomplete"):
        if operation == "verify":
            backup.verify(tmp_path / "unused.eamb", PASSPHRASE)
        else:
            backup.restore(Settings(data_dir=target), tmp_path / "unused.eamb", PASSPHRASE)
    assert not target.exists()
