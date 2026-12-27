from unittest.mock import Mock, create_autospec

import pytest
import smbclient
from cryptography.exceptions import InvalidTag

import agent


@pytest.mark.parametrize("storage", ["local", "smb"])
def test_encrypted_volume_roundtrip(tmp_path, monkeypatch, storage):
    client = Mock()
    container = client.containers.get.return_value
    container.id = "fake-id"
    container.name = "example"
    container.attrs = {"Mounts": [{"Destination": "/data", "Type": "volume"}]}
    payload = b"synthetic docker archive"
    container.get_archive.return_value = ([payload], {})
    target = {"type": storage, "path": str(tmp_path)}
    if storage == "smb":
        target.update(remote_host="test.invalid", remote_share="share")
        smb = create_autospec(smbclient)
        monkeypatch.setattr(agent, "smbclient", smb)
        artifact = tmp_path / "share-file"
        smb.open_file.side_effect = lambda path, mode: artifact.open(mode)
        smb.stat.side_effect = lambda path: artifact.stat()

    job = {"id": 1, "container": "example", "target": target, "encryption": {"key": "fake-test-key"}}
    result = agent.run_backup_job(client, job)
    path = result["artifact_path"]
    if storage == "smb":
        assert path == r"\\test.invalid\share\docker\example\job-1.kaya-backup"
        smb.open_file.assert_called_once_with(path, mode="wb")
    encrypted = agent.read_backup_artifact(target, path)
    assert encrypted.startswith(agent.BACKUP_MAGIC)
    assert len(encrypted) == result["size_bytes"]
    assert payload not in encrypted
    job["source_artifact"] = path
    with pytest.raises(InvalidTag):
        agent.run_restore_job(client, {**job, "encryption": {"key": "wrong-test-key"}})
    container.put_archive.assert_not_called()
    restored = agent.run_restore_job(client, job)
    assert restored["metadata"]["restored_paths"] == ["/data"]
    container.put_archive.assert_called_once_with("/", payload)
    if storage == "smb":
        smb.open_file.assert_called_with(path, mode="rb")
        assert smb.delete_session.call_count == smb.register_session.call_count
