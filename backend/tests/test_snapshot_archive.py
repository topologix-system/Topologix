import test_00_environment  # noqa: F401
import io
import os
import re
import shutil
import tempfile
import unittest
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

import app as app_module
import services.snapshot_state_service as state_module
from services.snapshot_service import METADATA_FILENAME
from versioning_support import VersioningSandbox, write_file


CONFIG_R1 = b"hostname r1\r\ninterface Ethernet0\r\n ip address 192.0.2.1 255.255.255.0\r\n"
CONFIG_R2 = b"hostname r2\ninterface Ethernet0\n ip address 192.0.2.2 255.255.255.0\n"
LAYER1_TOPOLOGY = (
    b'{"edges": [{"node1": {"hostname": "r1", "interfaceName": "Ethernet0"}, '
    b'"node2": {"hostname": "r2", "interfaceName": "Ethernet0"}}]}\n'
)
HOST_MODEL = b'{"hostname": "h1", "hostInterfaces": {}}\n'
AWS_SUBNETS = b'{"Subnets": []}\n'
EXCLUDED_FILES = {
    "configs/.hidden.cfg": b"hostname hidden\n",
    ".git/config": b"[core]\n",
    "configs/r1.cfg~": b"backup\n",
    "configs/r1.cfg.swp": b"swap\n",
    "configs/#r1.cfg#": b"autosave\n",
}
DOWNLOAD_NAME_PATTERN = re.compile(r'attachment; filename="?(owner_snapshot)_(\d{8}-\d{6})\.zip"?$')


class SnapshotArchiveTest(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.root = Path(self.temp_dir.name)
        self.snapshots_dir = self.root / "snapshots"
        self.snapshots_dir.mkdir()
        self.service = app_module.snapshot_service
        self.original_snapshots_dir = self.service.snapshots_dir
        self.service.snapshots_dir = self.snapshots_dir
        self.app = app_module.app

    def tearDown(self):
        self.service.snapshots_dir = self.original_snapshots_dir
        self.temp_dir.cleanup()

    def _create_snapshot(self, name: str = "owner_snapshot", files: dict[str, bytes] | None = None) -> Path:
        self.service.create_snapshot(
            name,
            owner_user_id=7,
            owner_username="owner",
            auth_enabled=True,
        )
        snapshot_path = self.snapshots_dir / name
        for relative_path, content in (files or {}).items():
            write_file(snapshot_path / relative_path, content)
        return snapshot_path

    def _create_full_snapshot(self) -> tuple[Path, dict[str, bytes]]:
        consumable = {
            "configs/r1.cfg": CONFIG_R1,
            "configs/r2.cfg": CONFIG_R2,
            "batfish/layer1_topology.json": LAYER1_TOPOLOGY,
            "hosts/h1.json": HOST_MODEL,
            "aws_configs/us-east-1/Subnets.json": AWS_SUBNETS,
        }
        snapshot_path = self._create_snapshot(files={**consumable, **EXCLUDED_FILES})
        return snapshot_path, consumable

    def _download(self, name: str = "owner_snapshot"):
        with self.app.test_client() as client:
            response = client.get(f"/api/snapshots/{name}/archive")
            body = response.get_data()
            response.close()
        return response, body

    @staticmethod
    def _read_entries(body: bytes) -> dict[str, bytes]:
        with zipfile.ZipFile(io.BytesIO(body)) as archive:
            return {info.filename: archive.read(info) for info in archive.infolist()}

    def test_archive_holds_every_consumable_file_below_the_snapshot_folder(self):
        snapshot_path, consumable = self._create_full_snapshot()
        self.assertTrue((snapshot_path / METADATA_FILENAME).is_file())

        response, body = self._download()

        self.assertEqual(response.status_code, 200, body[:300])
        self.assertEqual(response.mimetype, "application/zip")
        self.assertEqual(response.content_length, len(body))
        with zipfile.ZipFile(io.BytesIO(body)) as archive:
            self.assertIsNone(archive.testzip())
            infos = archive.infolist()
            names = [info.filename for info in infos]
            self.assertEqual(names, sorted(f"owner_snapshot/{path}" for path in consumable))
            for info in infos:
                with self.subTest(entry=info.filename):
                    self.assertEqual(info.compress_type, zipfile.ZIP_DEFLATED)
                    relative_path = info.filename.removeprefix("owner_snapshot/")
                    self.assertEqual(archive.read(info), consumable[relative_path])

    def test_archive_excludes_the_metadata_sidecar_dotfiles_and_editor_temp_files(self):
        self._create_full_snapshot()

        response, body = self._download()

        self.assertEqual(response.status_code, 200, body[:300])
        names = set(self._read_entries(body))
        self.assertNotIn(f"owner_snapshot/{METADATA_FILENAME}", names)
        for relative_path in EXCLUDED_FILES:
            with self.subTest(path=relative_path):
                self.assertNotIn(f"owner_snapshot/{relative_path}", names)
        self.assertFalse(any("/." in name for name in names), names)

    def test_archive_includes_artifacts_and_the_layer1_topology(self):
        self._create_full_snapshot()

        response, body = self._download()

        self.assertEqual(response.status_code, 200, body[:300])
        entries = self._read_entries(body)
        self.assertEqual(entries["owner_snapshot/batfish/layer1_topology.json"], LAYER1_TOPOLOGY)
        self.assertEqual(entries["owner_snapshot/hosts/h1.json"], HOST_MODEL)
        self.assertEqual(entries["owner_snapshot/aws_configs/us-east-1/Subnets.json"], AWS_SUBNETS)

    def test_archive_skips_symlinks(self):
        outside = self.root / "outside.cfg"
        outside.write_bytes(b"hostname outside\n")
        snapshot_path = self._create_snapshot(files={"configs/r1.cfg": CONFIG_R1})
        os.symlink(outside, snapshot_path / "configs" / "linked.cfg")
        os.symlink(snapshot_path / "configs", snapshot_path / "linked_dir")

        response, body = self._download()

        self.assertEqual(response.status_code, 200, body[:300])
        self.assertEqual(self._read_entries(body), {"owner_snapshot/configs/r1.cfg": CONFIG_R1})

    def test_download_name_carries_the_snapshot_and_a_utc_timestamp(self):
        self._create_snapshot(files={"configs/r1.cfg": CONFIG_R1})

        before = datetime.now(timezone.utc).replace(microsecond=0)
        response, body = self._download()
        after = datetime.now(timezone.utc)

        self.assertEqual(response.status_code, 200, body[:300])
        match = DOWNLOAD_NAME_PATTERN.fullmatch(response.headers["Content-Disposition"])
        self.assertIsNotNone(match, response.headers["Content-Disposition"])
        stamp = datetime.strptime(match.group(2), "%Y%m%d-%H%M%S").replace(tzinfo=timezone.utc)
        self.assertLessEqual(before, stamp)
        self.assertLessEqual(stamp, after)

    def test_temporary_archive_is_closed_once_the_response_is_closed(self):
        self._create_snapshot(files={"configs/r1.cfg": CONFIG_R1})
        created = []
        original = state_module.tempfile.TemporaryFile

        def track(*args, **kwargs):
            created.append(original(*args, **kwargs))
            return created[-1]

        with mock.patch.object(state_module.tempfile, "TemporaryFile", side_effect=track), \
                self.app.test_client() as client:
            response = client.get("/api/snapshots/owner_snapshot/archive")
            body = response.get_data()
            self.assertEqual(len(created), 1)
            self.assertFalse(created[0].closed)
            response.close()

        self.assertEqual(response.status_code, 200, body[:300])
        self.assertTrue(created[0].closed)

    def test_owner_check_denies_other_users_when_auth_is_enabled(self):
        self._create_snapshot(files={"configs/r1.cfg": CONFIG_R1})

        snapshot_name, archive = self.service.build_snapshot_archive(
            "owner_snapshot",
            requester_user_id=7,
            auth_enabled=True,
        )
        with archive:
            self.assertEqual(snapshot_name, "owner_snapshot")
            self.assertEqual(
                self._read_entries(archive.read()),
                {"owner_snapshot/configs/r1.cfg": CONFIG_R1},
            )

        for requester_user_id in (8, None):
            with self.subTest(requester_user_id=requester_user_id):
                with self.assertRaises(PermissionError):
                    self.service.build_snapshot_archive(
                        "owner_snapshot",
                        requester_user_id=requester_user_id,
                        auth_enabled=True,
                    )

        with mock.patch.object(
            app_module,
            "get_snapshot_request_context",
            return_value={"requester_user_id": 8, "auth_enabled": True},
        ):
            response, body = self._download()

        self.assertEqual(response.status_code, 403)
        payload = response.get_json()
        self.assertEqual(payload["status"], "error")
        self.assertIn("Access denied", payload["message"])

    def test_unknown_or_invalid_snapshot_names_answer_json_errors(self):
        for name, status, code in (("missing_snapshot", 404, "snapshot_not_found"), ("bad$name", 400, None)):
            with self.subTest(name=name):
                response, _ = self._download(name)

                self.assertEqual(response.status_code, status)
                self.assertTrue(response.is_json)
                self.assertEqual(response.get_json()["status"], "error")
                self.assertEqual(response.get_json().get("code"), code)

    def test_snapshot_without_consumable_files_answers_400(self):
        self._create_snapshot()
        self._create_snapshot("hidden_only", files=EXCLUDED_FILES)

        for name in ("owner_snapshot", "hidden_only"):
            with self.subTest(name=name):
                response, _ = self._download(name)

                self.assertEqual(response.status_code, 400)
                payload = response.get_json()
                self.assertEqual(payload["code"], "snapshot_archive_empty")
                self.assertEqual(payload["message"], "Snapshot has no files to download")

    def _patch_write_archive(self, write):
        """Replace write_archive with write(original, files, top_folder); return the patch and the written archives."""
        created = []
        original = state_module.write_archive

        def tracked(files, top_folder):
            created.append(write(original, files, top_folder))
            return created[-1]

        return mock.patch.object(state_module, "write_archive", tracked), created

    def test_archive_is_written_again_when_a_file_changes_while_it_is_written(self):
        snapshot_path = self._create_snapshot(files={"configs/r1.cfg": CONFIG_R1, "configs/r2.cfg": CONFIG_R2})
        config_path = snapshot_path / "configs" / "r1.cfg"
        final_config = CONFIG_R1 + b"router ospf 1\r\n network 192.0.2.0 0.0.0.255 area 0\r\n"
        discarded_entries = []

        def rewrite_during_first_write(original, files, top_folder):
            if discarded_entries:
                return original(files, top_folder)
            config_path.write_bytes(final_config[:20])
            archive = original(files, top_folder)
            discarded_entries.append(self._read_entries(archive.read()))
            archive.seek(0)
            config_path.write_bytes(final_config)
            return archive

        patch, created = self._patch_write_archive(rewrite_during_first_write)
        with patch:
            _, archive = self.service.build_snapshot_archive("owner_snapshot")

        with archive:
            self.assertEqual(discarded_entries[0]["owner_snapshot/configs/r1.cfg"], final_config[:20])
            self.assertEqual(len(created), 2)
            self.assertTrue(created[0].closed)
            self.assertIs(archive, created[1])
            self.assertFalse(archive.closed)
            self.assertEqual(self._read_entries(archive.read()), {
                "owner_snapshot/configs/r1.cfg": final_config,
                "owner_snapshot/configs/r2.cfg": CONFIG_R2,
            })

    def test_archive_answers_500_when_the_files_change_in_every_round(self):
        snapshot_path = self._create_snapshot(files={"configs/r1.cfg": CONFIG_R1})
        config_path = snapshot_path / "configs" / "r1.cfg"

        def write_then_append(original, files, top_folder):
            archive = original(files, top_folder)
            with open(config_path, "ab") as config_file:
                config_file.write(b"!\n")
            return archive

        patch, created = self._patch_write_archive(write_then_append)
        with patch:
            response, _ = self._download()

        self.assertEqual(response.status_code, 500)
        payload = response.get_json()
        self.assertEqual(payload["code"], "snapshot_archive_changed")
        self.assertEqual(payload["message"], "Snapshot files kept changing while the archive was built; try again")
        self.assertEqual(len(created), state_module.MAX_EVALUATION_ROUNDS)
        self.assertTrue(all(archive.closed for archive in created))

    def test_archive_is_closed_when_the_snapshot_disappears_after_it_is_written(self):
        snapshot_path = self._create_snapshot(files={"configs/r1.cfg": CONFIG_R1})

        def write_then_remove(original, files, top_folder):
            archive = original(files, top_folder)
            shutil.rmtree(snapshot_path)
            return archive

        patch, created = self._patch_write_archive(write_then_remove)
        with patch:
            response, _ = self._download()

        self.assertEqual(response.status_code, 404)
        self.assertEqual(response.get_json()["code"], "snapshot_not_found")
        self.assertEqual(len(created), 1)
        self.assertTrue(created[0].closed)

    def test_archive_is_built_while_versioning_is_unavailable(self):
        sandbox = VersioningSandbox(snapshot_service=self.service, with_database=False)
        try:
            self.assertEqual(sandbox.state.global_unavailable_reason(), "database")
            sandbox.create_snapshot("owner_snapshot", files={
                "configs/r1.cfg": CONFIG_R1,
                "batfish/layer1_topology.json": LAYER1_TOPOLOGY,
            })

            response, body = self._download()

            self.assertEqual(response.status_code, 200, body[:300])
            self.assertEqual(self._read_entries(body), {
                "owner_snapshot/batfish/layer1_topology.json": LAYER1_TOPOLOGY,
                "owner_snapshot/configs/r1.cfg": CONFIG_R1,
            })
        finally:
            sandbox.cleanup()

    def test_archive_route_does_not_take_the_batfish_lock(self):
        for name in ("owner_snapshot", "files"):
            with self.subTest(name=name):
                with self.app.test_request_context(f"/api/snapshots/{name}/archive", method="GET"):
                    self.assertEqual(app_module.request.endpoint, "download_snapshot_archive")
                    self.assertFalse(app_module.request_uses_batfish())


if __name__ == "__main__":
    unittest.main()
