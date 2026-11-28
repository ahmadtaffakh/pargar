import tempfile
import unittest
import uuid
from pathlib import Path
from unittest.mock import patch

from exchange_folder import (
    atomic_write,
    discover_requests,
    read_stable,
    reject,
    request_name,
)


class ExchangeFolderTest(unittest.TestCase):
    def test_atomic_write_leaves_only_final_file(self):
        with tempfile.TemporaryDirectory() as folder:
            name = request_name(str(uuid.uuid4()))
            digest = atomic_write(folder, name, b"complete")
            self.assertEqual((Path(folder) / name).read_bytes(), b"complete")
            self.assertFalse((Path(folder) / (name + ".tmp")).exists())
            self.assertEqual(len(digest), 64)

    def test_tmp_nested_and_unrelated_files_are_ignored(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            name = request_name(str(uuid.uuid4()))
            (root / (name + ".tmp")).write_bytes(b"partial")
            (root / "other.req").write_bytes(b"other")
            nested = root / "nested"
            nested.mkdir()
            (nested / name).write_bytes(b"nested")
            self.assertEqual(discover_requests(root), [])

    def test_final_file_is_not_overwritten(self):
        with tempfile.TemporaryDirectory() as folder:
            name = request_name(str(uuid.uuid4()))
            atomic_write(folder, name, b"first")
            with self.assertRaises(FileExistsError):
                atomic_write(folder, name, b"second")
            self.assertEqual((Path(folder) / name).read_bytes(), b"first")

    def test_rejected_file_is_renamed_not_deleted(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / request_name(str(uuid.uuid4()))
            path.write_bytes(b"bad")
            rejected = reject(path)
            self.assertTrue(rejected.exists())
            self.assertFalse(path.exists())

    def test_unavailable_folder_fails_closed(self):
        with tempfile.TemporaryDirectory() as folder:
            missing = Path(folder) / "missing"
            with self.assertRaises(OSError):
                discover_requests(missing)

    def test_access_error_is_not_treated_as_empty_folder(self):
        with tempfile.TemporaryDirectory() as folder:
            with patch.object(Path, "iterdir", side_effect=PermissionError("denied")):
                with self.assertRaises(PermissionError):
                    discover_requests(folder)


if __name__ == "__main__":
    unittest.main()
