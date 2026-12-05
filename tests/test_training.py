import io
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from app import train


class TrainingDownloadTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.original_data = train.DATA
        train.DATA = Path(self.temp_dir.name)

    def tearDown(self):
        train.DATA = self.original_data
        self.temp_dir.cleanup()

    def test_archive_download_is_written_to_cache(self):
        class Response(io.BytesIO):
            headers = {"Content-Length": "7"}

            def __enter__(self):
                return self

            def __exit__(self, *args):
                self.close()

        with patch.object(train.urllib.request, "urlopen", return_value=Response(b"archive")):
            path = train.get_archive("sample.tar.bz2")

        self.assertEqual(path.read_bytes(), b"archive")
        self.assertFalse(path.with_suffix(path.suffix + ".part").exists())

    def test_oversized_archive_is_rejected_and_partial_file_removed(self):
        class Response(io.BytesIO):
            headers = {}

            def __enter__(self):
                return self

            def __exit__(self, *args):
                self.close()

        with patch.object(train, "MAX_ARCHIVE_BYTES", 5):
            with patch.object(train.urllib.request, "urlopen", return_value=Response(b"123456")):
                with self.assertRaises(RuntimeError):
                    train.get_archive("oversized.tar.bz2")

        self.assertFalse((train.DATA / "oversized.tar.bz2").exists())
        self.assertFalse((train.DATA / "oversized.tar.bz2.part").exists())

    def test_empty_archive_download_is_rejected(self):
        class Response(io.BytesIO):
            headers = {"Content-Length": "0"}

            def __enter__(self):
                return self

            def __exit__(self, *args):
                self.close()

        with patch.object(train.urllib.request, "urlopen", return_value=Response(b"")):
            with self.assertRaisesRegex(RuntimeError, "empty"):
                train.get_archive("empty.tar.bz2")


if __name__ == "__main__":
    unittest.main()
