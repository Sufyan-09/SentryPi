"""LineTailer / JsonLineTailer: the shared follower for logs written by other tools."""

from __future__ import annotations

import os

from sentrypi.services.capture.aggregator import JsonLineTailer, LineTailer


def test_partial_last_line_waits_for_the_rest(tmp_path):
    path = tmp_path / "x.log"
    path.write_bytes(b"one\ntw")
    tailer = LineTailer(path)
    assert tailer.poll_lines() == ["one"]
    assert tailer.poll_lines() == []
    with path.open("ab") as fh:
        fh.write(b"o\n")
    assert tailer.poll_lines() == ["two"]


def test_from_end_skips_existing_lines_and_reads_a_late_file_from_the_top(tmp_path):
    existing = tmp_path / "old.log"
    existing.write_text("old\n")
    tailer = LineTailer(existing, from_start=False)
    with existing.open("a") as fh:
        fh.write("new\n")
    assert tailer.poll_lines() == ["new"]

    late = tmp_path / "late.log"
    tailer = LineTailer(late, from_start=False)
    assert tailer.poll_lines() == []
    late.write_text("first\n")
    assert tailer.poll_lines() == ["first"]


def test_rotation_by_inode_even_when_the_new_file_is_larger(tmp_path):
    path = tmp_path / "x.log"
    path.write_text("a\n")
    tailer = LineTailer(path)
    assert tailer.poll_lines() == ["a"]
    os.rename(path, tmp_path / "x.log.1")
    path.write_text("b\nc\nd\n")
    assert tailer.poll_lines() == ["b", "c", "d"]


def test_truncation_restarts_at_the_top(tmp_path):
    path = tmp_path / "x.log"
    path.write_text("aaaa\nbbbb\n")
    tailer = LineTailer(path)
    assert len(tailer.poll_lines()) == 2
    with path.open("r+") as fh:
        fh.truncate(0)
    path.write_text("c\n")
    assert tailer.poll_lines() == ["c"]


def test_crlf_and_invalid_utf8_do_not_shift_the_position(tmp_path):
    path = tmp_path / "x.log"
    path.write_bytes(b"caf\xe9\r\nnext\r\n")
    tailer = LineTailer(path)
    assert tailer.poll_lines() == ["caf�", "next"]
    assert tailer.position == path.stat().st_size
    with path.open("ab") as fh:
        fh.write(b"third\n")
    assert tailer.poll_lines() == ["third"]


def test_an_over_long_line_is_skipped_not_retried_forever(tmp_path):
    path = tmp_path / "x.log"
    path.write_bytes(b"x" * 64)
    tailer = LineTailer(path)
    tailer.max_read = 16
    for _ in range(4):
        assert tailer.poll_lines() == []
    with path.open("ab") as fh:
        fh.write(b"\nok\n")
    assert tailer.poll_lines()[-1] == "ok"


def test_json_tailer_counts_non_objects_as_malformed(tmp_path):
    path = tmp_path / "x.json"
    path.write_text('{"a": 1}\nnot json\n[1, 2]\n\n{"b": 2}\n')
    tailer = JsonLineTailer(path)
    assert tailer.poll() == [{"a": 1}, {"b": 2}]
    assert tailer.malformed == 2


# --------------------------------------------------------------------------- saved place
class DictStore:
    """In-memory stand-in for SettingsRepo."""

    def __init__(self):
        self.data: dict = {}

    def get(self, key, default=None):
        return self.data.get(key, default)

    def set(self, key, value):
        self.data[key] = value


def test_restart_resumes_where_it_stopped(tmp_path):
    """Lines written while nothing followed the file are read once after a restart."""
    path = tmp_path / "alert.json"
    path.write_text("history\n")
    store = DictStore()
    first = LineTailer(path, from_start=False, checkpoints=store, checkpoint_key="k")
    with path.open("a") as fh:
        fh.write("seen\n")
    assert first.poll_lines() == ["seen"]
    with path.open("a") as fh:  # written while SentryPi is stopped
        fh.write("while-down-1\nwhile-down-2\n")
    second = LineTailer(path, from_start=False, checkpoints=store, checkpoint_key="k")
    assert second.resumed
    assert second.poll_lines() == ["while-down-1", "while-down-2"]
    assert second.poll_lines() == []


def test_first_start_without_a_saved_place_skips_history(tmp_path):
    path = tmp_path / "alert.json"
    path.write_text("history\n")
    tailer = LineTailer(path, from_start=False, checkpoints=DictStore(), checkpoint_key="k")
    assert not tailer.resumed
    assert tailer.poll_lines() == []


def test_a_stale_saved_place_is_ignored(tmp_path):
    path = tmp_path / "alert.json"
    path.write_text("old\n")
    store = DictStore()
    store.set("k", {"inode": path.stat().st_ino, "position": 0, "saved_at": 0.0})
    tailer = LineTailer(path, from_start=False, checkpoints=store, checkpoint_key="k")
    assert not tailer.resumed
    assert tailer.poll_lines() == []


def test_rotation_while_stopped_reads_the_old_tail_then_the_new_file(tmp_path):
    path = tmp_path / "alert.json"
    path.write_text("")
    store = DictStore()
    first = LineTailer(path, from_start=False, checkpoints=store, checkpoint_key="k")
    with path.open("a") as fh:
        fh.write("a\n")
    assert first.poll_lines() == ["a"]
    with path.open("a") as fh:
        fh.write("b\n")
    os.rename(path, tmp_path / "alert.json.1700000000")
    path.write_text("c\n")
    second = LineTailer(path, from_start=False, checkpoints=store, checkpoint_key="k")
    assert second.poll_lines() == ["b", "c"]


def test_lines_written_just_before_a_rotation_are_not_lost(tmp_path):
    """Regression: the rotated file's unread tail used to be skipped."""
    path = tmp_path / "pihole.log"
    path.write_text("")
    tailer = LineTailer(path)
    with path.open("a") as fh:
        fh.write("one\n")
    assert tailer.poll_lines() == ["one"]
    with path.open("a") as fh:
        fh.write("two\nthree-without-newline")
    os.rename(path, tmp_path / "pihole.log.1")
    path.write_text("four\n")
    assert tailer.poll_lines() == ["two", "three-without-newline", "four"]


def test_a_broken_store_never_stops_reading(tmp_path):
    class Broken:
        def get(self, key, default=None):
            raise RuntimeError("db locked")

        def set(self, key, value):
            raise RuntimeError("db locked")

    path = tmp_path / "x.log"
    path.write_text("")
    tailer = LineTailer(path, from_start=False, checkpoints=Broken(), checkpoint_key="k")
    with path.open("a") as fh:
        fh.write("still read\n")
    assert tailer.poll_lines() == ["still read"]
