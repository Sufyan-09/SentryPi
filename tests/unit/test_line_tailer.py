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
