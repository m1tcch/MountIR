"""Container attach timeouts: configurable, contained, and cleaned up.

A ``qemu-nbd --connect`` against an image on slow or blocking storage used to
raise TimeoutExpired straight out of the mount loop: the run aborted ("Unexpected
error"), later images in the batch were never tried, the mount directory was
left behind, and the qemu-nbd daemon the timeout did not kill kept running
untracked with the evidence file open.
"""

import logging
import os
import signal
import subprocess
from argparse import Namespace
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

import mountir
import utils
from detector import ImageType
from utils import (
    DEFAULT_ATTACH_TIMEOUT, NbdAttachTimeout, attach_timeout, nbd_attach,
    nbd_connect, parse_timeout_seconds, processes_with_argv,
    readonly_nbd_connections, run_fuse_mount, set_attach_timeout,
    stop_processes_with_argv,
)

IMAGE = Path("/cases/uploads/Virtual Hard Disks/srv_C.vhdx")
CMD = ["qemu-nbd", "--connect=/dev/nbd0", "--read-only", "--format", "vhdx",
       str(IMAGE)]


def _fake_proc(root: Path, procs: dict) -> Path:
    """Build a /proc lookalike: {pid: argv list, or None for a zombie}."""
    for pid, argv in procs.items():
        d = root / str(pid)
        d.mkdir(parents=True)
        data = b"" if argv is None else b"\0".join(
            os.fsencode(a) for a in argv) + b"\0"
        (d / "cmdline").write_bytes(data)
    (root / "self").mkdir(exist_ok=True)  # non-numeric entries are ignored
    return root


def _timeout(*_a, **_k):
    raise subprocess.TimeoutExpired(CMD, 300)


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
class TestParseTimeoutSeconds:
    @pytest.mark.parametrize("text,value", [("1", 1), ("900", 900),
                                            (" 3600 ", 3600), (1200, 1200)])
    def test_accepts_whole_seconds(self, text, value):
        assert parse_timeout_seconds(text) == value

    @pytest.mark.parametrize("text", ["0", "-5", "1.5", "abc", "", "1e3",
                                      str(utils.MAX_ATTACH_TIMEOUT + 1), True])
    def test_rejects_everything_else(self, text):
        with pytest.raises(ValueError):
            parse_timeout_seconds(text)


class TestAttachTimeout:
    def test_default(self):
        assert attach_timeout() == DEFAULT_ATTACH_TIMEOUT == 300

    def test_environment(self, monkeypatch):
        monkeypatch.setenv("MOUNTIR_ATTACH_TIMEOUT", "1800")
        assert attach_timeout() == 1800

    def test_invalid_environment_falls_back_with_warning(self, monkeypatch, caplog):
        monkeypatch.setenv("MOUNTIR_ATTACH_TIMEOUT", "forever")
        with caplog.at_level(logging.WARNING, logger="MountIR"):
            assert attach_timeout() == DEFAULT_ATTACH_TIMEOUT
        assert "MOUNTIR_ATTACH_TIMEOUT" in caplog.text

    def test_flag_beats_environment(self, monkeypatch):
        monkeypatch.setenv("MOUNTIR_ATTACH_TIMEOUT", "1800")
        set_attach_timeout(60)
        assert attach_timeout() == 60
        set_attach_timeout(None)
        assert attach_timeout() == 1800


class TestCli:
    def test_flag_parses(self):
        args = mountir.build_parser().parse_args(
            ["mount", "--attach-timeout", "1800", "/e/a.vhdx"])
        assert args.attach_timeout == 1800

    def test_flag_defaults_to_unset(self):
        args = mountir.build_parser().parse_args(["mount", "/e/a.vhdx"])
        assert args.attach_timeout is None

    @pytest.mark.parametrize("bad", ["0", "-1", "ten", "2.5"])
    def test_flag_rejects_bad_values(self, bad):
        with pytest.raises(SystemExit):
            mountir.build_parser().parse_args(
                ["mount", "--attach-timeout", bad, "/e/a.vhdx"])

    def test_json_input(self, tmp_path):
        req = tmp_path / "req.json"
        req.write_text('{"image_path": ["/e/a.vhdx"], '
                       '"mount_options": {"attach_timeout": 900}}')
        args = Namespace(json_input=str(req), image_path=[], case_id="",
                         mount_base="/mnt/mountir", no_partitions=False,
                         attach_timeout=None)
        mountir._apply_json_input(args)
        assert args.attach_timeout == 900

    def test_json_input_rejects_bad_value(self, tmp_path):
        req = tmp_path / "req.json"
        req.write_text('{"mount_options": {"attach_timeout": "soon"}}')
        args = Namespace(json_input=str(req), attach_timeout=None)
        with pytest.raises(ValueError, match="attach_timeout"):
            mountir._apply_json_input(args)


# ---------------------------------------------------------------------------
# Finding and stopping the daemon a timeout leaves behind
# ---------------------------------------------------------------------------
class TestProcessesWithArgv:
    def test_exact_command_line_only(self, tmp_path):
        proc = _fake_proc(tmp_path, {
            101: CMD,                                    # ours
            102: CMD[:-1] + ["/other/disk.vhdx"],        # another image
            103: ["qemu-nbd", "--connect=/dev/nbd1"],    # another device
            104: None,                                   # zombie: no cmdline
            105: CMD + ["--extra"],                      # superset
        })
        assert processes_with_argv(CMD, proc_root=proc) == [101]

    def test_paths_with_spaces_match(self, tmp_path):
        proc = _fake_proc(tmp_path, {7: CMD})
        assert "Virtual Hard Disks" in CMD[-1]
        assert processes_with_argv(CMD, proc_root=proc) == [7]

    def test_never_matches_itself(self, tmp_path):
        proc = _fake_proc(tmp_path, {os.getpid(): CMD})
        assert processes_with_argv(CMD, proc_root=proc) == []

    def test_unreadable_proc(self, tmp_path):
        assert processes_with_argv(CMD, proc_root=tmp_path / "missing") == []


class TestStopProcessesWithArgv:
    def test_sigterm_suffices(self):
        alive = {42}

        def kill(pid, sig):
            alive.discard(pid)

        with patch("utils.processes_with_argv", side_effect=lambda *a: sorted(alive)), \
             patch("utils.os.kill", side_effect=kill) as k:
            assert stop_processes_with_argv(CMD, grace=0, wait=0) == ([42], [])
        k.assert_called_once_with(42, signal.SIGTERM)

    def test_escalates_to_sigkill(self):
        alive = {42}

        def kill(pid, sig):
            if sig == signal.SIGKILL:
                alive.discard(pid)

        with patch("utils.processes_with_argv", side_effect=lambda *a: sorted(alive)), \
             patch("utils.os.kill", side_effect=kill) as k:
            assert stop_processes_with_argv(CMD, grace=0, wait=0) == ([42], [])
        assert [c.args for c in k.call_args_list] == [
            (42, signal.SIGTERM), (42, signal.SIGKILL)]

    def test_reports_survivors_blocked_in_io(self):
        with patch("utils.processes_with_argv", return_value=[42]), \
             patch("utils.os.kill"):
            assert stop_processes_with_argv(CMD, grace=0, wait=0) == ([42], [42])

    def test_nothing_to_stop(self):
        with patch("utils.processes_with_argv", return_value=[]), \
             patch("utils.os.kill") as k:
            assert stop_processes_with_argv(CMD) == ([], [])
        k.assert_not_called()

    def test_process_exiting_on_its_own_is_fine(self):
        with patch("utils.processes_with_argv", side_effect=[[42], [42], [], []]), \
             patch("utils.os.kill", side_effect=ProcessLookupError):
            assert stop_processes_with_argv(CMD, grace=0, wait=0) == ([42], [])


# ---------------------------------------------------------------------------
# nbd_connect / nbd_attach
# ---------------------------------------------------------------------------
class TestNbdConnectTimeout:
    def test_uses_the_configured_timeout(self):
        set_attach_timeout(1800)
        with patch("utils.run_command") as run, \
             patch("utils.time.sleep"):  # the post-connect readiness poll
            assert nbd_connect(IMAGE, "/dev/nbd0", format_hint="vhdx")
        assert run.call_args.kwargs["timeout"] == 1800
        assert run.call_args.args[0] == CMD

    def test_timeout_stops_daemon_and_releases_device(self):
        with patch("utils.run_command", side_effect=_timeout), \
             patch("utils.stop_processes_with_argv",
                   return_value=([4242], [])) as stop, \
             patch("utils.nbd_device_in_use", return_value=True), \
             patch("utils.nbd_disconnect") as disconnect:
            with pytest.raises(NbdAttachTimeout) as exc:
                nbd_connect(IMAGE, "/dev/nbd0", format_hint="vhdx")
        stop.assert_called_once_with(CMD)
        disconnect.assert_called_once_with("/dev/nbd0")
        assert exc.value.device == "/dev/nbd0"
        assert exc.value.timeout == 300
        assert exc.value.survivors == []
        assert "srv_C.vhdx" in str(exc.value)

    def test_leaves_a_device_alone_when_no_process_of_ours_was_found(self):
        """With our daemon gone, an attached device belongs to someone else."""
        with patch("utils.run_command", side_effect=_timeout), \
             patch("utils.stop_processes_with_argv", return_value=([], [])), \
             patch("utils.nbd_device_in_use", return_value=True), \
             patch("utils.nbd_disconnect") as disconnect:
            with pytest.raises(NbdAttachTimeout):
                nbd_connect(IMAGE, "/dev/nbd0", format_hint="vhdx")
        disconnect.assert_not_called()

    def test_survivors_are_reported(self):
        with patch("utils.run_command", side_effect=_timeout), \
             patch("utils.stop_processes_with_argv",
                   return_value=([4242], [4242])), \
             patch("utils.nbd_device_in_use", return_value=False):
            with pytest.raises(NbdAttachTimeout) as exc:
                nbd_connect(IMAGE, "/dev/nbd0", format_hint="vhdx")
        assert exc.value.survivors == [4242]

    def test_ordinary_failure_still_returns_false(self):
        err = subprocess.CalledProcessError(1, CMD)
        with patch("utils.run_command", side_effect=err):
            assert nbd_connect(IMAGE, "/dev/nbd0") is False


class TestNbdAttachTimeout:
    def _attach(self, connect):
        with patch("utils.ensure_nbd_module", return_value=True), \
             patch("utils.free_nbd_devices",
                   return_value=["/dev/nbd0", "/dev/nbd1"]), \
             patch("utils.nbd_connect", side_effect=connect) as c:
            try:
                nbd_attach(IMAGE, format_hint="vhdx")
            finally:
                self.calls = c.call_count

    def test_does_not_retry_on_other_devices(self, caplog):
        err = NbdAttachTimeout(IMAGE, "/dev/nbd0", 300)
        with caplog.at_level(logging.ERROR, logger="MountIR"):
            with pytest.raises(NbdAttachTimeout):
                self._attach(err)
        assert self.calls == 1

    def test_explains_cause_and_remedy(self, caplog):
        err = NbdAttachTimeout(IMAGE, "/dev/nbd0", 300, survivors=[4242])
        with caplog.at_level(logging.ERROR, logger="MountIR"):
            with pytest.raises(NbdAttachTimeout):
                self._attach(err)
        text = caplog.text
        assert "Timed out after 300s attaching srv_C.vhdx to /dev/nbd0" in text
        # Copy-pasteable even though the path has spaces.
        assert "findmnt -T '/cases/uploads/Virtual Hard Disks/srv_C.vhdx'" in text
        assert "--attach-timeout" in text and "MOUNTIR_ATTACH_TIMEOUT" in text
        assert "PID 4242" in text


class TestRunFuseMountTimeout:
    def test_timeout_is_not_retried(self):
        with patch("utils.run_command", side_effect=_timeout) as run:
            with pytest.raises(subprocess.TimeoutExpired):
                run_fuse_mount(["ewfmount", "/e/a.E01", "/mnt/x"],
                               utils.FUSE_ACCESS_OPTS_LIBYAL)
        assert run.call_count == 1

    def test_uses_the_configured_timeout(self):
        set_attach_timeout(900)
        with patch("utils.run_command") as run:
            run_fuse_mount(["ewfmount", "/e/a.E01", "/mnt/x"],
                           utils.FUSE_ACCESS_OPTS_LIBYAL)
        assert run.call_args.kwargs["timeout"] == 900


# ---------------------------------------------------------------------------
# Orchestration: one image's timeout is that image's failure only
# ---------------------------------------------------------------------------
def _args(tmp_path, **extra):
    base = dict(mount_base=str(tmp_path / "mnt"), case_id="", force=False,
                no_partitions=False, json=False, json_input=None,
                attach_timeout=None)
    base.update(extra)
    return Namespace(**base)


class TestMountOneImage:
    def _run(self, tmp_path, mount_side_effect):
        image = tmp_path / "srv_C.vhdx"
        image.write_bytes(b"")
        handler = MagicMock()
        handler.check_tools.return_value = {"usable": True}
        handler.mount.side_effect = mount_side_effect
        state = MagicMock()
        with patch("mountir.detect_image_type", return_value=ImageType.VHDX), \
             patch("mountir.get_handler", return_value=handler):
            outcome = mountir._mount_one_image(image, _args(tmp_path), state)
        return outcome, state

    def test_attach_timeout_fails_the_image_and_cleans_up(self, tmp_path):
        outcome, state = self._run(
            tmp_path, NbdAttachTimeout(Path("srv_C.vhdx"), "/dev/nbd0", 300))
        assert outcome is None
        state.add_mount.assert_not_called()
        assert list((tmp_path / "mnt").iterdir()) == []  # no half-built tree

    def test_unexpected_handler_error_fails_the_image_and_cleans_up(self, tmp_path):
        outcome, state = self._run(tmp_path, RuntimeError("boom"))
        assert outcome is None
        assert list((tmp_path / "mnt").iterdir()) == []


class TestBatchContinues:
    def test_later_images_still_mount(self, tmp_path):
        mounted = MagicMock()
        with patch("mountir.check_root", return_value=True), \
             patch("mountir._collect_images",
                   return_value=[Path("/e/a.vhdx"), Path("/e/b.vhdx")]), \
             patch("mountir.StateManager"), \
             patch("mountir._mount_one_image",
                   side_effect=[RuntimeError("boom"), (mounted, [])]) as one:
            mountir.cmd_mount(_args(tmp_path))  # no SystemExit: one succeeded
        assert one.call_count == 2

    def test_flag_sets_the_timeout_for_the_run(self, tmp_path):
        with patch("mountir.check_root", return_value=True), \
             patch("mountir._collect_images", return_value=[Path("/e/a.vhdx")]), \
             patch("mountir.StateManager"), \
             patch("mountir._mount_one_image", return_value=(MagicMock(), [])):
            mountir.cmd_mount(_args(tmp_path, attach_timeout=1800))
        assert attach_timeout() == 1800


# ---------------------------------------------------------------------------
# mountir clean: report what an old timeout left behind
# ---------------------------------------------------------------------------
class TestReadonlyNbdConnections:
    def test_lists_readonly_connects(self, tmp_path):
        proc = _fake_proc(tmp_path, {
            11: CMD,
            12: ["/usr/bin/qemu-nbd", "--connect=/dev/nbd3", "--read-only",
                 "/e/b.qcow2"],
            13: ["qemu-nbd", "--connect=/dev/nbd4", "/e/rw.qcow2"],  # writable
            14: ["qemu-nbd", "--disconnect", "/dev/nbd5"],
            15: ["python3", "--connect=/dev/nbd6", "--read-only", "x"],
        })
        assert readonly_nbd_connections(proc_root=proc) == [
            (11, "/dev/nbd0", str(IMAGE)),
            (12, "/dev/nbd3", "/e/b.qcow2"),
        ]


class TestCleanReportsUntrackedNbd:
    def _state(self, *devices):
        state = MagicMock()
        state.load.return_value.mounted_images = [
            Namespace(block_device=d) for d in devices]
        return state

    def test_reports_only_untracked(self, caplog):
        conns = [(11, "/dev/nbd0", str(IMAGE)), (12, "/dev/nbd1", "/e/b.vhdx")]
        with patch("mountir.readonly_nbd_connections", return_value=conns), \
             caplog.at_level(logging.WARNING, logger="MountIR"):
            assert mountir._report_untracked_nbd(self._state("/dev/nbd1", "")) == 1
        assert "PID 11 (attaching %s to /dev/nbd0)" % IMAGE in caplog.text
        assert "sudo kill 11; sudo qemu-nbd --disconnect /dev/nbd0" in caplog.text
        assert "/dev/nbd1" not in caplog.text

    def test_parent_and_forked_child_reported_once(self, caplog):
        conns = [(11, "/dev/nbd0", str(IMAGE)), (12, "/dev/nbd0", str(IMAGE))]
        with patch("mountir.readonly_nbd_connections", return_value=conns), \
             caplog.at_level(logging.WARNING, logger="MountIR"):
            assert mountir._report_untracked_nbd(self._state()) == 1
        assert "PID 11,12" in caplog.text
        assert "sudo kill 11 12; sudo qemu-nbd --disconnect /dev/nbd0" in caplog.text

    def test_never_signals_anything(self):
        conns = [(11, "/dev/nbd0", str(IMAGE))]
        with patch("mountir.readonly_nbd_connections", return_value=conns), \
             patch("os.kill") as kill, \
             patch("mountir.run_command") as run:
            mountir._report_untracked_nbd(self._state())
        kill.assert_not_called()
        run.assert_not_called()

    def test_clean_reports_even_without_a_mount_base(self, tmp_path):
        args = Namespace(mount_base=str(tmp_path / "a" / "missing"), force=False)
        with patch("mountir.check_root", return_value=True), \
             patch("mountir.StateManager"), \
             patch("mountir._report_untracked_nbd") as report:
            mountir.cmd_clean(args)
        report.assert_called_once()
