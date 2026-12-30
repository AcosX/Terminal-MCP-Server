import asyncio
import os
import signal
import sys
import tempfile
import textwrap
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch

import server


class OutputTests(unittest.IsolatedAsyncioTestCase):
    async def test_limit_applies_during_every_read(self):
        output = server._Output()
        chunks = iter([b"ab", b"cdef", b"g" * 65536, b""])

        async def read(size):
            self.assertGreater(size, 0)
            self.assertLessEqual(len(output.data), 4)
            return next(chunks)

        stream = asyncio.StreamReader()
        with patch.object(stream, "read", read), patch.object(server, "MAX_OUTPUT_BYTES", 4):
            await output.drain(stream)
            self.assertEqual(output.result(), ("abcd", True))
            self.assertEqual(output.total, 65542)

    async def test_utf8_boundaries_and_malformed_input(self):
        for data, limit, expected, truncated in [
            ("a中".encode(), 4, "a中", False),
            ("a中".encode(), 3, "a", True),
            ("a中b".encode(), 4, "a中", True),
            ("😀".encode(), 1, "", True),
            (b"x", 0, "", True),
            (b"\xff", 3, "\ufffd", False),
            (b"a\xff", 2, "a", True),
        ]:
            with self.subTest(data=data, limit=limit), patch.object(server, "MAX_OUTPUT_BYTES", limit):
                stream = asyncio.StreamReader()
                stream.feed_data(data)
                stream.feed_eof()
                output = server._Output()
                await output.drain(stream)
                self.assertEqual(output.result(), (expected, truncated))
                self.assertEqual(output.total, len(data))


@unittest.skipUnless(os.name == "posix", "requires POSIX process groups")
class CommandTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.cwd = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.audit = stack.enter_context(patch.object(server, "_audit"))
        stack.enter_context(patch.object(server, "_validate_entra_claims", return_value={}))
        stack.enter_context(patch.object(server, "_safe_auth_audit", return_value={}))
        self.processes = []
        spawn = asyncio.create_subprocess_exec

        async def isolated_spawn(shell, option, command, **kwargs):
            # Exercise real pipes and process groups without loading a login profile.
            self.assertEqual((shell, option), ("/bin/bash", "-lc"))
            self.assertTrue(kwargs.get("start_new_session"))
            proc = await spawn(sys.executable, "-I", "-B", "-S", "-c", command, env={}, **kwargs)
            self.processes.append(proc)
            return proc

        stack.enter_context(patch.object(asyncio, "create_subprocess_exec", isolated_spawn))

    async def asyncTearDown(self):
        for proc in self.processes:
            try:
                os.killpg(proc.pid, 0)
            except ProcessLookupError:
                self.assertIsNotNone(proc.returncode)
            else:
                os.killpg(proc.pid, signal.SIGKILL)
                await asyncio.wait_for(proc.wait(), 2)
                self.fail("command left a process group running")

    async def execute(self, code, timeout=3):
        return await server.run_command(None, textwrap.dedent(code), str(self.cwd), timeout)

    async def test_drains_both_pipes_and_counts_discarded_bytes(self):
        with patch.object(server, "MAX_OUTPUT_BYTES", 4):
            result = await self.execute("""
                import sys
                sys.stdout.buffer.write(b'a' * 1048576)
                sys.stderr.buffer.write(b'b' * 524288)
                sys.exit(7)
            """)
        self.assertEqual((result.stdout, result.stderr), ("aaaa", "bbbb"))
        self.assertEqual(result.exit_code, 7)
        self.assertTrue(result.truncated)
        self.assertFalse(result.timed_out)
        record = self.audit.call_args.args[0]
        self.assertEqual((record["stdout_bytes"], record["stderr_bytes"]), (1048576, 524288))

    async def test_timeout_keeps_early_output_and_audit_counts(self):
        with patch.object(server, "MAX_OUTPUT_BYTES", 4):
            result = await self.execute("""
                import os, time
                os.write(1, b'abcdef')
                os.write(2, b'ok')
                time.sleep(10)
            """, timeout=1)
        self.assertTrue(result.timed_out)
        self.assertTrue(result.truncated)
        self.assertEqual(result.exit_code, -signal.SIGTERM)
        self.assertEqual((result.stdout, result.stderr), ("abcd", "ok"))
        record = self.audit.call_args.args[0]
        self.assertTrue(record["timed_out"])
        self.assertEqual((record["stdout_bytes"], record["stderr_bytes"]), (6, 2))

    async def test_cancellation_terminates_group_and_escalates(self):
        task = asyncio.create_task(self.execute("""
            import signal, subprocess, sys, time
            args = [sys.executable, '-I', '-S', '-c', 'import time; time.sleep(10)']
            child = subprocess.Popen(args, env={})
            def on_term(*args):
                status = child.wait(timeout=1)
                with open('rc', 'w') as f:
                    f.write(str(status))
            signal.signal(signal.SIGTERM, on_term)
            open('go', 'w').close()
            time.sleep(10)
        """))

        async def wait_for_file(name):
            while not (self.cwd / name).exists():
                await asyncio.sleep(0.01)

        try:
            await asyncio.wait_for(wait_for_file("go"), 2)
            task.cancel()
            await asyncio.wait_for(wait_for_file("rc"), 2)
            # Cancel again during the TERM grace period.
            task.cancel()
            await asyncio.sleep(0)
        finally:
            task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await asyncio.wait_for(task, 2)
        self.assertEqual(int((self.cwd / "rc").read_text()), -signal.SIGTERM)
        self.assertEqual(self.processes[0].returncode, -signal.SIGKILL)

    async def test_cancellation_during_launch(self):
        spawn = asyncio.create_subprocess_exec
        launched = asyncio.Event()
        release = asyncio.Event()

        async def delayed_spawn(*args, **kwargs):
            proc = await spawn(*args, **kwargs)
            launched.set()
            await release.wait()
            return proc

        with patch.object(asyncio, "create_subprocess_exec", delayed_spawn):
            task = asyncio.create_task(self.execute("import time; time.sleep(10)"))
            try:
                await asyncio.wait_for(launched.wait(), 2)
            finally:
                task.cancel()
                release.set()
                with self.assertRaises(asyncio.CancelledError):
                    await asyncio.wait_for(task, 2)

    async def test_reader_error_stops_process_and_propagates(self):
        with patch.object(server._Output, "drain", side_effect=OSError("io")):
            with self.assertRaisesRegex(OSError, "io"):
                await self.execute("import time; time.sleep(10)")

    async def test_cleanup_bounds_wait_for_stalled_readers(self):
        readers = []

        async def stalled(output, stream):
            readers.append(asyncio.current_task())
            await asyncio.Event().wait()

        with patch.object(server._Output, "drain", stalled):
            result = await asyncio.wait_for(self.execute("pass", timeout=1), 4)
        self.assertTrue(result.timed_out)
        self.assertEqual(len(readers), 2)
        self.assertTrue(all(task.cancelled() for task in readers))


if __name__ == "__main__":
    unittest.main()
