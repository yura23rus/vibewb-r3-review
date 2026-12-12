"""Real PostgreSQL concurrency experiment, on a fresh Unix-socket-only cluster."""

import os
import pathlib
import shutil
import subprocess
import tempfile
import time
import unittest

BIN = pathlib.Path('/usr/lib/postgresql/16/bin')
SCRATCH = pathlib.Path(tempfile.gettempdir())
SQL = pathlib.Path(__file__).with_name('section6b_fence_disposable.sql')


class FenceExperiment(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # No network interfaces besides a disabled loopback; do not rely on
        # access to /proc/1/ns/net (often denied inside a user namespace).
        import fcntl, socket, struct

        if [name for _, name in socket.if_nameindex()] != ['lo']:
            raise unittest.SkipTest('network namespace must contain only loopback')
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            flags = struct.unpack('16sH14x', fcntl.ioctl(probe, 0x8913, struct.pack('16sH14x', b'lo', 0)))[
                1
            ]
        if flags & 1:
            raise unittest.SkipTest('network loopback must be down')
        if not all((BIN / n).is_file() for n in ('initdb', 'pg_ctl', 'psql')):
            raise unittest.SkipTest('PostgreSQL 16 binaries unavailable')
        cls.root = pathlib.Path(tempfile.mkdtemp(prefix='section6b-pg-', dir=SCRATCH))
        cls.data, cls.sock = cls.root / 'data', cls.root / 'socket'
        cls.sock.mkdir(mode=0o700)
        cls.env = {
            'HOME': str(cls.root),
            'PATH': '/usr/bin:/bin',
            'LC_ALL': 'C',
            'PGHOST': str(cls.sock),
            'PGPORT': '55432',
            'PGUSER': os.environ['USER'],
            'PGDATABASE': 'postgres',
            'PGSSLMODE': 'disable',
            'PGAPPNAME': 'section6b-test',
        }
        cls.started = False
        try:
            cls.cmd([str(BIN / 'initdb'), '-D', str(cls.data), '--auth=trust', '--no-instructions'])
            cls.cmd(
                [
                    str(BIN / 'pg_ctl'),
                    '-D',
                    str(cls.data),
                    '-l',
                    str(cls.root / 'postgres.log'),
                    '-o',
                    "-c listen_addresses='' -c unix_socket_directories=" + str(cls.sock) + ' -c port=55432',
                    '-w',
                    'start',
                ]
            )
            cls.started = True
            cls.cmd(cls.psql_cmd() + ['-f', str(SQL)])
        except BaseException:
            cls.tearDownClass()
            raise

    @classmethod
    def cmd(cls, args):
        return subprocess.run(args, env=cls.env, text=True, capture_output=True, timeout=30, check=True)

    @classmethod
    def psql_cmd(cls):
        return [str(BIN / 'psql'), '-X', '-qAt', '-v', 'ON_ERROR_STOP=1']

    @classmethod
    def sql(cls, statement, success=True):
        p = subprocess.run(
            cls.psql_cmd() + ['-c', statement], env=cls.env, text=True, capture_output=True, timeout=15
        )
        if success and p.returncode:
            raise AssertionError(p.stderr)
        if not success and not p.returncode:
            raise AssertionError('unexpected SQL success: ' + statement)
        return p.stdout.strip() if success else p.stderr

    @classmethod
    def tearDownClass(cls):
        if getattr(cls, 'started', False):
            cls.cmd([str(BIN / 'pg_ctl'), '-D', str(cls.data), '-m', 'immediate', '-w', 'stop'])
        if hasattr(cls, 'root'):
            shutil.rmtree(cls.root)

    def test_journal_and_role_contract(self):
        writer = 'SET ROLE lab_writer; '
        reader = 'SET ROLE lab_reader; '
        controller = 'SET ROLE lab_controller; '
        self.sql(writer + "SELECT fence_lab.append_journal('before')")
        self.assertEqual(self.sql(reader + 'SELECT payload FROM fence_lab.journal'), 'before')
        for statement in (
            'SELECT * FROM fence_lab.journal FOR UPDATE',
            "SELECT fence_lab.append_journal('not admitted')",
        ):
            self.assertIn('permission denied', self.sql(reader + statement, False))
        token = int(self.sql(controller + "SELECT fence_lab.acquire('fixture', interval '15 seconds')"))
        held = controller + f"SELECT fence_lab.held('fixture', {token})"
        self.assertEqual(self.sql(held), 't')
        for method in ('write_data', 'append_journal'):
            self.assertIn(
                'cold lease active', self.sql(writer + f"SELECT fence_lab.{method}('pending')", False)
            )
        self.sql(controller + f"SELECT fence_lab.release('fixture', {token})")
        self.assertEqual(self.sql(held), 'f')
        self.sql(writer + "SELECT fence_lab.append_journal('after')")
        self.assertEqual(
            self.sql(reader + 'SELECT payload FROM fence_lab.journal ORDER BY observed_epoch'),
            'before\nafter',
        )

    def test_real_concurrency_and_stale_tokens(self):
        self.assertEqual(self.sql('SHOW listen_addresses'), '')
        # Hold a real writer transaction open; acquisition must wait on its row lock.
        writer = subprocess.Popen(
            self.psql_cmd()
            + [
                '-c',
                "BEGIN; SET ROLE lab_writer; SELECT fence_lab.write_data('first'); SELECT pg_sleep(3); COMMIT",
            ],
            env={**self.env, 'PGAPPNAME': 'section6b-writer'},
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        writer2 = subprocess.Popen(
            self.psql_cmd()
            + [
                '-c',
                "BEGIN; SET ROLE lab_writer; SELECT fence_lab.write_data('second'); SELECT pg_sleep(3); COMMIT",
            ],
            env={**self.env, 'PGAPPNAME': 'section6b-writer'},
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        contender = None
        try:
            self.wait_for(
                "SELECT count(*) FROM pg_stat_activity WHERE application_name='section6b-writer' AND wait_event='PgSleep'",
                '2',
            )
            contender = subprocess.Popen(
                self.psql_cmd() + ['-c', "SELECT fence_lab.acquire('owner-a', interval '15 seconds')"],
                env={**self.env, 'PGAPPNAME': 'section6b-contender'},
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            self.wait_for(
                "SELECT count(*) FROM pg_stat_activity WHERE application_name='section6b-contender' AND wait_event_type='Lock'",
                '1',
            )
            self.assertIsNone(contender.poll(), 'acquire did not wait for writer commit')
            out, err = writer.communicate(timeout=10)
            self.assertEqual(writer.returncode, 0, err)
            out, err = writer2.communicate(timeout=10)
            self.assertEqual(writer2.returncode, 0, err)
            out, err = contender.communicate(timeout=10)
            self.assertEqual(contender.returncode, 0, err)
            token = int(out.strip())
            self.assertIn('cold lease active', self.sql("SELECT fence_lab.write_data('blocked')", False))
            self.assertIn(
                'lease busy', self.sql("SELECT fence_lab.acquire('owner-b', interval '2 seconds')", False)
            )
            self.sql(f"SELECT fence_lab.renew('owner-a', {token}, interval '0.5 seconds')")
            time.sleep(0.8)
            self.assertIn(
                'stale lease',
                self.sql(f"SELECT fence_lab.renew('owner-a', {token}, interval '2 seconds')", False),
            )
            self.assertEqual(self.sql(f"SELECT fence_lab.held('owner-a', {token})"), 'f')
            token2 = int(self.sql("SELECT fence_lab.acquire('owner-b', interval '10 seconds')"))
            self.assertGreater(token2, token)
            self.assertIn('stale lease', self.sql(f"SELECT fence_lab.release('owner-a', {token})", False))
            self.sql(f"SELECT fence_lab.release('owner-b', {token2})")
            self.sql("SELECT fence_lab.write_data('after')")
            self.assertEqual(
                self.sql("SELECT string_agg(payload, ',' ORDER BY payload) FROM fence_lab.writes"),
                'after,first,second',
            )
            self.assertEqual(
                self.sql("SELECT observed_epoch FROM fence_lab.writes WHERE payload='after'"), str(token2)
            )
        finally:
            for process in (writer, writer2, contender):
                if process is not None and process.poll() is None:
                    process.kill()
                    process.communicate()

    def wait_for(self, query, expected):
        end = time.monotonic() + 2.5
        while time.monotonic() < end:
            if self.sql(query) == expected:
                return
            time.sleep(0.03)
        self.fail('condition not observed: ' + query)


if __name__ == '__main__':
    unittest.main(verbosity=2)