"""Tests for scripts/fwscope-pull.py. Run: python -m unittest discover -s tests -p "test_*.py" """
import datetime as dt
import importlib.util
import io
import json
import os
import pathlib
import shutil
import subprocess
import tempfile
import time
import unittest

HERE = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('fwscope_pull', HERE.parent / 'scripts' / 'fwscope-pull.py')
pull = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pull)


class Names(unittest.TestCase):
    def test_safe(self):
        self.assertEqual(pull.safe('web 1/../x'), 'web_1_.._x')
        self.assertEqual(pull.safe('192.168.1.1'), '192.168.1.1')

    def test_ssh_targets(self):
        self.assertEqual(pull.host_of('root@192.0.2.1'), '192.0.2.1')
        self.assertEqual(pull.host_of('web1'), 'web1')
        for bad in ['-oProxyCommand=touch x', 'a b', 'host;rm -rf /', '$(id)@x', '']:
            with self.assertRaises(SystemExit, msg=bad):
                pull.host_of(bad)


class LinuxDiscovery(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.root)

    def touch(self, rel, age_days=0, data=b'x\n'):
        p = os.path.join(self.root, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, 'wb') as fh:
            fh.write(data)
        t = time.time() - age_days * 86400
        os.utime(p, (t, t))
        return p

    def test_recent_files_rotations_and_error_logs(self):
        ufw = self.touch('var/log/ufw.log')
        ufw1 = self.touch('var/log/ufw.log.1', 2)
        self.touch('var/log/ufw.log.4.gz', 30)  # too old
        self.touch('var/log/syslog')  # skipped: ufw.log already has the kernel lines
        eve = self.touch('var/log/suricata/eve.json')
        f2b = self.touch('var/log/fail2ban.log')
        err = self.touch('var/log/apache2/error.log')
        files, errors = pull.find_linux_logs(7, root=self.root)
        n = lambda xs: sorted(os.path.normpath(x) for x in xs)
        self.assertEqual(n(files), n([ufw, ufw1, eve, f2b]))
        self.assertEqual(n(errors), n([err]))

    def test_syslog_when_nothing_better(self):
        sl = self.touch('var/log/syslog')
        files, _ = pull.find_linux_logs(7, root=self.root)
        self.assertEqual([os.path.normpath(f) for f in files], [os.path.normpath(sl)])

    def test_remote_script_is_valid_sh(self):
        sh = shutil.which('sh')
        if not sh:
            self.skipTest('no sh here')
        r = subprocess.run([sh, '-n', '-c', pull.remote_find_script(7)], capture_output=True)
        self.assertEqual(r.returncode, 0, r.stderr)


class RemoteSyslog(unittest.TestCase):
    """syslog is only pulled from a server when neither ufw.log nor kern.log is there (they'd hold the same lines)."""
    def run_script(self, names):
        sh = shutil.which('sh')
        if not sh:
            self.skipTest('no sh here')
        root = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, root)
        os.makedirs(os.path.join(root, 'var', 'log'))
        for n in names:
            with open(os.path.join(root, 'var', 'log', n), 'w') as fh:
                fh.write('x\n')
        script = pull.remote_find_script(7).replace('/var/log/', 'var/log/')
        r = subprocess.run([sh, '-c', script], capture_output=True, text=True, cwd=root)
        return sorted(os.path.basename(l) for l in r.stdout.split() if l != 'ERR')

    def test_kern_log_alone_is_enough(self):
        self.assertEqual(self.run_script(['kern.log', 'syslog']), ['kern.log'])

    def test_syslog_when_neither_is_there(self):
        self.assertEqual(self.run_script(['syslog', 'fail2ban.log']), ['fail2ban.log', 'syslog'])


class FileNames(unittest.TestCase):
    def test_same_name_in_two_folders(self):
        used = set()
        a = pull.local_name('web1', '/var/log/apache2/modsec_audit.log', used)
        b = pull.local_name('web1', '/var/log/nginx/modsec_audit.log', used)
        c = pull.local_name('web1', '/var/log/nginx/modsec_audit.log', used)
        self.assertEqual((a, b), ('web1-modsec_audit.log', 'web1-nginx-modsec_audit.log'))
        self.assertEqual(len({a, b, c}), 3)

    def test_names_a_remote_machine_reports_are_made_safe(self):
        for path in ['/var/log/x:evil', '/var/log/a?b*c', 'C:\\logs\\..\\..\\boot.ini', '/var/log/ ']:
            name = pull.local_name('fw', path, set())
            self.assertRegex(name, r'^fw-[A-Za-z0-9._-]+$', path)
            self.assertNotIn('..', name.replace('...', ''))


class Reporting(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, self.dir)
        self.out = io.StringIO()
        import contextlib
        cm = contextlib.redirect_stdout(self.out); cm.__enter__(); self.addCleanup(cm.__exit__, None, None, None)

    def file(self, name, data=b'line\n'):
        p = os.path.join(self.dir, name)
        with open(p, 'wb') as fh:
            fh.write(data)
        return p

    def test_exit_codes(self):
        rep = pull.Report(); rep.add(self.file('a.log'))
        self.assertEqual(rep.show(self.dir), 0)
        rep.fail('a.log may be incomplete')
        self.assertEqual(rep.show(self.dir), 2)       # some files, but not everything
        self.assertEqual(pull.Report().show(self.dir), 1)
        self.assertIn('incomplete', self.out.getvalue())

    def test_a_transfer_that_fails_is_not_passed_off_as_a_whole_log(self):
        real = pull.run_ssh
        self.addCleanup(setattr, pull, 'run_ssh', real)

        def cut_short(args, target, remote, dest, password=None):
            with open(dest, 'wb') as fh:
                fh.write(b'half a log')
            return 255
        pull.run_ssh = cut_short
        rep = pull.Report()
        pull.fetch(rep, None, 'root@192.0.2.1', 'cat /var/log/ufw.log', os.path.join(self.dir, 'fw-ufw.log'))
        self.assertTrue(rep.failed); self.assertEqual(len(rep.files), 1); self.assertIn('incomplete', rep.notes[0])
        rep = pull.Report()
        pull.fetch(rep, None, 'root@192.0.2.1', 'grep ...', os.path.join(self.dir, 'fw-errors.log'), must=False)
        self.assertFalse(rep.failed)                  # grep finding nothing is not a failure

    def test_cloud_tools_run_by_their_full_path(self):
        # on Windows aws and az are .cmd files: only the path `which` found will start
        tools = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, tools)
        if os.name == 'nt':
            with open(os.path.join(tools, 'faketool.cmd'), 'w') as fh:
                fh.write('@echo ran %1\n')
        else:
            with open(os.path.join(tools, 'faketool'), 'w') as fh:
                fh.write('#!/bin/sh\necho ran $1\n')
            os.chmod(os.path.join(tools, 'faketool'), 0o755)
        old = os.environ['PATH']
        os.environ['PATH'] = tools + os.pathsep + old
        self.addCleanup(os.environ.__setitem__, 'PATH', old)
        path = pull.need('faketool', '')
        self.assertTrue(os.path.isabs(path))
        r = subprocess.run([path, 'ok'], capture_output=True, text=True)
        self.assertEqual(r.stdout.strip(), 'ran ok')
        with self.assertRaises(SystemExit):
            pull.need('no-such-tool-here', 'hint')


class FakeCloudflare:
    """Answers GraphQL like Cloudflare: events in [since, until), oldest first, at most `limit`."""
    def __init__(self, events, errors=None):
        self.events, self.errors, self.calls = events, errors, 0

    def __call__(self, req, timeout=None):
        self.calls += 1
        v = json.loads(req.data.decode())['variables']
        assert req.headers['Authorization'] == 'Bearer t0ken'
        rows = [e for e in self.events if v['since'] <= e['datetime'] < v['until']][:v['limit']]
        body = {'errors': self.errors} if self.errors else {'data': {'viewer': {'zones': [{'firewallEventsAdaptive': rows}]}}}
        return io.BytesIO(json.dumps(body).encode())


def events(n, start, per_second):
    out = []
    for k in range(n):
        t = start + dt.timedelta(seconds=k // per_second)
        out.append({'rayName': f'r{k}', 'ruleId': 'x', 'datetime': t.strftime('%Y-%m-%dT%H:%M:%SZ'), 'clientIP': '203.0.113.1', 'action': 'block'})
    return out


class CloudflarePaging(unittest.TestCase):
    def test_walks_past_the_per_request_limit_without_gaps_or_repeats(self):
        start = dt.datetime(2026, 11, 1)
        evs = events(2500, start, per_second=7)  # several events share each second, also across page edges
        fake, got = FakeCloudflare(evs), []
        n = pull.cf_pull('t0ken', 'zone', start, start + dt.timedelta(days=2), got.append, window=dt.timedelta(hours=6), limit=1000, opener=fake)
        self.assertEqual(n, 2500)
        self.assertEqual(sorted(e['rayName'] for e in got), sorted(e['rayName'] for e in evs))
        self.assertGreater(fake.calls, 3)

    def test_a_second_with_more_events_than_one_request_holds(self):
        start = dt.datetime(2026, 11, 1)
        burst = start + dt.timedelta(seconds=5)
        evs = (events(4, start, per_second=1)
               + [{'rayName': f'b{k}', 'ruleId': 'x', 'datetime': burst.strftime('%Y-%m-%dT%H:%M:%SZ')} for k in range(25)]
               + events(7, start + dt.timedelta(hours=6), per_second=1))
        for k, e in enumerate(evs[-7:]):
            e['rayName'] = f'late{k}'
        got, warned = [], []
        pull.cf_pull('t0ken', 'zone', start, start + dt.timedelta(days=1), got.append, limit=10, opener=FakeCloudflare(evs), warn=warned.append)
        names = [e['rayName'] for e in got]
        self.assertEqual(len(names), len(set(names)))                              # nothing twice
        self.assertEqual([n for n in names if n.startswith('late')], [f'late{k}' for k in range(7)])  # the rest of the day is still there
        self.assertEqual(len([n for n in names if n.startswith('b')]), 10)         # the API's limit for one second
        self.assertEqual(len(warned), 1); self.assertIn('00:00:05', warned[0])     # and it says so

    def test_network_errors_are_retried_then_reported(self):
        import urllib.error
        calls, real_sleep = [], pull.time.sleep
        pull.time.sleep = lambda s: None
        self.addCleanup(setattr, pull.time, 'sleep', real_sleep)
        fake = FakeCloudflare(events(3, dt.datetime(2026, 11, 1), per_second=1))

        def flaky(req, timeout=None):
            calls.append(1)
            if len(calls) < 3:
                raise urllib.error.URLError('connection reset')
            return fake(req, timeout)
        self.assertEqual(len(pull.cf_post('t0ken', {'zone': 'z', 'since': '2026-11-01T00:00:00Z', 'until': '2026-11-02T00:00:00Z', 'limit': 10}, flaky)), 3)

        def dead(req, timeout=None):
            raise TimeoutError('timed out')
        with self.assertRaises(SystemExit) as cm:
            pull.cf_post('t0ken', {'zone': 'z', 'since': 'a', 'until': 'b', 'limit': 1}, dead, tries=2)
        self.assertIn('Cloudflare API', str(cm.exception)); self.assertNotIn('t0ken', str(cm.exception))

    def test_api_errors_are_reported(self):
        fake = FakeCloudflare([], errors=[{'message': 'zone not found'}])
        with self.assertRaises(SystemExit) as cm:
            pull.cf_pull('t0ken', 'zone', dt.datetime(2026, 11, 1), dt.datetime(2026, 11, 2), lambda r: None, opener=fake)
        self.assertIn('zone not found', str(cm.exception))


class CommandLine(unittest.TestCase):
    def test_days_must_be_positive(self):
        with self.assertRaises(SystemExit):
            pull.main(['local', '--days', '0'])

    def test_window_must_be_positive(self):
        with self.assertRaises(SystemExit) as cm:
            pull.main(['cloudflare', '--zone', 'a' * 32, '--window', '0'])
        self.assertIn('--window', str(cm.exception))

    def test_ssh_needs_a_target(self):
        with self.assertRaises(SystemExit):
            pull.main(['ssh'])


class GuiServer(unittest.TestCase):
    """The helper page: only this computer, only with the key, only the files a pull wrote."""
    def setUp(self):
        import http.client
        import http.server
        import threading
        self.http = http.client
        self.dir = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, self.dir)
        srv = http.server.ThreadingHTTPServer(('127.0.0.1', 0), None)
        self.port = srv.server_address[1]
        self.state = pull.GuiState('k3y_k3y_k3y', self.dir, None, self.port)
        srv.RequestHandlerClass = pull.make_handler(self.state)
        self.state.server = srv
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close); self.addCleanup(srv.shutdown)

    def req(self, method, path, body=None, cookie=True, host=None, headers=None, act=True, raw=None):
        c = self.http.HTTPConnection('127.0.0.1', self.port, timeout=10)
        h = {'Host': host or f'127.0.0.1:{self.port}'}
        if cookie:
            h['Cookie'] = f'{self.state.cname}={self.state.cookie}'
        if body is not None or raw is not None:
            h['Content-Type'] = 'application/json'
            body = raw if raw is not None else json.dumps(body)
            if act:
                h['X-Fwpull-Key'] = self.state.act
        h.update(headers or {})
        c.request(method, path, body=body, headers=h)
        r = c.getresponse()
        data = r.read()
        c.close()
        return r.status, dict(r.getheaders()), data

    def test_key_becomes_a_strict_cookie(self):
        st, h, _ = self.req('GET', '/?key=k3y_k3y_k3y', cookie=False)
        self.assertEqual(st, 303)
        self.assertIn('HttpOnly', h['Set-Cookie']); self.assertIn('SameSite=Strict', h['Set-Cookie'])
        self.assertIn(f'fwpull{self.port}=', h['Set-Cookie'])  # named per port, so two helpers don't share one
        self.assertNotIn('k3y_k3y_k3y', h['Set-Cookie'])       # the cookie is not the key from the address
        self.assertEqual(h['Location'], f'/#{self.state.act}')
        self.assertEqual(self.req('GET', '/?key=%C3%A9', cookie=False)[0], 403)  # a non-ASCII key is refused, not a crash
        self.assertEqual(self.req('GET', '/?key=wrong', cookie=False)[0], 403)
        self.assertEqual(self.req('GET', '/', cookie=False)[0], 403)
        st, _, body = self.req('GET', '/')
        self.assertEqual(st, 200); self.assertIn(b'fwscope-pull', body)
        self.assertIn(f'fwscope-pull {pull.VERSION} by'.encode(), body)  # the credit line, with the version filled in
        self.assertNotIn(b'__VERSION__', body)

    def test_other_hosts_and_origins_are_refused(self):
        self.assertEqual(self.req('GET', '/', host=f'evil.example:{self.port}')[0], 403)  # DNS rebinding
        st, _, _ = self.req('POST', '/api/pull', {'source': 'local', 'fields': {}}, headers={'Origin': 'https://evil.example'})
        self.assertEqual(st, 403)
        c = self.http.HTTPConnection('127.0.0.1', self.port, timeout=10)
        c.request('POST', '/api/pull', body='source=local', headers={'Host': f'127.0.0.1:{self.port}', 'Cookie': f'{self.state.cname}={self.state.cookie}', 'Content-Type': 'application/x-www-form-urlencoded'})
        self.assertEqual(c.getresponse().status, 415)  # a plain cross-site form can't post
        c.close()

    def test_the_cookie_alone_cannot_start_or_stop_anything(self):
        # browsers send cookies to every port on 127.0.0.1, so another local server could be handed this one
        for path in ('/api/pull', '/api/quit'):
            st, _, body = self.req('POST', path, {'source': 'local', 'fields': {}}, act=False)
            self.assertEqual(st, 403, path)
        self.assertEqual(self.req('POST', '/api/pull', {'source': 'local', 'fields': {}}, headers={'X-Fwpull-Key': 'k3y_k3y_k3y'}, act=False)[0], 403)
        self.assertEqual(self.req('GET', f'/?key={self.state.cookie}', cookie=False)[0], 403)  # nor can it be traded for the rest
        self.assertEqual(self.state.jobs, {})

    def test_malformed_requests_get_an_answer(self):
        for raw in ('[]', '"x"', '{"source":"ssh","fields":"x"}', '{"source":"ssh","fields":{"target":"root@h","port":[1]}}', '{'):
            self.assertEqual(self.req('POST', '/api/pull', raw=raw)[0], 400, raw)
        self.assertEqual(self.req('POST', '/api/pull', raw='{}', headers={'Content-Length': '-1'})[0], 400)
        self.assertEqual(self.state.jobs, {})

    def test_bad_fields_are_rejected_before_anything_runs(self):
        for fields in [{'target': '-oProxyCommand=calc'}, {'target': 'a;b'}, {'target': 'root@h', 'port': '70000'}]:
            st, _, body = self.req('POST', '/api/pull', {'source': 'ssh', 'fields': fields})
            self.assertEqual(st, 400, fields)
        self.assertEqual(self.req('POST', '/api/pull', {'source': 'rm', 'fields': {}})[0], 400)
        self.assertEqual(self.state.jobs, {})

    def test_serves_only_the_files_a_pull_wrote(self):
        folder = os.path.join(self.dir, 'job1'); os.makedirs(folder)
        with open(os.path.join(folder, 'web1-ufw.log'), 'wb') as fh:
            fh.write(b'line\n')
        with open(os.path.join(folder, '.list'), 'w') as fh:
            fh.write('hidden\n')
        self.state.jobs['0123456789ab'] = {'log': [], 'done': True, 'code': 0, 'folder': folder}
        st, _, body = self.req('GET', '/api/job/0123456789ab/files')
        files = json.loads(body)['files']
        self.assertEqual([f['name'] for f in files], ['web1-ufw.log'])
        st, _, body = self.req('GET', files[0]['url'])
        self.assertEqual((st, body), (200, b'line\n'))
        self.assertEqual(self.req('GET', '/api/job/0123456789ab/file/5')[0], 404)
        self.assertEqual(self.req('GET', '/api/job/0123456789ab/file/..%2F..%2Fsecret')[0], 404)
        self.assertEqual(self.req('GET', '/api/job/0123456789ab/files', cookie=False)[0], 403)

    def test_a_pull_runs_and_finishes(self):
        st, _, body = self.req('POST', '/api/pull', {'source': 'local', 'fields': {'days': 1}})
        self.assertEqual(st, 200)
        job = json.loads(body)['job']
        for _ in range(200):
            s = json.loads(self.req('GET', f'/api/job/{job}')[2])
            if s['done']:
                break
            time.sleep(0.1)
        self.assertTrue(s['done'])
        self.assertTrue(s['log'][0].startswith('$ fwscope-pull local --days=1'))


class GuiPort(unittest.TestCase):
    def test_a_busy_port_is_not_shared(self):
        first = pull.ExclusiveServer(('127.0.0.1', 0), None)
        self.addCleanup(first.server_close)
        with self.assertRaises(OSError):
            pull.ExclusiveServer(('127.0.0.1', first.server_address[1]), None)


class GuiArguments(unittest.TestCase):
    def test_fields_become_name_value_arguments(self):
        argv, env = pull.gui_job_argv('aws', {'bucket': 'my-flow-logs', 'account': '123456789012', 'region': 'us-east-1', 'days': 2}, '/tmp/x')
        self.assertEqual(argv, ['aws', '--bucket=my-flow-logs', '--account=123456789012', '--region=us-east-1', '--days=2', '--out=/tmp/x'])
        argv, env = pull.gui_job_argv('ssh', {'target': 'admin@web1', 'sudo': True, 'sudopw': 'pw'}, '/tmp/x')
        self.assertEqual(argv[:3], ['ssh', 'admin@web1', '--sudo'])
        self.assertEqual(env['FWSCOPE_SUDO_PASSWORD'], 'pw')  # in the environment, never in the arguments
        self.assertNotIn('pw', ' '.join(argv))
        argv, env = pull.gui_job_argv('cloudflare', {'zone': 'a' * 32, 'token': 'secret'}, '/tmp/x')
        self.assertNotIn('secret', ' '.join(argv)); self.assertEqual(env['CF_API_TOKEN'], 'secret')

    def test_key_file(self):
        with tempfile.NamedTemporaryFile(delete=False) as fh:
            key = fh.name
        self.addCleanup(os.remove, key)
        argv, _ = pull.gui_job_argv('openwrt', {'target': 'root@192.0.2.1', 'identity': key}, '/tmp/x')
        self.assertIn(f'--identity={os.path.abspath(key)}', argv)
        with self.assertRaises(ValueError):
            pull.gui_job_argv('ssh', {'target': 'root@192.0.2.1', 'identity': key + '.missing'}, '/tmp/x')
        cmd = pull.ssh_cmd(pull.parser().parse_args(['ssh', 'root@192.0.2.1', '-i', key]), 'root@192.0.2.1', 'true')
        self.assertEqual(cmd[cmd.index('-i') + 1:cmd.index('-i') + 4], [key, '-o', 'IdentitiesOnly=yes'])

    def test_bad_values_are_refused(self):
        for src, f in [('aws', {'bucket': 'x --endpoint-url=http://evil', 'account': '1', 'region': 'us-east-1'}),
                       ('cloudflare', {'zone': 'nothex', 'token': 't'}), ('azure', {'storage_account': 'A_B'}),
                       ('local', {'days': 999}), ('cloudflare', {'zone': 'a' * 32})]:
            with self.assertRaises(ValueError, msg=(src, f)):
                pull.gui_job_argv(src, f, '/tmp/x')


if __name__ == '__main__':
    unittest.main()
