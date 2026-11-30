#!/usr/bin/env python
"""Mailbox permits + registry v1.1, end to end (decent-hq
docs/spec-mailbox-permits-v1.md, piece E native).

Against: one real Express node (A), a fake registry (plain HTTP, verifies
X-Registry-Sig like the Worker, 409 on an old version), and two fake Express
nodes: F1 answers 403 with an NF1 body (or a forged one), F2 answers 201 and
counts. Run with the Express repo's venv:

    ~/StudioProjects/Elastos.CarrierClassic.Express/venv/bin/python \\
        tests/express-multinode/run_mailbox_test.py [--build-dir build/macos-arm64] [--keep]

Scenarios (R = receiver/owner, S = sender/holder):
  1. R accepts S: R registers (GET 404, then PUT version 1, signed, policy
     legacy, no floors) and issues S a permit, posted to A as an Express item;
  2. S pulls it from A and holds it (verified, owner R, holder S);
  3. S messages R through F1 (403 NF1) then F2: the post carried
     X-Mailbox-Permit = that permit, the receipt is an error NOT_FRIEND, and
     F2 was never tried;
  4. same with a forged 403 body: not trusted, F2 takes it, receipt offline;
  5. R removes S: PUT version 2 with floor[H(R||S)] ~ now;
  6. a stale local version: PUT answered 409 with the stored snapshot; that
     copy is the base and only our pending op goes on top (a local floor with
     no pending op, as if another install deleted it, is not PUT back), PUT
     version 3, pending ops cleared;
  7. R accepts S again: S's floor deleted (rule 2), PUT version 4;
  8. a restart with nothing changed sends no PUT.
"""
import argparse
import base64
import hashlib
import http.server
import json
import os
import shutil
import ssl
import struct
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import run_test as rt  # noqa: E402

from nacl.public import PrivateKey, PublicKey, Box  # noqa: E402
from nacl.signing import VerifyKey  # noqa: E402
from base58 import b58encode, b58decode  # noqa: E402

PORT_REG, PORT_F1, PORT_F2 = 15010, 15011, 15012
NOT_FRIEND = 0x81000024   # CARRIER_GENERAL_ERROR(ERROR_NOT_FRIEND)
P = 2 ** 255 - 19


def xeddsa_verify(pk32, msg, sig):
    """curve25519-js XEdDSA: Montgomery u -> Edwards y, sign bit in sig[63]."""
    u = int.from_bytes(pk32, 'little') & ((1 << 255) - 1)
    y = (u - 1) * pow(u + 1, P - 2, P) % P
    ed = bytearray(y.to_bytes(32, 'little'))
    ed[31] |= sig[63] & 0x80
    s = bytearray(sig)
    s[63] &= 0x7f
    try:
        VerifyKey(bytes(ed)).verify(msg, bytes(s))
        return True
    except Exception:
        return False


def floor_key(owner32, holder32):
    return hashlib.sha256(owner32 + holder32).digest()[:16].hex()


def permit_ok(b58, owner32, holder32):
    p = b58decode(b58)
    return (len(p) == 140 and p[:4] == b'BMP1' and p[4:36] == owner32 and p[36:68] == holder32
            and xeddsa_verify(owner32, p[:76], p[76:]))


# ---------------------------------------------------------------- registry
class Registry:
    def __init__(self):
        self.store = {}         # owner -> (body bytes, sig str)
        self.log = []           # (method, owner, status, version)
        self.lock = threading.Lock()
        reg = self

        class H(http.server.BaseHTTPRequestHandler):
            protocol_version = 'HTTP/1.1'

            def log_message(self, *a):
                pass

            def _send(self, status, body=b'', sig=None):
                self.send_response(status)
                if sig:
                    self.send_header('X-Registry-Sig', sig)
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                owner = self.path.split('/r/', 1)[-1]
                with reg.lock:
                    have = reg.store.get(owner)
                    reg.log.append(('GET', owner, 200 if have else 404, None))
                if have:
                    self._send(200, have[0], have[1])
                else:
                    self._send(404)

            def do_PUT(self):
                owner = self.path.split('/r/', 1)[-1]
                body = self.rfile.read(int(self.headers.get('Content-Length', '0')))
                sig = self.headers.get('X-Registry-Sig', '')
                try:
                    sigb = b58decode(sig)
                    ok = len(sigb) == 64 and xeddsa_verify(b58decode(owner), b'BRG1' + body, sigb)
                    snap = json.loads(body)
                except Exception:
                    ok, snap = False, {}
                with reg.lock:
                    if not ok or snap.get('v') != 1:
                        reg.log.append(('PUT', owner, 400, snap.get('version')))
                        return self._send(400)
                    have = reg.store.get(owner)
                    if have and json.loads(have[0])['version'] >= snap['version']:
                        reg.log.append(('PUT', owner, 409, snap['version']))
                        return self._send(409, have[0], have[1])
                    reg.store[owner] = (body, sig)
                    reg.log.append(('PUT', owner, 201, snap['version']))
                self._send(201)

        self.srv = http.server.ThreadingHTTPServer((rt.HOST, PORT_REG), H)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.url = 'http://{}:{}'.format(rt.HOST, PORT_REG)

    def snapshot(self, owner):
        with self.lock:
            have = self.store.get(owner)
        return json.loads(have[0]) if have else None

    def puts(self, owner):
        with self.lock:
            return [e for e in self.log if e[0] == 'PUT' and e[1] == owner]

    def stop(self):
        self.srv.shutdown()


# ---------------------------------------------------------------- fake Express
class FakeNode:
    def __init__(self, name, port, work, mode):
        self.name, self.port, self.mode = name, port, mode
        self.sk = PrivateKey.generate()
        self.pk = b58encode(bytes(self.sk.public_key)).decode()
        self.posts = []         # (to, frm, permit header, body sha256)
        node = self

        class H(http.server.BaseHTTPRequestHandler):
            protocol_version = 'HTTP/1.1'

            def log_message(self, *a):
                pass

            def _body(self):
                if self.headers.get('Transfer-Encoding', '').lower() == 'chunked':
                    out = b''
                    while True:
                        n = int(self.rfile.readline().strip().split(b';')[0], 16)
                        if n == 0:
                            self.rfile.readline()
                            return out
                        out += self.rfile.read(n)
                        self.rfile.readline()
                return self.rfile.read(int(self.headers.get('Content-Length', '0')))

            def _post(self):
                body = self._body()
                parts = self.path.strip('/').split('/')
                to, frm = parts[0], parts[1]
                h = hashlib.sha256(body).digest()
                node.posts.append((to, frm, self.headers.get('X-Mailbox-Permit'), h))
                if node.mode == 'ok':
                    out, status = b'', 201
                elif node.mode == 'nf1':
                    plain = b'NF1' + b58decode(to) + struct.pack('>Q', int(time.time() * 1000)) + h
                    out, status = bytes(Box(node.sk, PublicKey(b58decode(frm))).encrypt(plain)), 403
                else:   # forged: right length, not from this node / not this request
                    out, status = os.urandom(24 + 16 + 75), 403
                self.send_response(status)
                self.send_header('Content-Length', str(len(out)))
                self.end_headers()
                self.wfile.write(out)

            do_POST = _post
            do_PUT = _post

        cert, key = rt.make_cert(work, name, 'ecdsa')
        self.srv = http.server.ThreadingHTTPServer((rt.HOST, port), H)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key)
        self.srv.socket = ctx.wrap_socket(self.srv.socket, server_side=True)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    @property
    def spec(self):
        return '{}:{}:{}'.format(rt.HOST, self.port, self.pk)

    def stop(self):
        self.srv.shutdown()


def mailbox_json(client):
    with open(os.path.join(client.data, 'mailbox.json')) as f:
        return json.load(f)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--build-dir', default=os.path.join(rt.NATIVE_ROOT, 'build', 'macos-arm64'))
    ap.add_argument('--express-root',
                    default=os.path.expanduser('~/StudioProjects/Elastos.CarrierClassic.Express'))
    ap.add_argument('--python', default=None)
    ap.add_argument('--loglevel', type=int, default=4)
    ap.add_argument('--keep', action='store_true')
    args = ap.parse_args()

    args.build_dir = os.path.abspath(args.build_dir)
    python = args.python or os.path.join(args.express_root, 'venv', 'bin', 'python')
    binary = os.path.join(args.build_dir, 'tests', 'express-multinode', 'express_multinode_test')
    work = os.path.join(args.build_dir, 'express-mailbox-run')
    shutil.rmtree(work, ignore_errors=True)
    os.makedirs(work)
    print('work dir: {}'.format(work))
    check = rt.check

    a = rt.Node('nodeA', rt.PORT_A, work, python, args.express_root, 'ecdsa')
    reg = Registry()
    f1 = FakeNode('fake1', PORT_F1, work, 'nf1')
    f2 = FakeNode('fake2', PORT_F2, work, 'ok')
    try:
        a.start()
        r = rt.Client('owner', work, binary, args.loglevel)
        s = rt.Client('holder', work, binary, args.loglevel)
        r.init()
        s.init()
        rk, sk = b58decode(r.userid), b58decode(s.userid)
        key_rs = floor_key(rk, sk)

        print('\n== 1. R accepts S: registers, issues S a permit as an Express item')
        r.run('pull', [a], ['--friend', s.userid, '--registry', reg.url], wait=6)
        snap = reg.snapshot(r.userid)
        check(snap is not None and snap.get('version') == 1 and snap.get('v') == 1,
              'registry holds R\'s snapshot version 1 (%s)' % snap)
        check(snap and snap.get('policy', {}).get('stranger') == 'legacy' and snap.get('floors') == {},
              'policy legacy, no floors')
        check([e[2] for e in reg.log if e[1] == r.userid][:2] == [404, 201], 'GET 404 before the first PUT')
        mj = mailbox_json(r)
        issued = mj.get('issued', {}).get(s.userid, {})
        check(permit_ok(issued.get('permit', ''), rk, sk), 'R issued S a valid permit (BMP1, owner R, holder S, XEdDSA)')
        check(issued.get('offline') is True, 'it went out as an Express item')
        rows = a.wait_rows(s.userid, 1)
        check(any(row[2] == r.userid for row in rows), 'node A holds an item from R for S')

        print('\n== 2. S pulls the permit and holds it')
        s.run('pull', [a], ['--friend', r.userid], wait=6)
        held = mailbox_json(s).get('held', {}).get(r.userid)
        check(held == issued.get('permit'), 'S holds exactly R\'s permit')

        print('\n== 3. S -> R through F1 (403 NF1) then F2')
        out = s.run('sendrcpt', [f1, f2], ['--to', r.userid, '--hello', 'are we friends?'], wait=8)
        rcpt = [l for l in out.splitlines() if l.startswith('RECEIPT ')]
        check(len(rcpt) == 1 and 'state=2' in rcpt[0] and 'err=0x%x' % NOT_FRIEND in rcpt[0],
              'receipt: error NOT_FRIEND (%s)' % rcpt)
        check(len(f1.posts) >= 1 and all(p[2] == held for p in f1.posts), 'every post to F1 carried X-Mailbox-Permit = the held permit')
        check(len(f2.posts) == 0, 'F2 never tried after an authenticated 403')

        print('\n== 4. forged 403: not trusted, next node takes it')
        f1.mode = 'forged'
        out = s.run('sendrcpt', [f1, f2], ['--to', r.userid, '--hello', 'second try'], wait=8)
        rcpt = [l for l in out.splitlines() if l.startswith('RECEIPT ')]
        check(len(rcpt) == 1 and 'state=1' in rcpt[0], 'receipt: offline (%s)' % rcpt)
        check(len(f2.posts) == 1, 'F2 took it')

        print('\n== 5. R removes S: floor, PUT version 2')
        t0 = int(time.time() * 1000)
        r.run('pull', [a], ['--remove', s.userid, '--registry', reg.url], wait=5)
        snap = reg.snapshot(r.userid)
        fl = (snap or {}).get('floors', {}).get(key_rs)
        check(snap and snap['version'] == 2, 'version 2 (%s)' % (snap and snap['version']))
        check(fl is not None and t0 - 1000 <= fl <= int(time.time() * 1000) + 1000,
              'floor[H(R||S)] ~ now (%s)' % fl)
        check(len(snap['floors']) == 1, 'only that floor')

        print('\n== 6. stale local version: 409, merge, PUT version 3')
        # A pending op of this install (floor aa..) must go on top of the
        # registry's copy; a local floor with no op (bb.., as if another
        # install deleted it under rule 2) must not be PUT back.
        mj = mailbox_json(r)
        mj['version'] = 1
        mj['dirty'] = True
        mj['floors']['aa' * 16] = 1700000000000
        mj['floors']['bb' * 16] = 1600000000000
        mj['ops'] = [{'op': 'floor', 'key': 'aa' * 16, 'ms': 1700000000000}]
        with open(os.path.join(r.data, 'mailbox.json'), 'w') as f:
            json.dump(mj, f)
        r.run('pull', [a], ['--registry', reg.url], wait=5)
        statuses = [e[2] for e in reg.puts(r.userid)]
        snap = reg.snapshot(r.userid)
        check(409 in statuses, 'the stale PUT got 409 (%s)' % statuses)
        check(snap['version'] == 3, 'then version 3 stored (%s)' % snap['version'])
        check(snap['floors'].get(key_rs) == fl and snap['floors'].get('aa' * 16) == 1700000000000,
              'merged: the registry\'s floor for S kept, our pending op on top')
        check('bb' * 16 not in snap['floors'], 'a local floor with no pending op is not PUT back')
        check(mailbox_json(r).get('ops') == [], 'the good PUT cleared the pending ops')

        print('\n== 7. R accepts S again: floor deleted (rule 2), version 4')
        r.run('pull', [a], ['--friend', s.userid, '--registry', reg.url], wait=5)
        snap = reg.snapshot(r.userid)
        check(snap['version'] == 4 and key_rs not in snap['floors'] and 'aa' * 16 in snap['floors'],
              'version 4 without S\'s floor (%s)' % snap)
        mj = mailbox_json(r)
        check(permit_ok(mj['issued'][s.userid]['permit'], rk, sk), 'and S has a new permit')

        print('\n== 8. restart with nothing changed: no PUT')
        n = len(reg.puts(r.userid))
        r.run('pull', [a], ['--registry', reg.url], wait=4)
        check(len(reg.puts(r.userid)) == n, 'no PUT')
    finally:
        a.stop()
        reg.stop()
        f1.stop()
        f2.stop()

    print('')
    if rt.failures:
        print('FAIL: {} check(s) failed'.format(len(rt.failures)))
        for x in rt.failures:
            print('  - ' + x)
        print('logs in {}'.format(work))
        sys.exit(1)
    print('PASS: all checks passed')
    if not args.keep:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == '__main__':
    main()
