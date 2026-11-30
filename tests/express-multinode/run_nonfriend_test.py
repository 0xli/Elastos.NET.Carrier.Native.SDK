#!/usr/bin/env python
"""Message requests (2026-11-30): an offline message from a non-friend reaches
the application through carrier_set_nonfriend_message_callback() instead of
being dropped, at most 5 per sender per 24 hours, without adding a friend.

End to end against two real Express nodes (loopback, own keys, sqlite) with
the native SDK driver. Run with the Express repo's venv:

    ~/StudioProjects/Elastos.CarrierClassic.Express/venv/bin/python \\
        tests/express-multinode/run_nonfriend_test.py [--build-dir build/macos-arm64] [--keep]

Scenarios (R = receiver, S = stranger, F = R's friend):
  1. S posts 7 messages, F posts 2; R pulls with the callback set:
     S's first 5 arrive as NONFRIEND (sender still not a friend), the other 2
     go to the hold store; F's 2 arrive as ordinary MESSAGE; nodes emptied;
  2. without the callback (an app built before this change) S2's messages
     are held as before and F's still arrive;
  3. a second stranger has its own 5 (their 2 held ones stay held);
  4. the count is in memory: a new process lets S through again (documented
     behaviour, not a goal);
  5. R makes S a friend: S's 2 held messages arrive as ordinary MESSAGE.
"""
import argparse
import os
import shutil
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import run_test as rt  # noqa: E402
import run_pickup_test as rp  # noqa: E402


def parse(out):
    nonfriend, msgs, held = [], [], None
    for line in out.splitlines():
        if line.startswith('NONFRIEND '):
            head, text = line[len('NONFRIEND '):].split(' text=', 1)
            kv = dict(p.split('=', 1) for p in head.split())
            kv['text'] = text
            nonfriend.append(kv)
        elif line.startswith('MESSAGE '):
            msgs.append(dict(p.split('=', 1) for p in line[len('MESSAGE '):].split()))
        elif line.startswith('HELD '):
            held = int(line[5:])
    return nonfriend, msgs, held


class Client(rp.PullClient):
    def post(self, nodes, to, text, count=1):
        return self.run('sendmsg', nodes, ['--to', to, '--hello', text, '--count', str(count)], wait=4)

    def pull3(self, nodes, friends=(), nonfriend=True, wait=8):
        extra = []
        for f in friends:
            extra += ['--friend', f]
        if nonfriend:
            extra.append('--nonfriend')
        return parse(self.run('pull', nodes, extra, wait=wait))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--build-dir', default=os.path.join(rt.NATIVE_ROOT, 'build', 'macos-arm64'))
    ap.add_argument('--express-root',
                    default=os.path.expanduser('~/StudioProjects/Elastos.CarrierClassic.Express'))
    ap.add_argument('--python', default=None)
    ap.add_argument('--cert-type', choices=['rsa', 'ecdsa'], default='ecdsa')
    ap.add_argument('--loglevel', type=int, default=4)
    ap.add_argument('--keep', action='store_true')
    args = ap.parse_args()

    args.build_dir = os.path.abspath(args.build_dir)
    args.express_root = os.path.abspath(os.path.expanduser(args.express_root))
    python = args.python or os.path.join(args.express_root, 'venv', 'bin', 'python')
    binary = os.path.join(args.build_dir, 'tests', 'express-multinode', 'express_multinode_test')
    if not os.path.exists(binary):
        sys.exit('binary not found: ' + binary)

    work = os.path.join(args.build_dir, 'express-nonfriend-run')
    shutil.rmtree(work, ignore_errors=True)
    os.makedirs(work)
    print('work dir: {}'.format(work))

    a = rt.Node('nodeA', rt.PORT_A, work, python, args.express_root, args.cert_type)
    b = rt.Node('nodeB', rt.PORT_B, work, python, args.express_root, args.cert_type)
    check = rt.check
    try:
        a.start()
        b.start()
        both = [a, b]
        r, s, s2, f = (Client(n, work, binary, args.loglevel) for n in ('receiver', 'stranger', 'stranger2', 'friend'))
        for c in (r, s, s2, f):
            c.init()

        print('\n== 1. 7 from a stranger, 2 from a friend; callback set')
        s.post(both, r.userid, 'hi', count=7)
        f.post(both, r.userid, 'fr', count=2)
        a.wait_rows(r.userid, 9)
        nf, msgs, held = r.pull3(both, friends=[f.userid])
        from_s = [m for m in nf if m['from'] == s.userid]
        check(len(from_s) == 5, '5 of 7 from the stranger delivered as NONFRIEND (got %d)' % len(from_s))
        check(sorted(m['text'] for m in from_s) == ['hi-%d' % i for i in range(1, 6)],
              'they are the first 5, bodies intact (%s)' % [m['text'] for m in from_s])
        check(all(m['isfriend'] == '0' for m in from_s), 'the stranger is still not a friend in the callback')
        check(all(m['offline'] == '1' for m in msgs) and
              sorted(m['from'] for m in msgs) == [f.userid, f.userid], "the friend's 2 arrive as MESSAGE")
        check(not any(m['from'] == s.userid for m in msgs), 'nothing from the stranger through friend_message')
        check(len(a.rows(r.userid)) == 0 and len(b.rows(r.userid)) == 0, 'both nodes emptied')
        check(held == 2, 'the 2 over the limit are in the hold store (HELD %s)' % held)

        print('\n== 2. no callback (an older app): held as before')
        s2.post(both, r.userid, 'old', count=2)
        f.post(both, r.userid, 'fr2', count=1)
        a.wait_rows(r.userid, 3)
        nf, msgs, held = r.pull3(both, nonfriend=False)
        check(nf == [], 'no NONFRIEND line')
        check([m['from'] for m in msgs] == [f.userid], "only the friend's message arrives (%d)" % len(msgs))
        check(len(a.rows(r.userid)) == 0, 'node emptied')
        check(held == 4, "the stranger's 2 are held (HELD %s)" % held)

        print('\n== 3. a second stranger has its own 5')
        s2.post(both, r.userid, 'two', count=6)
        a.wait_rows(r.userid, 6)
        nf, _, held = r.pull3(both, friends=[f.userid])
        check(len([m for m in nf if m['from'] == s2.userid]) == 5, '5 of 6 from stranger2')
        check(held == 5, 'held: 2 (S) + 2 (S2, from before) + 1 (S2 over the limit) (HELD %s)' % held)

        print('\n== 4. the count is per process (in memory)')
        s.post(both, r.userid, 'again', count=2)
        a.wait_rows(r.userid, 2)
        nf, _, held = r.pull3(both, friends=[f.userid])
        check(len([m for m in nf if m['from'] == s.userid]) == 2,
              'a new process lets the stranger through again (documented: restart resets the count)')

        print('\n== 5. R makes S a friend: the held ones arrive as ordinary messages')
        nf, msgs, held = r.pull3(both, friends=[f.userid, s.userid])
        got = sorted(m['fnv'] for m in msgs if m['from'] == s.userid)
        check(len(got) == 2, "S's 2 held messages delivered through friend_message (%d)" % len(got))
        check(not any(m['from'] == s.userid for m in nf), 'none of them as NONFRIEND')
        check(held == 3, "S2's 3 still held (HELD %s)" % held)
    finally:
        a.stop()
        b.stop()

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
