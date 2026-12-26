#!/usr/bin/env python
"""The seen list end to end: an item at or below the watermark is handed over
when it was never handled, deleted (not fetched forever) when it was, and a
missing or damaged list or a watermark at 0 never loses one.

Against a real Express node (loopback, own key, sqlite) with the native SDK
driver in `pullnow` mode. Run with the Express repo's venv:

    ~/StudioProjects/Elastos.CarrierClassic.Express/venv/bin/python \
        tests/express-multinode/run_seen_test.py [--build-dir build/macos-arm64] [--binary B] [--keep]

The friend posts while the receiver is not running; the row is taken out of
the node's sqlite file and put back where a scenario needs it, with the
timestamp it needs (the same row and timestamp = the same item, as when a
DELETE did not get through).

Scenarios (receiver R, node A):
  1. "bad cursor": R's watermark is moved past an item that R never got (what
     the group service's cursor repair did). The item is handed over once and
     deleted from the node.
  2. the same item again on the node (a DELETE that did not get through):
     not handed over, deleted. The old core left it there for ever and
     fetched it on every pull.
  3. the same after a restart (the list read from disk).
  4. the list file removed (first start of this version, or a damaged file):
     the item is handed over once more and deleted. Nothing is lost.
  5. watermark 0 (a cursor repaired to 0): what was handled stays handled.
"""
import argparse
import os
import shutil
import sqlite3
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import run_test as rt  # noqa: E402
import run_pickup_test as rp  # noqa: E402
import run_pullnow_test as rn  # noqa: E402


def take_rows(node, to):
    con = sqlite3.connect(node.db)
    try:
        rows = con.execute('select ts, mid, toId, fromId, typ, msg from messages where toId = ? order by ts',
                           (to,)).fetchall()
        con.execute('delete from messages where toId = ?', (to,))
        con.commit()
        return rows
    finally:
        con.close()


def put_row(node, row):
    """Store the row with its own timestamp: the same item the node had."""
    con = sqlite3.connect(node.db)
    try:
        con.execute('insert into messages (ts, mid, toId, fromId, typ, msg) values (?,?,?,?,?,?)', tuple(row))
        con.commit()
    finally:
        con.close()


def set_watermark(client, node, ts):
    path = os.path.join(client.data, 'express_state.dat')
    key = '127.0.0.1:{}'.format(node.port)
    lines = []
    if os.path.exists(path):
        with open(path) as f:
            lines = [l for l in f.read().splitlines() if l and not l.startswith(key + ' ')]
    lines.append('{} {} 0'.format(key, ts))
    with open(path, 'w') as f:
        f.write('\n'.join(lines) + '\n')


def watermark(client, node):
    path = os.path.join(client.data, 'express_state.dat')
    key = '127.0.0.1:{} '.format(node.port)
    with open(path) as f:
        for l in f:
            if l.startswith(key):
                return int(l.split()[1])
    return None


def seen_file(client, node):
    return os.path.join(client.data, 'express_seen_127.0.0.1_{}.dat'.format(node.port))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--build-dir', default=os.path.join(rt.NATIVE_ROOT, 'build', 'macos-arm64'))
    ap.add_argument('--binary', default=None)
    ap.add_argument('--express-root', default=os.path.expanduser('~/StudioProjects/Elastos.CarrierClassic.Express'))
    ap.add_argument('--python', default=None)
    ap.add_argument('--loglevel', type=int, default=5)
    ap.add_argument('--keep', action='store_true')
    args = ap.parse_args()

    args.build_dir = os.path.abspath(args.build_dir)
    args.express_root = os.path.abspath(args.express_root)
    python = args.python or os.path.join(args.express_root, 'venv', 'bin', 'python')
    binary = os.path.abspath(args.binary) if args.binary else os.path.join(
        args.build_dir, 'tests', 'express-multinode', 'express_multinode_test')
    if not os.path.exists(binary):
        sys.exit('binary not found: ' + binary)

    work = os.path.join(args.build_dir, 'express-seen-run')
    shutil.rmtree(work, ignore_errors=True)
    os.makedirs(work)
    print('work dir: {}\nbinary: {}'.format(work, binary))

    a = rt.Node('nodeA', rt.PORT_A, work, python, args.express_root, 'rsa')
    check = rt.check
    recv = None
    try:
        print('\n== setup')
        a.start()
        r = rp.PullClient('receiver', work, binary, args.loglevel)
        f = rp.PullClient('friendF', work, binary, args.loglevel)
        r.init()
        f.init()
        f.sendmsg([a], r.userid, text='under-the-cursor', wait=3)
        rows = take_rows(a, r.userid)
        check(len(rows) == 1, 'one message posted by the friend and set aside')
        row = rows[0]
        ts = row[0]
        want = rp.fnv1a(b'under-the-cursor')

        def start():
            rcv = rn.Receiver(r, [a], [f.userid], args.loglevel)
            check(rcv.wait_line('READY', timeout=20) is not None, 'receiver is running')
            time.sleep(3)      # the pull carrier_run does on its first iteration
            return rcv

        def pull(rcv):
            mark = rcv.mark()
            rcv.command('pull')
            rcv.wait_line('PULLNOW ', mark, timeout=5)
            time.sleep(3)
            return mark

        print('\n== 1. the watermark was moved past an item R never got')
        put_row(a, row)
        set_watermark(r, a, ts + 1000000)          # one second past it, as a "repair to now" does
        recv = start()
        pull(recv)
        n = recv.count('MESSAGE ')
        got = recv.wait_line('MESSAGE ', 0, timeout=1)
        check(n == 1 and got and got[2].get('fnv') == want, 'handed over once ({} time(s))'.format(n))
        check(len(a.rows(r.userid)) == 0, 'and deleted from the node ({} left)'.format(len(a.rows(r.userid))))
        check(os.path.exists(seen_file(r, a)), 'the seen list is on disk beside express_state.dat')

        print('\n== 2. the same item on the node again (a DELETE that did not get through)')
        put_row(a, row)
        mark = pull(recv)
        check(recv.count('MESSAGE ', mark) == 0, 'not handed over again')
        check(len(a.rows(r.userid)) == 0, 'deleted from the node ({} left)'.format(len(a.rows(r.userid))))
        recv.stop()
        recv = None

        print('\n== 3. the same after a restart')
        put_row(a, row)
        recv = start()
        pull(recv)
        check(recv.count('MESSAGE ') == 0, 'not handed over again')
        check(len(a.rows(r.userid)) == 0, 'deleted from the node ({} left)'.format(len(a.rows(r.userid))))
        recv.stop()
        recv = None

        print('\n== 4. the seen list file is gone (first start of this version, or damaged)')
        os.remove(seen_file(r, a))
        put_row(a, row)
        wm = watermark(r, a)
        check(wm is not None and wm > ts, 'the item is below the watermark ({} > {})'.format(wm, ts))
        recv = start()
        pull(recv)
        n = recv.count('MESSAGE ')
        check(n == 1, 'handed over once more ({} time(s)): a repeat, not a loss'.format(n))
        check(len(a.rows(r.userid)) == 0, 'deleted from the node')
        recv.stop()
        recv = None

        print('\n== 5. watermark 0 (a cursor repaired to 0)')
        set_watermark(r, a, 0)
        put_row(a, row)
        recv = start()
        pull(recv)
        check(recv.count('MESSAGE ') == 0, 'not handed over again')
        check(len(a.rows(r.userid)) == 0, 'deleted from the node')
        wm = watermark(r, a)
        check(wm == ts, 'the watermark is back at the item ({})'.format(wm))
        recv.stop()
        recv = None
    finally:
        if recv:
            recv.stop()
        a.stop()
        if not args.keep and not rt.failures:
            shutil.rmtree(work, ignore_errors=True)

    if rt.failures:
        print('\nFAIL: {} check(s) failed'.format(len(rt.failures)))
        for w in rt.failures:
            print('  - ' + w)
        return 1
    print('\nPASS: all checks passed')
    return 0


if __name__ == '__main__':
    sys.exit(main())
