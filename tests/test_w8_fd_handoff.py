"""W8 tests: private fd transfer, error handling and real child execution."""
import array, hashlib, json, os, pathlib, socket, subprocess, sys, tempfile, unittest, uuid
from udx_ref.sealed_snapshot import sealing_available
from tests._outcome import outcome, refused
from udx_ref.fd_handoff import (HandoffError, private_pair, send_approved_fd,
                                handle_once, recv_status, _canonical_uuid, _decode, _recv_fd,
                                supported, MAX_WIRE)
from udx_ref.fd_reader import ReadGuardError

class WireDecoder(unittest.TestCase):
    """The pure decoding refusals; no socket, so they run on every platform."""
    ID='520732c6-ad07-42b4-a269-f5ca6559b5f3'
    def test_wire_decoding_is_typed(self):
        self.assertEqual(outcome(_decode,b'{"id":"x"}'),{'id':'x'})                     # positive control
        for name,raw,code in [('truncated',b'{','MALFORMED_WIRE'),('not utf-8',b'\xff','MALFORMED_WIRE'),
                              ('duplicate',b'{"id":"x","id":"x"}','MALFORMED_WIRE')]:
            with self.subTest(case=name):
                with refused(self,HandoffError,f'^{code}$') as ctx:_decode(raw)
                if name=='duplicate':         # HandoffError is a ValueError: _decode converts it as well
                    self.assertEqual(str(ctx.exception.__cause__),'DUPLICATE_FIELD')
    def test_canonical_uuid_answers_false_and_never_raises(self):
        self.assertIs(outcome(_canonical_uuid,self.ID),True)
        for bad in (None,5,'nope','g'+self.ID[1:],self.ID.upper(),self.ID.replace('-','')):
            with self.subTest(bad=bad):self.assertIs(outcome(_canonical_uuid,bad),False)

@unittest.skipUnless(supported(), 'Linux SCM_RIGHTS / seqpacket required')
class W8FdTests(unittest.TestCase):
    def setUp(self):
        self.t=tempfile.TemporaryDirectory(prefix='udx-w8-tests-')
        self.p=pathlib.Path(self.t.name)/'fixture'
        self.contents=b'UDX-private-test-file-bytes'
        self.p.write_bytes(self.contents)
        self.a,self.b=private_pair()
        self.id=str(uuid.uuid4())
    def tearDown(self):
        self.a.close();self.b.close();self.t.cleanup()
    def send_raw(self, data, *fds):
        anc=[(socket.SOL_SOCKET,socket.SCM_RIGHTS,array.array('i',fds))] if fds else []
        return self.a.sendmsg([data],anc)
    def wire(self):
        return json.dumps({'v':'udx/fd/0.1','op':'inspect.readonly','id':self.id}).encode()
    @unittest.skipUnless(sealing_available(), 'W28: the server side needs a sealed snapshot (fcntl seal constants)')
    def test_valid_metadata_no_raw_payload(self):
        fd=os.open(self.p,os.O_RDONLY)
        try:send_approved_fd(self.a,fd,self.id)
        finally:os.close(fd)
        result=handle_once(self.b,expected_uid=os.getuid(),owner_uid=os.getuid())
        self.assertEqual(result['sha256'],hashlib.sha256(self.contents).hexdigest())
        self.assertEqual(result['size'],len(self.contents))
        self.assertNotIn('UDX-private',json.dumps(result))
        self.assertEqual(recv_status(self.a,self.id),result)
    def test_readonly_not_write_fd(self):
        fd=os.open(self.p,os.O_RDWR)
        try:send_approved_fd(self.a,fd,self.id)
        finally:os.close(fd)
        with self.assertRaises(ReadGuardError):handle_once(self.b,expected_uid=os.getuid(),owner_uid=os.getuid())
    def test_directory_rejected(self):
        fd=os.open(self.t.name,os.O_RDONLY)
        try:send_approved_fd(self.a,fd,self.id)
        finally:os.close(fd)
        with self.assertRaises(ReadGuardError):handle_once(self.b,expected_uid=os.getuid(),owner_uid=os.getuid())
    def test_wrong_owner_denied(self):
        fd=os.open(self.p,os.O_RDONLY)
        try:send_approved_fd(self.a,fd,self.id)
        finally:os.close(fd)
        with self.assertRaises(ReadGuardError):handle_once(self.b,expected_uid=os.getuid(),owner_uid=os.getuid()+1)
    def test_wrong_peer_uid_denied(self):
        fd=os.open(self.p,os.O_RDONLY)
        try:send_approved_fd(self.a,fd,self.id)
        finally:os.close(fd)
        with self.assertRaises(HandoffError):handle_once(self.b,expected_uid=os.getuid()+1,owner_uid=os.getuid())
        # socket closed on teardown; queued descriptor is kernel-managed
    def test_too_many_fds(self):
        fd=os.open(self.p,os.O_RDONLY)
        try:self.send_raw(self.wire(),fd,fd)
        finally:os.close(fd)
        with self.assertRaisesRegex(HandoffError,'EXPECTED_EXACTLY_ONE_FD'):_recv_fd(self.b,os.getuid())
    def test_no_fds(self):
        self.send_raw(self.wire())
        with self.assertRaisesRegex(HandoffError,'EXPECTED_EXACTLY_ONE_FD'):_recv_fd(self.b,os.getuid())
    def test_truncated_packet(self):
        fd=os.open(self.p,os.O_RDONLY)
        try:self.send_raw(b'X'*(MAX_WIRE+5),fd)
        finally:os.close(fd)
        with self.assertRaisesRegex(HandoffError,'TRUNCATED_PACKET'):_recv_fd(self.b,os.getuid())
    def test_truncated_control(self):
        fd=os.open(self.p,os.O_RDONLY)
        try:self.send_raw(self.wire(),*[fd]*8)
        finally:os.close(fd)
        with self.assertRaisesRegex(HandoffError,'TRUNCATED_PACKET'):_recv_fd(self.b,os.getuid())
    def test_malformed_and_duplicate_json(self):
        # The subtest name must not carry self.id: a random id names another subtest in
        # every run, so the sweep never finds the green twin of a failure (UNVERIFIED).
        for name,raw,code in [
                ('truncated',b'{','MALFORMED_WIRE'),
                ('duplicate',b'{"v":"udx/fd/0.1","v":"udx/fd/0.1","op":"inspect.readonly","id":"'
                 +self.id.encode()+b'"}','MALFORMED_WIRE'),
                ('foreign field',b'{"path":"/etc/passwd"}','INVALID_ENVELOPE'),
                ('not an object',b'[]','INVALID_ENVELOPE')]:
            with self.subTest(case=name):
                fd=os.open(self.p,os.O_RDONLY)
                try:self.send_raw(raw,fd)
                finally:os.close(fd)
                with refused(self,HandoffError,f'^{code}$'):_recv_fd(self.b,os.getuid())
    @unittest.skipUnless(sealing_available(), 'W28: the server side needs a sealed snapshot (fcntl seal constants)')
    def test_exact_request_id(self):
        fd=os.open(self.p,os.O_RDONLY)
        try:send_approved_fd(self.a,fd,self.id)
        finally:os.close(fd)
        handle_once(self.b,expected_uid=os.getuid(),owner_uid=os.getuid())
        with self.assertRaisesRegex(HandoffError,'RESPONSE_SCOPE_MISMATCH'):
            recv_status(self.a,str(uuid.uuid4()))
    def test_response_injected_fields_and_size(self):
        for response in [dict(v='udx/fd/0.1',id=self.id,status='SEALED_METADATA',size=True,sha256='0'*64),
                         dict(v='udx/fd/0.1',id=self.id,status='SEALED_METADATA',size=2,sha256='0'*64,secret='x')]:
            self.b.send(json.dumps(response).encode())
            with self.assertRaises(HandoffError):recv_status(self.a,self.id)
    def test_client_response_fd_injection_closed(self):
        fd=os.open(self.p,os.O_RDONLY)
        try:self.b.sendmsg([b'{}'],[(socket.SOL_SOCKET,socket.SCM_RIGHTS,array.array('i',[fd]))])
        finally:os.close(fd)
        with self.assertRaises(HandoffError):recv_status(self.a,self.id)
    def test_limit(self):
        fd=os.open(self.p,os.O_RDONLY)
        try:send_approved_fd(self.a,fd,self.id)
        finally:os.close(fd)
        with self.assertRaises(ReadGuardError):handle_once(self.b,expected_uid=os.getuid(),owner_uid=os.getuid(),limit=2)
    def test_no_fd_leak_on_multiple_fds(self):
        before=len(os.listdir('/proc/self/fd'))
        for _ in range(40):
            fd=os.open(self.p,os.O_RDONLY)
            try:self.send_raw(self.wire(),fd,fd)
            finally:os.close(fd)
            with self.assertRaises(HandoffError):_recv_fd(self.b,os.getuid())
        self.assertEqual(before,len(os.listdir('/proc/self/fd')))
    @unittest.skipUnless(sealing_available(), 'W28: the server side needs a sealed snapshot (fcntl seal constants)')
    def test_separate_process(self):
        path=pathlib.Path(__file__).resolve().parent.parent/'tools'/'demo_w8_fd_handoff.py'
        # W27 (UDX14-06): 60 s is a hang guard only. The demo bounds start-up, protocol and
        # teardown separately and types each failure (tests/test_w27_fd_handoff_startup.py).
        r=subprocess.run([sys.executable,str(path)],cwd=str(path.parent.parent),capture_output=True,text=True,timeout=60)
        self.assertEqual(r.returncode,0,r.stderr)
        o=json.loads(r.stdout)
        self.assertEqual(o['child_exit'],0)
        self.assertTrue(o['fixture_only'])

if __name__=='__main__':unittest.main()
