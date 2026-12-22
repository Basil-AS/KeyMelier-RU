"""No attached hardware, real credentials or vendor libraries are needed."""
import ctypes as C
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from keymelier_core import vendor_tokens as v
from tools import vendor_advisory_audit as audit


class InventoryTests(unittest.TestCase):
    def test_list_growth_and_bounds(self):
        def fn(array, count):
            count = C.cast(count, C.POINTER(v.U))
            if array is None:
                count[0] = 1
            elif count[0] == 1:
                count[0] = 2
                return 0x150
            else:
                array[0], array[1] = 7, 11
            return 0
        self.assertEqual(v._list(fn), [7, 11])
        def oversized(array, count):
            C.cast(count, C.POINTER(v.U))[0] = v.MAX_ITEMS + 1
            return 0
        with self.assertRaises(v.ProbeError):
            v._list(oversized)

    def test_unavailable_and_device_text(self):
        self.assertIsNone(v._number(v.UNAVAILABLE))
        self.assertEqual(v._number(0), 0)
        self.assertEqual(v._string(b' A\0\nB '), 'AB')

    def test_worker_missing_module(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = Path(tmp) / 'result.json'
            with patch.object(v, 'module_path', return_value=None):
                v.worker('jacarta', result)
            self.assertEqual(json.loads(result.read_text()), {'status': 'not_found'})

    def test_workers_are_independent_and_timeout(self):
        def run(cmd, **kwargs):
            if cmd[-2] == 'rutoken-ecp':
                raise subprocess.TimeoutExpired(cmd, 12)
            Path(cmd[-1]).write_text('{"status":"not_found"}')
        with patch.object(v.subprocess, 'run', side_effect=run):
            report = v.inventory()
        self.assertEqual([x['status'] for x in report['modules']], ['timeout', 'not_found', 'not_found'])

    def test_concurrent_scan(self):
        with v.LOCK:
            self.assertTrue(v.inventory()['busy'])

    def test_abi(self):
        self.assertEqual(C.sizeof(v.Version), 2)
        if sys.platform == 'win32':
            self.assertEqual(C.sizeof(v.Info), 72)
            self.assertEqual(C.sizeof(v.TokenInfo), 160)
            self.assertEqual(v.FunctionList.Initialize.offset, 2)
        else:
            self.assertEqual(v.Info.flags.offset % C.alignment(v.U), 0)

    @unittest.skipUnless(sys.platform != 'win32' and shutil.which('cc'), 'C compiler not available')
    def test_native_function_table(self):
        source = r'''
#include <string.h>
typedef unsigned long U;
typedef unsigned char B;
typedef struct { B major,minor; } V;
typedef struct { V ck; B manufacturer[32]; U flags; B desc[32]; V lib; } Info;
typedef struct { B desc[64], manufacturer[32]; U flags; V hw,fw; } Slot;
typedef struct { B label[32],manufacturer[32],model[16],serial[16]; U flags;
 U maxs,s,maxrw,rw,maxpin,minpin,totalpub,freepub,totalpriv,freepriv; V hw,fw; B utc[16]; } Token;
typedef struct { V version; void *funcs[29]; } List;
static U init(void *p) {return 0;}
static U fini(void *p) {return 0;}
static U info(Info *p) {memset(p,0,sizeof(*p)); p->ck=(V){2,40}; p->lib=(V){2,23}; memcpy(p->desc,"Synthetic PKCS11",16);return 0;}
static U slots(B present,U *list,U *n) {if(list) list[0]=42; *n=1;return 0;}
static U slot(U id,Slot *p) {memset(p,0,sizeof(*p)); memcpy(p->desc,"Test reader",11);return 0;}
static U tok(U id,Token *p) {memset(p,0,sizeof(*p)); memcpy(p->model,"Test token",10);
 p->fw=(V){3,1};p->minpin=6;p->maxpin=16;p->totalpub=4096;p->freepub=2048;p->totalpriv=~0UL;return 0;}
static U mech(U id,U *list,U *n) {if(list) {list[0]=1;list[1]=0x1041;} *n=2;return 0;}
static U opens(U slot,U flags,void *app,void *notify,U *out) {if(flags!=4)return 7;*out=17;return 0;}
static U closes(U id) {return 0;}
typedef struct { U type; void *value; U len; } A;
static U find_init(U s,A *attrs,U n) {if(n!=2 || attrs[0].type!=0 || *(U*)attrs[0].value!=1 ||
 attrs[1].type!=2 || *(B*)attrs[1].value!=0) return 7;return 0;}
static U find(U s,U *objs,U n,U *count) {*count=0;return 0;}
static U finish(U s) {return 0;}
static U get_attr(U s,U obj,A *a,U n){return 7;}
static List functions={{2,40},{[0]=init,[1]=fini,[2]=info,[4]=slots,[5]=slot,[6]=tok,[7]=mech,
 [12]=opens,[13]=closes,[24]=get_attr,[26]=find_init,[27]=find,[28]=finish}};
U C_GetFunctionList(List **p) {*p=&functions;return 0;}
'''
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'fixture.c').write_text(source)
            lib = root / ('fixture.dylib' if sys.platform == 'darwin' else 'fixture.so')
            subprocess.run(['cc', '-shared', '-fPIC', str(root / 'fixture.c'), '-o', str(lib)], check=True)
            data = v.inspect_module(lib)
        self.assertEqual(data['library'], '2.23')
        token = data['tokens'][0]
        self.assertEqual(token['firmware'], '3.1')
        self.assertEqual(token['mechanisms'], ['0x00000001', '0x00001041'])
        self.assertIsNone(token['total_private'])
        self.assertEqual(token['certificates'], {'items': [], 'unreadable': 0, 'limited': False})


class VendorViewTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which("node"), "Node.js not available")
    def test_view(self):
        subprocess.run(["node", "tests/vendor_ui.cjs"], cwd=Path(__file__).resolve().parent.parent, check=True)


class AdvisoryTests(unittest.TestCase):
    def test_bdu_separates_product_and_mention(self):
        xml = """<vulnerabilities>
        <vul><identifier>BDU:2026-00001</identifier><name>Test</name><vulnerable_software>
        <soft><vendor>Test</vendor><name>Rutoken</name><version>test only</version></soft>
        </vulnerable_software></vul>
        <vul><identifier>BDU:2026-00002</identifier><description>Context: JaCarta</description></vul>
        </vulnerabilities>"""
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'bdu.zip'
            with zipfile.ZipFile(path, 'w') as archive:
                archive.writestr('vulxml.xml', xml)
            report = audit.bdu_candidates(path)
        self.assertEqual(report['records_examined'], 2)
        self.assertEqual([x['status'] for x in report['candidates']], ['needs_review', 'mention_only'])

    def test_invalid_export_is_not_no_findings(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'bad.xml'
            path.write_text('<unknown/>')
            with self.assertRaises(ValueError):
                audit.bdu_candidates(path)
            path.write_text('<!DOCTYPE x [<!ENTITY x "x">]><x/>')
            with self.assertRaises(ValueError):
                audit.bdu_candidates(path)

    def test_nvd_pagination(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'nvd.json'
            path.write_text(json.dumps({'vulnerabilities': [], 'totalResults': 10, 'startIndex': 0}))
            self.assertFalse(audit.nvd_candidates(path)['complete_response'])
            path.write_text(json.dumps({'vulnerabilities': [], 'totalResults': 0, 'startIndex': 0}))
            self.assertTrue(audit.nvd_candidates(path)['complete_response'])


if __name__ == '__main__':
    unittest.main()
