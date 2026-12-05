import base64
import os
import sys
import tempfile
import unittest

import psutil

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BASE_DIR)

from config import KNOWLEDGE_DIR
from edr.agent import EDRAgent, _decode_encoded_powershell
from edr.entropy import file_entropy, shannon_entropy
from edr.process_graph import ProcessGraph, _infer_app_origin
from edr.rag_mitre import MitreRAG
from edr.responder import is_ordinary_safe_process, suspend_process
from edr.sensor_etw import ETWSysmonSensor, RealTimeFileAnalyzer


class TestEntropyAndBase64(unittest.TestCase):
    def test_shannon_entropy_levels(self):
        plain = b"Hello world! This is normal text. " * 40
        high = os.urandom(8192)
        self.assertLess(shannon_entropy(plain), 5.0)
        self.assertGreater(shannon_entropy(high), 7.5)
        self.assertEqual(shannon_entropy(b""), 0.0)

    def test_file_entropy_missing(self):
        self.assertEqual(file_entropy("Z:\\nonexistent_file_12345.bin"), 0.0)

    def test_decode_encoded_powershell(self):
        script = "Write-Host 'test'; Get-Process"
        b64 = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
        cmd = f"powershell.exe -NoProfile -EncodedCommand {b64}"
        self.assertEqual(_decode_encoded_powershell(cmd), script)
        self.assertEqual(_decode_encoded_powershell("powershell.exe -enc invalid!!!"), "")


class TestProcessGraphAndRAG(unittest.TestCase):
    def test_infer_app_origin(self):
        self.assertIn("SnapAudit", _infer_app_origin(r"C:\Users\alexn\Desktop\APPS\SnapAudit\node_modules\electron\dist\electron.exe", "electron.exe"))
        self.assertIn("BraveSoftware", _infer_app_origin(r"C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe", "brave.exe"))
        self.assertIn("Sistema Windows", _infer_app_origin(r"C:\Windows\System32\cmd.exe", "cmd.exe"))

    def test_snapshot_lineage_current_process(self):
        g = ProcessGraph()
        lineage = g.snapshot_lineage(os.getpid())
        self.assertGreaterEqual(len(lineage), 1)
        self.assertEqual(lineage[-1].pid, os.getpid())

    def test_mitre_rag_queries(self):
        rag = MitreRAG(KNOWLEDGE_DIR)
        m1 = rag.query("powershell -EncodedCommand Base64", top_k=1)
        self.assertEqual(m1[0].technique_id, "T1059.001")
        m2 = rag.query("high entropy ransomware encrypted files", top_k=1)
        self.assertEqual(m2[0].technique_id, "T1486")
        m3 = rag.query("outbound C2 connection external IP", top_k=1)
        self.assertEqual(m3[0].technique_id, "T1071")


class TestETWSensorDetectionsAndFilters(unittest.TestCase):
    def setUp(self):
        self.events = []
        self.sensor = ETWSysmonSensor(on_event=self.events.append)

    def test_suspicious_parent_and_lolbin(self):
        self.sensor._handle_process_create({
            "ProcessId": "9001",
            "Image": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            "CommandLine": "powershell.exe -enc SQBFAFgA",
            "ParentImage": r"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE",
            "ParentProcessId": "4000",
            "User": "PC\\user",
        })
        self.assertEqual(len(self.events), 1)
        self.assertEqual(self.events[0].event_type, "SUSPICIOUS_PARENT")
        self.assertEqual(self.events[0].pid, 9001)

    def test_masquerading_detection(self):
        self.sensor._handle_process_create({
            "ProcessId": "9002",
            "Image": r"C:\Users\Public\svchost.exe",
            "CommandLine": r"C:\Users\Public\svchost.exe",
            "ParentImage": r"C:\Windows\explorer.exe",
            "ParentProcessId": "1000",
            "User": "PC\\user",
        })
        self.assertEqual(self.events[-1].event_type, "PROCESS_MASQUERADING")

    def test_browser_and_ide_false_positives_ignored(self):
        self.sensor._handle_process_create({
            "ProcessId": "9003",
            "Image": r"C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe",
            "CommandLine": "brave.exe https://github.com/luisnzx",
            "ParentImage": r"C:\Windows\explorer.exe",
            "ParentProcessId": "1000",
        })
        self.sensor._handle_process_create({
            "ProcessId": "9004",
            "Image": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            "CommandLine": "powershell.exe -WindowStyle Hidden -Command echo ok",
            "ParentImage": r"C:\Users\alexn\AppData\Local\Programs\Antigravity IDE\Antigravity IDE.exe",
            "ParentProcessId": "2000",
        })
        self.assertEqual(len(self.events), 0)

    def test_network_c2_and_defender_exclusion(self):
        self.sensor._handle_network_connect({
            "Initiated": "true",
            "ProcessId": "9005",
            "Image": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            "DestinationIp": "93.184.216.34",
            "DestinationPort": "443",
        })
        self.assertEqual(len(self.events), 1)
        self.assertEqual(self.events[0].event_type, "C2_CONNECTION")

        # Loopback and Defender must not alert
        self.sensor._handle_network_connect({
            "Initiated": "true",
            "ProcessId": "9006",
            "Image": r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18\MpDefenderCoreService.exe",
            "DestinationIp": "52.123.129.14",
            "DestinationPort": "443",
        })
        self.sensor._handle_network_connect({
            "Initiated": "true",
            "ProcessId": "9007",
            "Image": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            "DestinationIp": "127.0.0.1",
            "DestinationPort": "8080",
        })
        self.assertEqual(len(self.events), 1)

    def test_injection_and_lsass_and_registry(self):
        self.sensor._handle_injection_or_lsass(8, {
            "SourceProcessId": "9010",
            "SourceImage": r"C:\Users\Public\loader.exe",
            "TargetImage": r"C:\Windows\System32\notepad.exe",
        })
        self.sensor._handle_injection_or_lsass(10, {
            "SourceProcessId": "9011",
            "SourceImage": r"C:\Users\Public\mimikatz.exe",
            "TargetImage": r"C:\Windows\System32\lsass.exe",
            "GrantedAccess": "0x1010",
        })
        self.sensor._handle_registry_persistence({
            "ProcessId": "9012",
            "Image": r"C:\Users\Public\evil.exe",
            "TargetObject": r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Evil",
            "Details": r"C:\Users\Public\evil.exe",
        })
        # Noise keys must be ignored
        self.sensor._handle_registry_persistence({
            "ProcessId": "9013",
            "Image": r"C:\Windows\System32\dllhost.exe",
            "TargetObject": r"HKLM\System\CurrentControlSet\Services\bam\State\UserSettings\S-1-5\app.exe",
            "Details": "Binary",
        })
        self.sensor._handle_registry_persistence({
            "ProcessId": "9014",
            "Image": r"C:\Program Files\BraveSoftware\brave.exe",
            "TargetObject": r"HKLM\System\CurrentControlSet\Services\Tcpip\Parameters",
            "Details": "",
        })
        types = [e.event_type for e in self.events]
        self.assertEqual(types, ["PROCESS_INJECTION", "CREDENTIAL_ACCESS_LSASS", "REGISTRY_PERSISTENCE"])

    def test_dns_and_self_pid_exclusion(self):
        self.sensor._handle_dns_query({
            "ProcessId": str(os.getpid()),
            "Image": r"C:\Python\pythonw.exe",
            "QueryName": "discord.com",
        })
        self.assertEqual(len(self.events), 0)

        self.sensor._handle_dns_query({
            "ProcessId": "9020",
            "Image": r"C:\Users\Public\beacon.exe",
            "QueryName": "abc123.ngrok.io",
        })
        self.assertEqual(self.events[0].event_type, "SUSPICIOUS_DNS_QUERY")


class TestFileAnalyzerAndResponder(unittest.TestCase):
    def test_double_extension_and_entropy_burst(self):
        events = []
        analyzer = RealTimeFileAnalyzer(events.append, lambda k, c=30.0: True)
        with tempfile.TemporaryDirectory() as tmp:
            fake_pdf = os.path.join(tmp, "invoice.pdf.exe")
            with open(fake_pdf, "wb") as f:
                f.write(b"MZ" + os.urandom(2048))
            analyzer._inspect_file(fake_pdf, is_create=True)
            self.assertEqual(events[0].event_type, "DOUBLE_EXTENSION_DROP")

            for i in range(9):
                locked = os.path.join(tmp, f"doc_{i}.locked")
                with open(locked, "wb") as f:
                    f.write(os.urandom(4096))
                analyzer._inspect_file(locked, is_create=False)

            bursts = [e for e in events if e.event_type == "HIGH_ENTROPY_BURST"]
            self.assertEqual(len(bursts), 1)

    def test_self_process_protection(self):
        self.assertTrue(is_ordinary_safe_process(psutil.Process(os.getpid())))
        msg = suspend_process(os.getpid())
        self.assertIn("NO suspendido", msg)

    def test_agent_local_assistant(self):
        agent = EDRAgent()
        ans = agent.ask_assistant("What is this?", alert={"event_type": "LOLBIN_EXEC", "cmdline": "powershell -enc AAA"}, provider="local")
        self.assertIn("T1059.001", ans)


if __name__ == "__main__":
    unittest.main(verbosity=2)
