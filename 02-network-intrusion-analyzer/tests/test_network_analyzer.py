import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"src"))
from network_analyzer import analyze
class TestNetwork(unittest.TestCase):
 def test_scan_detected(self):
  rows=[{"src_ip":"x","dst_port":str(p),"bytes":"1"} for p in range(1,7)]
  self.assertIn("possible_port_scan",{x["type"] for x in analyze(rows)})
if __name__=="__main__":unittest.main()
