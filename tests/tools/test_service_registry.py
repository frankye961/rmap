"""Offline CSV conversion tests; no registry downloads or network probes."""

import importlib.util
import unittest
from pathlib import Path

path = Path(__file__).resolve().parents[2] / "tools/update_service_registry.py"
spec = importlib.util.spec_from_file_location("service_registry", path)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class RegistryTests(unittest.TestCase):
    def test_multiline_csv_duplicates_ranges_and_transports(self):
        source = ('Service Name,Port Number,Transport Protocol,Description\n'
                  'domain,53,tcp,"text, with a comma\nand another line"\n'
                  'domain,53,udp,description\n'
                  'domain,53,tcp,duplicate\n'
                  'example,100-102,tcp,range\n'
                  'reserved,0,tcp,skip\n'
                  'other,65536,tcp,skip\n'
                  'other,10-9,tcp,skip\n'
                  'other,20,sctp,skip\n')
        self.assertEqual(module.convert(source), ['53\ttcp,udp\tdomain', '100-102\ttcp\texample'])

    def test_empty_or_wrong_input_is_rejected(self):
        for source in ['', 'wrong,columns\n1,foo\n', 'Service Name,Port Number,Transport Protocol\n,22,tcp\n']:
            with self.assertRaises(ValueError):
                module.convert(source)


if __name__ == '__main__':
    unittest.main()
