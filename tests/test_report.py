import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
HELPER = ROOT / 'scripts' / 'common' / 'report.py'

class ReportGenerationTests(unittest.TestCase):
    def test_json_is_valid_and_html_is_escaped(self):
        with tempfile.TemporaryDirectory() as directory:
            source = pathlib.Path(directory) / 'input.txt'
            html_file = pathlib.Path(directory) / 'report.html'
            json_file = pathlib.Path(directory) / 'report.json'
            source.write_text('Linux IT Audit Report\\nHost: test<&host>\\n== Sample <section>\\nquote: \\"hello\\"\\nbackslash: \\\\ path\\nline two\\n', encoding='utf-8')
            subprocess.run([sys.executable, str(HELPER), str(source), str(html_file), str(json_file), 'Linux'], check=True)
            data = json.loads(json_file.read_text(encoding='utf-8'))
            self.assertEqual(data['host'], 'test<&host>')
            self.assertIn('quote: \\"hello\\"', data['sections']['Sample <section>'])
            page = html_file.read_text(encoding='utf-8')
            self.assertIn('&lt;section&gt;', page)
            self.assertIn('&lt;&amp;host&gt;', page)
            self.assertNotIn('<section>', page)

if __name__ == '__main__':
    unittest.main()
