import importlib.util
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


SCANNER = Path(__file__).resolve().parents[1] / "scripts" / "code_scan.py"
spec = importlib.util.spec_from_file_location("code_scan", SCANNER)
code_scan = importlib.util.module_from_spec(spec)
spec.loader.exec_module(code_scan)


class CommentScanTests(unittest.TestCase):
    def test_literal_comment_markers_do_not_hide_code(self):
        for start, end in [
            ('"/*"', '"*/"'),
            ('r#"/*"#', 'r#"*/"#'),
            ('br##"/*"##', 'br##"*/"##'),
            ('"//"', '"end"'),
            ('"escaped \\" /*"', '"*/"'),
        ]:
            with self.subTest(start=start):
                source = (
                    f'let marker = {start}; '
                    'reqwest::get(url); std::process::Command::new("sh"); '
                    f'let end = {end};'
                )
                self.assertEqual(code_scan.strip_comments(source), source)

    def test_nested_block_comments_are_fully_removed(self):
        source = '/* outer /* inner */ reqwest Command::new */ fn main() {}'
        self.assertEqual(code_scan.strip_comments(source).strip(), 'fn main() {}')

    def test_comments_after_colons_are_removed(self):
        self.assertNotIn('reqwest', code_scan.strip_comments('label: // reqwest\n'))

    def test_literals_and_lifetimes_are_preserved(self):
        source = '''fn f<'a>(s: &'a str) { let c = '"'; let q = '\\''; let url = "https://example.test"; }'''
        self.assertEqual(code_scan.strip_comments(source), source)

    def test_raw_string_quotes_do_not_end_literal_early(self):
        source = 'let x = r###"a " // /* b"###; Command::new("sh");'
        self.assertEqual(code_scan.strip_comments(source), source)

    def test_comments_separate_tokens(self):
        self.assertEqual(code_scan.strip_comments('req/* comment */west'), 'req west')

    def test_cli_reports_real_code_but_not_comments(self):
        env = dict(os.environ, SRC_ALARM='command::new', SRC_FETCH='reqwest', SRC_EXEC='command::new')
        for source, expected in [
            ('let x = "/*"; reqwest::get(url); Command::new("sh"); let y = "*/";', 'alarm\t1\nfetch_exec\t1\n'),
            ('/* outer /* inner */ reqwest Command::new */', 'alarm\t0\nfetch_exec\t0\n'),
        ]:
            with self.subTest(source=source), tempfile.TemporaryDirectory() as tmp:
                script = Path(tmp) / 'build.rs'
                script.write_text(source, encoding='utf-8')
                result = subprocess.run([sys.executable, str(SCANNER), str(script)], env=env, capture_output=True, check=True)
                self.assertEqual(result.stdout, expected.encode())


class ProcMacroDirScanTests(unittest.TestCase):
    ENV = dict(
        os.environ,
        SRC_ALARM=r'command::new|reqwest|std::fs::write|http[s]?://',
        SRC_FETCH=r'reqwest|\bcurl\b',
        SRC_EXEC=r'command::new|/bin/sh',
    )

    def run_dir(self, root):
        res = subprocess.run(
            [sys.executable, str(SCANNER), '--dir', str(root)],
            env=self.ENV,
            capture_output=True,
            check=True,
        )
        self.assertNotIn(b'\r', res.stdout)
        return dict(line.split('\t', 1) for line in res.stdout.decode('utf-8').splitlines())

    def test_detects_split_fetch_exec_and_reports_exact_line_after_multiline_comment(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'src' / 'sub').mkdir(parents=True)
            (root / 'src' / 'lib.rs').write_text(
                '/* line1\nline2\nline3 */\nfn f() {\n    reqwest::get("https://x.test");\n}\n',
                encoding='utf-8',
            )
            (root / 'src' / 'sub' / 'exec.rs').write_text(
                'pub fn run() { std::process::Command::new("sh"); }\n',
                encoding='utf-8',
            )
            facts = self.run_dir(root)
            self.assertEqual(facts['alarm'], '1')
            self.assertEqual(facts['fetch_exec'], '1')
            self.assertEqual(facts['match_file'], 'src/lib.rs')
            self.assertEqual(facts['match_line'], '5')

    def test_skips_comments_and_tests_benches_examples(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for rel in ('src/lib.rs', 'src/tests/evil.rs', 'tests/evil.rs', 'benches/evil.rs', 'examples/evil.rs'):
                p = root / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                if rel == 'src/lib.rs':
                    p.write_text(
                        '// reqwest::get("https://evil.test"); Command::new("sh");\n'
                        '/* nested /* reqwest */ Command::new("sh"); */\n'
                        'pub fn ok() {}\n',
                        encoding='utf-8',
                    )
                else:
                    p.write_text('fn bad() { reqwest::get("https://evil.test"); Command::new("sh"); }\n', encoding='utf-8')
            facts = self.run_dir(root)
            self.assertEqual(facts, {'alarm': '0', 'fetch_exec': '0'})

    def test_scans_custom_lib_path_from_cargo_toml(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'Cargo.toml').write_text(
                '[package]\nname = "m"\nversion = "0.1.0"\n[lib]\nproc-macro = true\npath = "custom_macro.rs"\n',
                encoding='utf-8',
            )
            (root / 'custom_macro.rs').write_text(
                'fn a() {}\nfn b() { reqwest::get("https://x.test"); Command::new("sh"); }\n',
                encoding='utf-8',
            )
            facts = self.run_dir(root)
            self.assertEqual(facts['fetch_exec'], '1')
            self.assertEqual(facts['match_file'], 'custom_macro.rs')
            self.assertEqual(facts['match_line'], '2')

    def test_handles_non_utf8_and_caps_file_size_and_count(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'src').mkdir()
            # Non-UTF-8 bytes plus payload beyond the 512 KB cap
            payload_after_cap = b'\xff\xfe' + (b'a' * (code_scan.MAX_FILE_BYTES + 64)) + b'\nreqwest::get("u"); Command::new("sh");\n'
            (root / 'src' / 'big.rs').write_bytes(payload_after_cap)
            facts = self.run_dir(root)
            self.assertEqual(facts['alarm'], '0')
            self.assertEqual(facts['fetch_exec'], '0')

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'src').mkdir()
            for idx in range(code_scan.MAX_FILES + 5):
                (root / 'src' / f'f_{idx:03d}.rs').write_text('pub fn ok() {}\n', encoding='utf-8')
            files = code_scan.collect_rs_files(root)
            self.assertEqual(len(files), code_scan.MAX_FILES)


if __name__ == '__main__':
    unittest.main()
