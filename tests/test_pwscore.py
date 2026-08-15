import io
import json
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

import pwscore


class ClassDetectionTest(unittest.TestCase):
    def test_all_classes(self):
        self.assertEqual(pwscore.detect_classes('Aa1!'), ['lower', 'upper', 'digit', 'symbol'])

    def test_symbols_include_space(self):
        self.assertEqual(pwscore.detect_classes('a b'), ['lower', 'symbol'])

    def test_empty_has_no_classes(self):
        self.assertEqual(pwscore.detect_classes(''), [])


class ScoreTest(unittest.TestCase):
    def test_empty_password(self):
        report = pwscore.score_password('')
        self.assertEqual(report['score'], 0)
        self.assertEqual(report['label'], 'weak')
        self.assertIn('password is empty', report['findings'])

    def test_long_mixed_password(self):
        report = pwscore.score_password('Longer-Passphrase-42!')
        self.assertGreaterEqual(report['score'], 80)
        self.assertEqual(report['label'], 'strong')

    def test_repeated_characters_lose_points(self):
        repeated = pwscore.score_password('aaaaaaaaaaaa')
        varied = pwscore.score_password('abcdefghijkl')
        self.assertLess(repeated['score'], varied['score'])

    def test_short_password_has_length_finding(self):
        report = pwscore.score_password('Ab1!')
        self.assertIn('shorter than 8 characters', report['findings'])

    def test_common_word_is_flagged(self):
        report = pwscore.score_password('password')
        self.assertIn('common weak word', report['findings'])

    def test_report_length_matches_input(self):
        report = pwscore.score_password('abc123')
        self.assertEqual(report['length'], 6)

    def test_labels_have_expected_boundaries(self):
        self.assertEqual(pwscore.label_for(80), 'strong')
        self.assertEqual(pwscore.label_for(79), 'good')
        self.assertEqual(pwscore.label_for(60), 'good')
        self.assertEqual(pwscore.label_for(59), 'fair')
        self.assertEqual(pwscore.label_for(40), 'fair')
        self.assertEqual(pwscore.label_for(39), 'weak')


class CliTest(unittest.TestCase):
    def run_main(self, argv, stdin_text):
        out = io.StringIO()
        with mock.patch('sys.stdin', io.StringIO(stdin_text)), redirect_stdout(out):
            code = pwscore.main(argv)
        return code, out.getvalue()

    def test_json_output(self):
        code, output = self.run_main(['--stdin', '--json'], 'Abcdef1!\n')
        report = json.loads(output)
        self.assertEqual(code, 0)
        self.assertEqual(report['length'], 8)
        self.assertIn('score', report)

    def test_text_output(self):
        code, output = self.run_main(['--stdin'], 'abc\n')
        self.assertEqual(code, 0)
        self.assertTrue(output.startswith('score: '))
        self.assertIn('shorter than 8 characters', output)

    def test_min_score_exit(self):
        code, output = self.run_main(['--stdin', '--min-score', '90'], 'abc\n')
        self.assertEqual(code, 1)
        self.assertIn('score: ', output)

    def test_newline_is_trimmed(self):
        code, output = self.run_main(['--stdin', '--json'], 'Abcdef1!\r\n')
        report = json.loads(output)
        self.assertEqual(code, 0)
        self.assertEqual(report['length'], 8)

    def test_stdin_flag_required(self):
        err = io.StringIO()
        with redirect_stderr(err), self.assertRaises(SystemExit) as raised:
            pwscore.main([])
        self.assertEqual(raised.exception.code, 2)
        self.assertIn('--stdin', err.getvalue())


if __name__ == '__main__':
    unittest.main()
