import unittest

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


if __name__ == '__main__':
    unittest.main()
