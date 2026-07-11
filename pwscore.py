import argparse
import json
import sys

CLASS_CHECKS = (
    ('lower', lambda ch: ch.islower()),
    ('upper', lambda ch: ch.isupper()),
    ('digit', lambda ch: ch.isdigit()),
    ('symbol', lambda ch: not ch.isalnum()),
)
WEAK_WORDS = {'password', 'letmein', 'qwerty', 'admin', 'welcome'}


def detect_classes(password):
    found = []
    for name, check in CLASS_CHECKS:
        if any(check(ch) for ch in password):
            found.append(name)
    return found


def length_points(length):
    return min(length * 4, 48)


def variety_points(classes):
    return min(len(classes) * 12, 48)


def uniqueness_points(password):
    if not password:
        return 0
    ratio = len(set(password)) / len(password)
    return min(4, int(ratio * 4))


def label_for(score):
    if score >= 80:
        return 'strong'
    if score >= 60:
        return 'good'
    if score >= 40:
        return 'fair'
    return 'weak'


def findings_for(password, classes):
    findings = []
    if not password:
        findings.append('password is empty')
    if password and len(password) < 8:
        findings.append('shorter than 8 characters')
    if len(classes) == 1:
        findings.append('single character class')
    elif len(classes) < 3:
        findings.append('fewer than three character classes')
    if password and len(set(password)) < max(4, len(password) // 2):
        findings.append('many repeated characters')
    if password.lower() in WEAK_WORDS:
        findings.append('common weak word')
    return findings


def score_password(password):
    classes = detect_classes(password)
    raw = length_points(len(password)) + variety_points(classes) + uniqueness_points(password)
    score = max(0, min(100, raw))
    return {
        'score': score,
        'label': label_for(score),
        'length': len(password),
        'classes': classes,
        'findings': findings_for(password, classes),
    }


def read_password(stream):
    raw = stream.readline()
    if raw == '':
        return ''
    return raw.rstrip('\r\n')


def build_parser():
    parser = argparse.ArgumentParser(prog='pwscore', description='Score one password read from stdin.')
    parser.add_argument('--stdin', action='store_true', help='read the password from standard input')
    parser.add_argument('--json', action='store_true', help='emit a JSON report')
    parser.add_argument('--min-score', type=int, default=0, metavar='N', help='exit 1 when the score is below N')
    return parser


def print_text(report):
    score = report['score']
    label = report['label']
    print(f'score: {score}/100 ({label})')
    for finding in report['findings']:
        print(f'- {finding}')


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.stdin:
        parser.error('--stdin is required')
    password = read_password(sys.stdin)
    report = score_password(password)
    if args.json:
        print(json.dumps(report, sort_keys=True))
    else:
        print_text(report)
    return 1 if report['score'] < args.min_score else 0


if __name__ == '__main__':
    raise SystemExit(main())
