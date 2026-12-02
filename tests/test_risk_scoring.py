import unittest

from sra.catalog import Catalog
from sra.report import render
from sra.risk_scoring import score

GAP = 'A tested recovery exceeded its documented objective.'
WORKSHOP = 'An approved risk workshop rated an overrun High impact and High likelihood.'
SAFETY = 'The independent recovery test recorded successful notification and automatic fallback.'


def page(ident, quote, *, version='3', phase='target', environment='pre-production', kind='test'):
    return dict(key='E' + ident, source_id=ident, source_version=version, text=quote, title='Fixture ' + ident,
                role='current', phase=phase, environment=environment, kind=kind)


def reference(ident, quote, version='3'):
    return dict(page=ident, version=version, quote=quote)


def fixture():
    risk = dict(control='CP-9', controls=['CP-9'], framework=[], decision_check=True, id='R1', gap_id='G1',
                scenario_id='TM1', action_id='A1', observation=GAP, scenario='The recovery window is missed.',
                impact='Settlement misses its business window.', fix='Improve recovery automation.',
                verification='Rehearse under representative load.', status='gap', evidence='E1', quote=GAP,
                basis='test', phase='target', environment='pre-production')
    policy = dict(reference='Sample enterprise risk matrix v1', matrix={
        'Low': ['Low', 'Low', 'Medium'], 'Medium': ['Low', 'Medium', 'High'], 'High': ['Medium', 'High', 'High']},
        ratings={'CP-9': dict(finding=reference('1', GAP), inherent=dict(impact='High', likelihood='High', evidence=reference('2', WORKSHOP)),
                              residual=dict(impact='High', likelihood='Low', evidence=reference('3', SAFETY)))})
    pages = [page('1', GAP), page('2', WORKSHOP, kind='attestation'), page('3', SAFETY)]
    windows = {'E1': dict(page_id='1', version='3', text=GAP, line_start=1, line_end=1)}
    return risk, policy, pages, windows


class RiskScoringTest(unittest.TestCase):
    def test_approved_ratings_trace_into_three_linked_report_tables(self):
        risk, policy, pages, windows = fixture()
        rubric = score([risk], pages, windows, policy)
        report = render({'id': 'SRA-TEST', 'title': 'Recovery', 'type': 'new'}, pages, [risk], Catalog(), True, [], windows,
                        [], {}, [risk], [dict(id="Q1", control="IA-5", request="Check approved settings.", decision_check=True, status="unknown")],
                        dict(accepted=1, insufficient=0, contradicted=0, unavailable=0, comparison_pending=0), rubric)
        self.assertEqual('High', risk['ratings']['inherent']['rating'])
        self.assertEqual('Medium', risk['ratings']['residual']['rating'])
        self.assertIn('Likelihood', report)
        self.assertIn('Inherent risk', report)
        self.assertIn('Residual risk', report)
        self.assertIn('| R1 · G1 · TM1', report)
        self.assertIn('| G1 | R1 · TM1', report)
        self.assertIn('| TM1 | R1 · G1', report)
        self.assertIn('Sample enterprise risk matrix v1', report)
        self.assertIn(SAFETY, report)
        self.assertIn('Proposed remediation plans', report)
        self.assertIn('| Q1 | IA-5', report)

    def test_residual_requires_test_or_configuration_in_the_same_scope(self):
        for changes in ({'kind': 'policy'}, {'environment': 'production'}, {'phase': 'prior'}, {'source_version': '4'}):
            with self.subTest(changes=changes):
                risk, policy, pages, windows = fixture()
                pages[2].update(changes)
                score([risk], pages, windows, policy)
                self.assertEqual('High', risk['ratings']['inherent']['rating'])
                self.assertIsNone(risk['ratings']['residual'])

    def test_missing_matrix_and_unmatched_finding_remain_unrated(self):
        for configured in (False, True):
            risk, policy, pages, windows = fixture()
            policy['ratings']['CP-9']['finding']['version'] = '2'
            score([risk], pages, windows, policy if configured else None)
            self.assertIsNone(risk['ratings']['inherent'])
            self.assertIsNone(risk['ratings']['residual'])
