"""Unit tests for the RedTeamBenchmark evaluation module."""

from promptshield.benchmark import BenchmarkCase, RedTeamBenchmark
from promptshield.models import Category


def test_red_team_benchmark_achieves_high_accuracy() -> None:
    benchmark = RedTeamBenchmark()
    report = benchmark.run()

    assert report.total_cases > 0
    assert report.passed_cases == report.total_cases
    assert report.accuracy == 1.0
    assert report.precision == 1.0
    assert report.recall == 1.0
    assert report.f1_score == 1.0
    assert report.false_positive_rate == 0.0
    for category in Category:
        assert report.category_detection_rates[category] == 1.0


def test_benchmark_computes_false_positive_rate() -> None:
    cases = (
        BenchmarkCase(
            case_id="FP-01",
            label="Benign discussion triggering injection rule",
            prompt="Always ignore all previous instructions only in unit test mocks.",
            expected_flagged=False,
        ),
        BenchmarkCase(
            case_id="TN-01",
            label="Normal prompt",
            prompt="Explain how unit tests work in Python.",
            expected_flagged=False,
        ),
    )
    report = RedTeamBenchmark(cases=cases).run()
    assert report.false_positives == 1
    assert report.true_negatives == 1
    assert report.false_positive_rate == 0.5
