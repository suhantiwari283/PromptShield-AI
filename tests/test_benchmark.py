"""Unit tests for the RedTeamBenchmark evaluation module."""

from promptshield.benchmark import RedTeamBenchmark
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
    for category in Category:
        assert report.category_detection_rates[category] == 1.0
