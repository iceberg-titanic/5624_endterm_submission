from bench.aave import benchmark


def test_curated_lending_plans_and_friction():
    rows = benchmark()["cases"]
    assert all(row["expected_decision"] for row in rows), [row for row in rows if not row["expected_decision"]]
